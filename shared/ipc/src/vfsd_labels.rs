// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/vfsd_labels.rs

//! IPC labels for the VFS daemon (`vfsd`).
//!
//! The service endpoint's badges are in the kind and rights layout
//! (`crate::badge`): the mount, seed and swap authorities are rights of a
//! client badge ([`CLIENT_RIGHTS`]), gated by [`served_on`], and the session
//! minter is a kind of its own ([`SESSION_MINTER`]), whose labels are rows of
//! the request gate's [`MINTER_TABLE`] (`crate::gate`) and whose requests are
//! read by [`decode_minter`] before any handler sees them.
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

use crate::IpcMessage;
use crate::badge::{Badge, Kind, Rights};
use crate::gate::{Admitted, BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};

/// Mount a filesystem at a path. The request body carries a
/// `MountRole` byte (see `services/vfsd/docs/vfs-ipc-interface.md`)
/// selecting which GPT type-GUID role to mount; vfsd looks the
/// partition up itself. The caller's badge MUST carry
/// [`MOUNT_AUTHORITY`] ([`served_on`]); vfsd replies `UNAUTHORIZED` otherwise, before it
/// reads the request.
pub const MOUNT: u64 = 10;
/// Unmount the filesystem mounted at a path, which then falls through
/// to the root filesystem's directory of the same name
/// (`services/vfsd/docs/vfs-ipc-interface.md` § Label 11).
///
/// Request: `data[0]` = caller's compiled [`super::VFSD_LABELS_VERSION`],
/// `data[1]` = path length, `data[2..]` = path bytes; [`UNMOUNT_FORCE`]
/// in the label. The caller's badge MUST carry [`MOUNT_AUTHORITY`].
/// Reply: `SUCCESS` once the driver is gone; `BUSY` with the driver's
/// count of live opens in `data[0]`, the mount kept, when the request
/// lacks [`UNMOUNT_FORCE`] and a file is open; `UNAUTHORIZED` without
/// [`MOUNT_AUTHORITY`] and for `/`, which is never unmounted;
/// `LABEL_VERSION_MISMATCH` when `data[0]` differs; `NOT_FOUND` for a
/// path length the data words do not carry; `NO_MOUNT` when no mount
/// is at the path or its unmount is already under way.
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
/// Request: `data[0]` = caller's compiled [`super::VFSD_LABELS_VERSION`].
/// Reply: `SUCCESS` with `caps[0]` = the system-root cap;
/// `UNAUTHORIZED` when the caller's badge lacks [`SEED_AUTHORITY`];
/// `LABEL_VERSION_MISMATCH` when `data[0]` differs; `NO_MOUNT` before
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
/// Request: `data[0]` = caller's compiled [`super::VFSD_LABELS_VERSION`].
/// Reply: `SUCCESS` with `caps[0]` = the partition cap; `UNAUTHORIZED`
/// when the caller's badge lacks [`SWAP_AUTHORITY`];
/// `LABEL_VERSION_MISMATCH` when `data[0]` differs; `NO_MOUNT` when no
/// held disk carries a swap partition or two tie at the highest priority;
/// `IO_ERROR` when the registration, the revoke, or the derivation fails.
pub const GET_SWAP_PARTITION: u64 = 14;

/// Right of a client badge on vfsd's service endpoint, right 1 of kind 0,
/// authorising [`GET_SYSTEM_ROOT_CAP`]. Without it the handler replies
/// `UNAUTHORIZED`. Holding this cap is equivalent to holding the
/// system-root cap (the handler is a seed source), so it is only
/// distributed to init. Distributing it to svcmgr's restart path is
/// design intent; not yet implemented.
pub const SEED_AUTHORITY: Rights = Rights::bit::<1>();

/// Right of a client badge on vfsd's service endpoint, right 0 of kind 0,
/// gating [`MOUNT`] and [`UNMOUNT`]: who may mount may unmount. init mints
/// it, alone, onto the SEND it endows svcmgr with; svcmgr publishes that SEND
/// seed-only as [`crate::published_names::VFSD_MOUNT`], which svctest alone
/// seeds. The cap is badged, so its holder cannot add [`SEED_AUTHORITY`].
pub const MOUNT_AUTHORITY: Rights = Rights::bit::<0>();

/// Right of a client badge on vfsd's service endpoint, right 2 of kind 0,
/// gating [`GET_SWAP_PARTITION`]. init mints it, alone, onto a SEND it endows
/// svcmgr with; svcmgr publishes that SEND seed-only as
/// [`crate::published_names::VFSD_SWAP`], which swapd's recipe seeds
/// (svctest's recipe seeds it too, to drive only the stale-version refusal,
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
/// [`served_on`] serves it no client label; its own labels are
/// [`MINTER_TABLE`]'s.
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

/// Whether vfsd serves label `opcode` (the label's low 16 bits) on its
/// service endpoint for a request badged `badge`, by the badge's kind and
/// rights: [`MOUNT`] and [`UNMOUNT`] on a client badge carrying
/// [`MOUNT_AUTHORITY`], [`GET_SYSTEM_ROOT_CAP`] on one carrying
/// [`SEED_AUTHORITY`], and [`GET_SWAP_PARTITION`] on one carrying
/// [`SWAP_AUTHORITY`]. None of them is served on a badge of another kind,
/// [`SESSION_MINTER`] among them; vfsd refuses a known label it does not
/// serve with `vfsd_errors::UNAUTHORIZED` and an unknown one with
/// `vfsd_errors::UNKNOWN_OPCODE`. The session-minter labels are not decided
/// here: [`MINTER_TABLE`] serves them on a [`SESSION_MINTER`] badge alone. Specified in
/// `services/vfsd/docs/vfs-ipc-interface.md` § Service endpoint badges.
#[must_use]
pub const fn served_on(opcode: u64, badge: u64) -> bool
{
    let badge = Badge::from_raw(badge);
    match opcode
    {
        MOUNT | UNMOUNT => badge.grants(Kind::CLIENT, MOUNT_AUTHORITY),
        GET_SYSTEM_ROOT_CAP => badge.grants(Kind::CLIENT, SEED_AUTHORITY),
        GET_SWAP_PARTITION => badge.grants(Kind::CLIENT, SWAP_AUTHORITY),
        _ => false,
    }
}

/// The badge init stamps on the no-authority SEND on vfsd's service
/// endpoint that svcmgr publishes seed-only as
/// [`crate::published_names::VFSD_DENY`]: a client badge with no rights over
/// the reserved identity 1, so [`MOUNT`], [`UNMOUNT`] and
/// [`GET_SYSTEM_ROOT_CAP`] refuse it, and non-zero, since a holder may badge
/// an un-badged SEND itself (docs/capability-model.md § Kind and rights
/// pattern). svctest
/// asserts the `MOUNT` and `UNMOUNT` refusals through it.
pub const DENY_BADGE: u64 = 1;
const _: () =
    core::assert!(DENY_BADGE == Badge::with_identity_bits(Kind::CLIENT, Rights::NONE, 1).raw());

// ── Session minter ─────────────────────────────────────────────────────────

/// Open a session: `caps[0]` the RECV side of the session's endpoint,
/// `caps[1]` a SEND on it from which vfsd mints every capability of the
/// session, `caps[2]` a charge-only handle to the node the session's records
/// are charged to; no data word. The minter keeps the endpoint's original and
/// the SEND's parent, whose revoke ends every capability minted on the
/// endpoint (docs/capability-model.md § Per-session endpoint pattern).
/// Replies `SUCCESS` with `data[0]` the session's id ([`SessionId`]);
/// `INVALID_ARGUMENT` when the request carries fewer than three caps;
/// `TABLE_FULL` when vfsd holds its most sessions; `OUT_OF_MEMORY` when the
/// session's record page cannot be charged to the node or mapped, or its
/// receive thread cannot be made; `IO_ERROR` when the receive side does not
/// join a wait set. A refused request's caps are deleted.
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
/// directory is at the path; `TABLE_FULL` when the session holds
/// [`MAX_ANCHORS`] anchors; `IO_ERROR` when the walk or the mint fails.
pub const PATH_ROOT: u64 = 22;

/// Mint the owner directory of session `data[0]` at the namespace rights
/// `data[1]`: `/data/owners/<owner id>/`, the owner id the 16 bytes of
/// `data[2]` and `data[3]` ([`OwnerId`]). When the directory is absent vfsd
/// creates it with `files/` and `settings/` first, and a directory that
/// lacks either is given it (docs/filesystem-layout.md § Owners). Replies
/// `SUCCESS` with `caps[0]` the root; `NO_SESSION`; `INVALID_ARGUMENT` for
/// rights outside the namespace rights; `NO_MOUNT` while no mount is at
/// `/data/owners`; `TABLE_FULL` when the session holds [`MAX_ANCHORS`]
/// anchors; `IO_ERROR` when the driver refuses or does not answer a lookup or
/// a creation within vfsd's bound.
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

/// The holder of a session-minter badge, named by the badge's identity: the
/// set is closed, and [`decode_minter`] refuses any other identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Minter
{
    /// sessiond, identity 0 ([`SESSION_MINTER_BADGE`]).
    Sessiond,
    /// svctest in a test image, identity 1 ([`SESSION_MINTER_TEST_BADGE`]).
    Test,
}

impl Minter
{
    /// The minter a badge's identity names, or `None` for any identity but 0
    /// and 1.
    #[must_use]
    pub const fn from_identity(identity: u64) -> Option<Self>
    {
        match identity
        {
            0 => Some(Self::Sessiond),
            1 => Some(Self::Test),
            _ => None,
        }
    }
}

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

/// The row of a session-minter label.
const fn minter(op: MinterOp, opcode: u64, words: Count, caps: Count) -> Row<MinterOp>
{
    Row {
        op,
        opcode,
        mask: WHOLE_LABEL,
        kind: SESSION_MINTER,
        rights: Need::Nothing,
        words,
        caps,
    }
}

/// The data words of the longest [`PATH_ROOT`]: three, then the path's.
const PATH_ROOT_MAX_WORDS: u8 = 33;
const _: () = core::assert!(3 + MAX_ROOT_PATH.div_ceil(8) == PATH_ROOT_MAX_WORDS as usize);

/// The session-minter rows. [`OPEN_SESSION`] and [`WATCH_OWNERS`] admit
/// fewer caps than they take, since the kernel delivers a request whose
/// transfer failed after the sender was committed with none
/// (docs/ipc-design.md § Receive-Failure Policy): [`decode_minter`] then
/// refuses it `INVALID_ARGUMENT`.
const MINTER_ROWS: [Row<MinterOp>; 8] = [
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

/// The table vfsd checks every session-minter label against, on its service
/// endpoint: a minter label on a badge of any other kind is refused
/// `crate::gate::Refusal::WrongKind`.
pub const MINTER_TABLE: Table<MinterOp, BadgeLayout> = Table::new(&MINTER_ROWS);

/// Every session-minter label.
pub const MINTER_LABELS: [u64; 8] = [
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
    MINTER_TABLE.serves_labels(&MINTER_LABELS),
    "a session-minter label has no row, or a row no label"
);

/// Whether the label `opcode` is a session-minter label, which vfsd checks
/// against [`MINTER_TABLE`] rather than [`served_on`].
#[must_use]
pub const fn is_minter_label(opcode: u64) -> bool
{
    let mut rest: &[u64] = &MINTER_LABELS;
    while let Some((&label, tail)) = rest.split_first()
    {
        if label == opcode
        {
            return true;
        }
        rest = tail;
    }
    false
}

const _: () = core::assert!(
    !is_minter_label(MOUNT)
        && !is_minter_label(UNMOUNT)
        && !is_minter_label(12)
        && !is_minter_label(GET_SYSTEM_ROOT_CAP)
        && !is_minter_label(GET_SWAP_PARTITION),
    "a session-minter label is a client label"
);

/// A session's id, as [`OPEN_SESSION`] replies it: its slot in bits 0 to 15
/// and the slot's generation, never zero, in bits 16 to 47. An id whose slot
/// was freed and taken again names no session, since the generation moved on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionId
{
    /// The slot in vfsd's session table.
    pub slot: u16,
    /// The slot's generation when the session opened.
    pub generation: u32,
}

impl SessionId
{
    /// The id's word.
    #[must_use]
    pub fn word(self) -> u64
    {
        u64::from(self.slot) | (u64::from(self.generation) << 16)
    }

    /// The id a word holds, or `None` for a zero generation or a bit set
    /// above bit 47.
    #[must_use]
    pub fn from_word(word: u64) -> Option<Self>
    {
        if word >> 48 != 0
        {
            return None;
        }
        let slot = u16::try_from(word & 0xFFFF).ok()?;
        let generation = u32::try_from((word >> 16) & 0xFFFF_FFFF).ok()?;
        if generation == 0
        {
            return None;
        }
        Some(Self { slot, generation })
    }
}

/// An owner's 128-bit identifier (docs/filesystem-layout.md § Owners), as
/// opaque bytes: [`OWNER_ROOT`] carries its bytes 0 to 7 in `data[2]` and 8
/// to 15 in `data[3]`, each word little-endian.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerId(pub [u8; 16]);

impl OwnerId
{
    /// The id the two words hold.
    #[must_use]
    pub fn from_words(low: u64, high: u64) -> Self
    {
        let mut bytes = [0u8; 16];
        let (a, b) = bytes.split_at_mut(8);
        a.copy_from_slice(&low.to_le_bytes());
        b.copy_from_slice(&high.to_le_bytes());
        Self(bytes)
    }

    /// The two words that carry the id.
    #[must_use]
    pub fn words(self) -> [u64; 2]
    {
        let mut low = [0u8; 8];
        let mut high = [0u8; 8];
        let (a, b) = self.0.split_at(8);
        low.copy_from_slice(a);
        high.copy_from_slice(b);
        [u64::from_le_bytes(low), u64::from_le_bytes(high)]
    }

    /// The id written as its directory's name: 32 lower-case hexadecimal
    /// digits, byte 0 first, the high digit of each byte first.
    #[must_use]
    pub fn hex(self) -> [u8; 32]
    {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut out = [0u8; 32];
        for ([high, low], byte) in out.as_chunks_mut::<2>().0.iter_mut().zip(self.0)
        {
            *high = DIGITS.get(usize::from(byte >> 4)).copied().unwrap_or(b'0');
            *low = DIGITS.get(usize::from(byte & 0xF)).copied().unwrap_or(b'0');
        }
        out
    }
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

/// Read a request [`MINTER_TABLE`] admitted: its minter, from the badge's
/// identity, and its fields.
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
pub fn decode_minter(admitted: &Admitted<'_, MinterOp>) -> Result<(Minter, MinterRequest), u64>
{
    use crate::vfsd_errors::{INVALID_ARGUMENT, NO_SESSION, UNAUTHORIZED};
    let minter = Minter::from_identity(admitted.identity()).ok_or(UNAUTHORIZED)?;
    let session = || SessionId::from_word(admitted.word(0)).ok_or(NO_SESSION);
    let rights = || u32::try_from(admitted.word(1)).map_err(|_| INVALID_ARGUMENT);
    let request = match admitted.op()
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
    //! The contract of vfsd's service-endpoint gate (`crate::property`) on
    //! every label, badge and added rights.

    use crate::property;

    /// The gate serves each label on a client badge with its right alone, and
    /// adding a right to a badge never refuses a label. No loop.
    #[kani::proof]
    fn the_gate_serves_by_kind_and_additive_rights()
    {
        property::vfsd_gate_holds(kani::any(), kani::any(), kani::any());
    }

    /// Every label, badge, capability set and request of up to 6 data words is
    /// decided by the session-minter table's first check that fails, as
    /// `gate`'s proofs show over sessiond's tables. The longest loop is the
    /// byte compare of the admitted request's 6 data words with the message's,
    /// 48 bytes, so an unwind bound of 50 covers it and the search of the 8
    /// rows and the walks of the 4 capabilities.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_minter_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &super::MINTER_TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// Every admitted session-minter request of up to 6 data words is read as
    /// its badge's minter and read back as it was built, or refused with one
    /// of the decoder's codes; an owner id's name spells its bytes; an owners
    /// notice and an owners state reply read what they carry. The longest
    /// loop is the compare of two root paths, 240 bytes, so an unwind bound of
    /// 250 covers it.
    #[kani::proof]
    #[kani::unwind(250)]
    fn every_minter_request_reads_back_as_built()
    {
        property::minter_requests_hold(&property::any_message::<6>(), kani::any());
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a gate that serves a label on the session minter, on the
    // deny badge or on a badge without the label's right, or refuses one its
    // right admits.
    #[test]
    fn the_gate_serves_each_label_on_its_kind_and_right()
    {
        let mount = authority_badge(MOUNT_AUTHORITY);
        let seed = authority_badge(SEED_AUTHORITY);
        let swap = authority_badge(SWAP_AUTHORITY);
        let full = Badge::new(SESSION_MINTER, Rights::first::<12>(), 3)
            .unwrap()
            .raw();
        for op in 0..=0x40
        {
            assert_eq!(
                served_on(op, mount),
                op == MOUNT || op == UNMOUNT,
                "label {op}"
            );
            assert_eq!(served_on(op, seed), op == GET_SYSTEM_ROOT_CAP, "label {op}");
            assert_eq!(served_on(op, swap), op == GET_SWAP_PARTITION, "label {op}");
            assert!(!served_on(op, DENY_BADGE), "label {op}");
            assert!(!served_on(op, 0), "label {op}");
            assert!(!served_on(op, SESSION_MINTER_BADGE), "label {op}");
            assert!(!served_on(op, full), "label {op}");
        }
    }

    fn admit(msg: &IpcMessage, badge: u64) -> Result<(Minter, MinterRequest), u64>
    {
        let msg = IpcMessage { badge, ..*msg };
        let admitted = crate::gate::gate_with(&MINTER_TABLE, &msg, |_| {})
            .map_err(|refused| refused.refusal().code())?;
        decode_minter(&admitted)
    }

    fn session(slot: u16, generation: u32) -> SessionId
    {
        SessionId { slot, generation }
    }

    // Defect caught: a minter label served on a client badge, or a client
    // label taken for a minter label.
    #[test]
    fn minter_labels_are_served_on_the_minter_kind_alone()
    {
        let mount = authority_badge(MOUNT_AUTHORITY);
        for label in MINTER_LABELS
        {
            assert!(is_minter_label(label));
            assert!(!served_on(label, mount));
            assert!(!served_on(label, SESSION_MINTER_BADGE));
            let refused = admit(&IpcMessage::new(label), mount);
            assert_eq!(
                refused,
                Err(crate::gate::Refusal::WrongKind.code()),
                "label {label}"
            );
        }
        for op in 0..20
        {
            assert!(!is_minter_label(op), "label {op}");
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
