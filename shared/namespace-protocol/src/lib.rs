// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/namespace-protocol/src/lib.rs

//! Shared namespace-protocol implementation.
//!
//! This crate owns the security-relevant code path that every namespace server runs: IPC dispatch,
//! name validation, rights composition, per-entry visibility filtering at `NS_LOOKUP` and
//! `NS_READDIR`, and node-cap minting via `cap_derive_badge`. Storage backends — fatfs, future
//! ext4, tmpfs, vfsd's synthetic root — implement [`NamespaceBackend`], run an `ipc::serve` receive
//! loop on their namespace endpoint, gate each request on their table, and pass each admitted
//! `NS_*` request through [`dispatch_request`] as a [`NodeRequest`], which leaves the reply for
//! that loop's next receive to send. They do not re-implement namespace
//! semantics or access checks. The model is documented in `docs/namespace-model.md`.

#![cfg_attr(feature = "rustc-dep-of-std", feature(no_core))]
#![cfg_attr(
    feature = "rustc-dep-of-std",
    expect(
        internal_features,
        reason = "`no_core` is an internal feature, needed to build as a dependency of std"
    )
)]
#![cfg_attr(not(feature = "rustc-dep-of-std"), no_std)]
#![cfg_attr(feature = "rustc-dep-of-std", no_core)]

#[cfg(feature = "rustc-dep-of-std")]
extern crate rustc_std_workspace_core as core;

// Cargo records no source file of a `-Z build-std` unit, only the environment variables it
// reads: reading xtask's digest of the sources of every crate std depends on makes a change to
// any of them rebuild this unit (docs/build-system.md § Build Output: the Sysroot).
#[cfg(feature = "rustc-dep-of-std")]
const _: &str = core::env!("SERAPH_STD_DEPS_DIGEST");

#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

pub mod badge;
pub mod client;
pub mod driver;
pub mod forward;
pub mod name;
#[cfg(any(test, kani, fuzzing))]
pub mod property;
pub mod rights;
pub mod wire;

pub use badge::{
    KIND_ID_BITS, KIND_ID_MASK, NODE_ID_BITS, NODE_ID_MASK, NodeId, OPEN_INSTANCE, OpenRef,
    SESSION, is_kind_flagged, pack, pack_open, pack_session, session_id,
};
pub use forward::{ForwardedWalk, forward_rights_word};
pub use name::{MAX_NAME_LEN, MIN_NAME_LEN, NameError, validate_name};
pub use rights::{NamespaceRights, RIGHTS_BITS, RIGHTS_MASK};
pub use wire::NsError;

/// Longest path, in bytes, one `NS_LOOKUP` request carries: the request's
/// data words after its rights word (`README.md` § `NS_LOOKUP`). A client
/// walking a longer path splits it at a component boundary
/// ([`client::PathWalk`]).
pub const MAX_LOOKUP_PATH_LEN: usize = (syscall_abi::MSG_DATA_WORDS_MAX - 1) * 8;

/// What a node is: a directory, a regular file, or a rendezvous node (a
/// socket or a FIFO) of a filesystem that holds them.
///
/// The kernel layer holds no notion of directory or file; this
/// distinction is server-private and surfaces to clients via
/// `NS_LOOKUP` / `NS_STAT` / `NS_READDIR` replies.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
#[repr(u64)]
pub enum NodeKind
{
    /// A regular file: `NS_STAT` and the `FS_*` file labels (see
    /// `shared/namespace-protocol/README.md` § Rights).
    File = 0,
    /// A directory: `NS_LOOKUP`, `NS_READDIR`, `NS_STAT`, and the
    /// `MUTATE_DIR` labels.
    Dir = 1,
    /// A socket: `NS_STAT` and `FS_CONNECT`.
    Socket = 2,
    /// A FIFO: `NS_STAT`, `FS_OPEN_FIFO_READ` and `FS_OPEN_FIFO_WRITE`.
    Fifo = 3,
}

impl NodeKind
{
    /// Every kind, by its wire value.
    pub const ALL: [Self; 4] = [Self::File, Self::Dir, Self::Socket, Self::Fifo];

    /// The kind whose wire value is `word`; `None` for a value no kind has.
    #[must_use]
    pub const fn from_word(word: u64) -> Option<Self>
    {
        match word
        {
            0 => Some(Self::File),
            1 => Some(Self::Dir),
            2 => Some(Self::Socket),
            3 => Some(Self::Fifo),
            _ => None,
        }
    }
}

/// Attribute snapshot for a node, returned by `NS_STAT`.
///
/// `mtime_us` is best-effort and may be zero on backends that do not
/// track modification time. `size` is in bytes for files; the backend
/// chooses the meaning for directories (typically zero).
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct NodeStat
{
    /// Size in bytes (file) or backend-defined value (directory).
    pub size: u64,
    /// Modification time in microseconds since the system epoch.
    /// Best-effort; zero if the backend does not track it.
    pub mtime_us: u64,
    /// The node's kind: a file, a directory, a socket or a FIFO.
    pub kind: NodeKind,
}

/// One entry in a directory, as surfaced by `NS_READDIR`.
///
/// The name is carried inline as a fixed-capacity byte buffer so that
/// the iteration can be no-alloc on the backend side. Names are not
/// validated server-side; clients validate the names they receive.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct EntryName
{
    bytes: [u8; MAX_NAME_LEN],
    len: u8,
    /// The entry's kind: a file, a directory, a socket or a FIFO.
    pub kind: NodeKind,
    /// Rights the caller's directory cap MUST hold for this entry to be
    /// enumerated; the same mask [`NamespaceBackend::lookup`] reports in
    /// [`EntryView::visible_requires`] for the entry.
    pub visible_requires: NamespaceRights,
}

impl EntryName
{
    /// Construct an [`EntryName`] from `name`, `kind`, and the entry's
    /// `visible_requires` mask. Returns `None` if `name` exceeds
    /// [`MAX_NAME_LEN`].
    #[must_use]
    pub fn new(name: &[u8], kind: NodeKind, visible_requires: NamespaceRights) -> Option<Self>
    {
        let mut bytes = [0u8; MAX_NAME_LEN];
        // `None` when `name` is longer than the `MAX_NAME_LEN`-byte buffer.
        bytes.get_mut(..name.len())?.copy_from_slice(name);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "range-safe: `name.len() <= MAX_NAME_LEN` (255), which fits u8"
        )]
        let len = name.len() as u8;
        Some(Self {
            bytes,
            len,
            kind,
            visible_requires,
        })
    }

    /// Returns the name's bytes (length-prefixed view of the inline buffer).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8]
    {
        // `len` is at most `MAX_NAME_LEN` by construction (`new`), so the
        // empty fallback is never taken.
        self.bytes.get(..usize::from(self.len)).unwrap_or_default()
    }
}

/// Where the cap returned by `NS_LOOKUP` for a directory entry comes from.
///
/// `Local` entries are minted on this server's namespace endpoint via
/// `cap_derive_badge` against the entry's stored [`NodeId`] (the common
/// case). `External` entries mint a fresh badged SEND via
/// `cap_derive_badge` on the peer's stored unbadged namespace endpoint
/// (the mount-point case). `Forwarded` entries mint nothing here: the walk
/// goes on in the server that minted the entry's capability.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum EntryTarget
{
    /// Backend-internal node — the cap returned by `NS_LOOKUP` is
    /// freshly minted on this server's namespace endpoint.
    Local(NodeId),
    /// A mount point: the entry resolves into a *different* server's
    /// namespace (a child filesystem mounted under this directory).
    ///
    /// The cap returned by `NS_LOOKUP` is a fresh badged SEND minted on
    /// `endpoint` at `node`, carrying the composed
    /// `parent ∩ max_rights ∩ requested` rights — identical attenuation
    /// to a [`Local`](Self::Local) entry, applied across the mount
    /// boundary. The composing backend stores the peer's *unbadged*
    /// namespace endpoint, never a pre-badged cap: the kernel forbids
    /// re-badging an already-badged cap (`SYS_CAP_DERIVE` rejects
    /// a badged source), so attenuation can only cross the mount by
    /// minting afresh from the endpoint.
    External
    {
        /// Unbadged SEND on the peer server's namespace endpoint, held
        /// by this server and never handed out directly.
        endpoint: u64,
        /// Peer-side node the mount resolves to (`NodeId::ROOT` for a
        /// whole-filesystem mount).
        node: NodeId,
    },
    /// A forwarded entry: a node cap another server minted, to which a walk
    /// that reaches the entry is forwarded (`README.md` § Forwarded entries).
    ///
    /// The walk stops at the entry, and the components after it, none when
    /// the entry is the last, go to `cap` in one `NS_FORWARD` request, which
    /// walks them as a cap of the rights composed for the entry would. The
    /// reply's cap is the other server's, minted by it at those rights within
    /// its own badge's, so this server serves the entry's name and never its
    /// contents. A backend with forwarded entries dispatches through
    /// [`dispatch_request_or_forward`], whose server makes the call;
    /// [`dispatch_request`] answers a walk that reaches one
    /// [`NsError::NotSupported`].
    Forwarded
    {
        /// The node cap, held by this server and never handed out.
        cap: u64,
    },
}

/// Per-entry directory record returned by [`NamespaceBackend::lookup`].
///
/// The protocol crate composes the caller's rights, the entry's
/// `max_rights` ceiling, and `visible_requires` filter to decide
/// whether the entry is visible and what rights the minted child cap
/// receives.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct EntryView
{
    /// Where the cap returned to the caller originates.
    pub target: EntryTarget,
    /// The entry's kind: a file, a directory, a socket or a FIFO.
    pub kind: NodeKind,
    /// Best-effort cached file size; zero for directories.
    pub size_hint: u64,
    /// Ceiling on rights any child cap minted for this entry can carry.
    /// Independent of the parent directory's rights.
    pub max_rights: NamespaceRights,
    /// Rights the caller's directory cap MUST hold for this entry to
    /// be visible at lookup or readdir.
    pub visible_requires: NamespaceRights,
}

/// Reply payload returned by [`NamespaceBackend::read_memory`].
///
/// `memory_cap` is a single-page Memory cap with `MAP` rights
/// (read-only mapping authority) covering a page of the reply's own, which
/// holds a copy of the file's bytes and zeros elsewhere, never a page the
/// backend keeps for itself or lent another caller. The cookie value echoes the
/// caller-supplied request cookie unchanged. `bytes_valid` is bounded
/// by file end, the current backend cluster boundary, and the page
/// tail. Both it and `memory_data_offset` are at most a page, so their
/// `u32` width never truncates.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct MemoryReply
{
    /// Single-page Memory cap (`MAP` rights) covering the page lent.
    pub memory_cap: u64,
    /// Bytes of valid file content starting at `memory_data_offset`.
    pub bytes_valid: u32,
    /// Byte offset within the returned page at which valid content
    /// for the requested file offset begins.
    pub memory_data_offset: u32,
    /// Release cookie echoed from the request.
    pub cookie: u64,
}

/// Storage backend trait implemented by every namespace server.
///
/// [`dispatch_request`] calls these methods after running the
/// protocol's wire decode and rights / name checks, filters what
/// `lookup` and `readdir_entry` return by visibility, and mints child
/// caps; backends own only their storage layer and never the wire
/// surface or the access-control checks.
pub trait NamespaceBackend
{
    /// Look up `name` within the directory identified by `dir`.
    ///
    /// # Errors
    ///
    /// Returns [`NsError::NotFound`] when the name is absent, and
    /// other [`NsError`] variants for backend-defined failures
    /// (storage I/O, malformed on-disk metadata, …).
    fn lookup(&mut self, dir: NodeId, name: &[u8]) -> Result<EntryView, NsError>;

    /// Return the entry at zero-based backend index `idx` within `dir`,
    /// hidden entries included; `Ok(None)` past the last entry produces
    /// `END_OF_DIR`. When [`Self::may_hide_entries`] is `false`, `NS_READDIR`
    /// calls this once with the client-supplied index, which must then
    /// equal the visible index (a hidden entry returned there makes the
    /// crate fall back to the scan); otherwise it scans from index 0 per
    /// request and itself skips the entries whose `visible_requires` the
    /// caller lacks.
    ///
    /// # Errors
    ///
    /// Returns [`NsError`] variants for backend-defined failures. A client
    /// reads [`NsError::InvalidOffset`]'s code as `END_OF_DIR`, so `NS_READDIR`
    /// answers `IoError` in its place.
    fn readdir_entry(&mut self, dir: NodeId, idx: u32) -> Result<Option<EntryName>, NsError>;

    /// Whether any entry of `dir` may carry a non-empty
    /// `visible_requires`. A backend returns `false` only when no entry
    /// of `dir` is hidden from any caller; `NS_READDIR` then serves index
    /// `idx` with one [`Self::readdir_entry`] call instead of scanning
    /// the directory from index 0 to skip hidden entries. The default,
    /// `true`, is always correct.
    fn may_hide_entries(&mut self, _dir: NodeId) -> bool
    {
        true
    }

    /// Whether an `NS_LOOKUP` walk that reached `dir` through one of this
    /// backend's own entries may look the walk's next component up in `dir`.
    /// A backend returns `false` for a directory whose lookups another
    /// dispatcher may answer, such as a vfsd synthetic node with a
    /// fall-through: the walk then ends at `dir` and returns its cap, and the
    /// client sends the rest of its path to that cap, as a separate request
    /// would reach it. The default, `true`, is correct for a backend that
    /// serves every lookup in each of its directories itself.
    fn continues_walk(&mut self, _dir: NodeId) -> bool
    {
        true
    }

    /// Return attribute snapshot for `node`, of any kind.
    ///
    /// # Errors
    ///
    /// Returns [`NsError`] variants for backend-defined failures.
    fn stat(&mut self, node: NodeId) -> Result<NodeStat, NsError>;

    /// Inline read up to `max_len` bytes from `file` at `offset` into
    /// `dst`, returning the number of bytes actually written.
    ///
    /// # Errors
    ///
    /// Returns [`NsError::InvalidOffset`] for offsets past EOF, and
    /// other [`NsError`] variants for backend-defined failures.
    fn read_inline(
        &mut self,
        file: NodeId,
        offset: u64,
        max_len: usize,
        dst: &mut [u8],
    ) -> Result<usize, NsError>;

    /// Memory-cap read: return a Memory cap covering a page that holds `file`'s
    /// bytes at `offset`, with `cookie` recorded for its release.
    ///
    /// # Errors
    ///
    /// Returns [`NsError::InvalidCookie`] for malformed cookies and
    /// other [`NsError`] variants for backend-defined failures.
    fn read_memory(
        &mut self,
        file: NodeId,
        offset: u64,
        cookie: u64,
    ) -> Result<MemoryReply, NsError>;

    /// Best-effort release of a previously-issued page for `file`
    /// keyed by `cookie`. A cookie not currently outstanding is silently
    /// ignored.
    fn release_memory(&mut self, file: NodeId, cookie: u64);

    /// Best-effort cleanup hint when a holder is closing its cap on
    /// `node`. Cap revocation is the authoritative lifetime notification;
    /// `close` allows backends to drop cached state opportunistically.
    fn close(&mut self, node: NodeId);
}

/// The namespace operations, the `NS_*` labels, which [`dispatch_request`]
/// serves for every namespace server.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum NodeOp
{
    /// `ns_labels::NS_LOOKUP`.
    Lookup,
    /// `ns_labels::NS_FORWARD`.
    Forward,
    /// `ns_labels::NS_STAT`.
    Stat,
    /// `ns_labels::NS_READDIR`.
    Readdir,
}

/// An `NS_*` request the server's request gate admitted, as the dispatcher
/// reads it: the operation, the node and the rights the badge names, the
/// label's packed length, and the data words.
///
/// The gate (`ipc::gate`) is the only source of one, so no request reaches
/// the dispatcher that a table's row did not admit.
#[derive(Copy, Clone, Debug)]
pub struct NodeRequest<'m>
{
    op: NodeOp,
    node: NodeId,
    rights: NamespaceRights,
    label: u64,
    words: &'m [u64],
    data: &'m [u8],
}

impl<'m> NodeRequest<'m>
{
    /// The request `admitted` as the namespace operation `op`, the one its
    /// row names.
    ///
    /// A badge with a kind flag (`README.md` § Badge shape) names no node: its
    /// low bits are an open or session id. It is read as holding no right, so
    /// the request is refused whatever it asks. An open's `NS_STAT`, the one
    /// `NS_*` request [`driver::TABLE`] admits on such a badge, goes through
    /// [`Self::resolved`].
    #[must_use]
    pub fn new<Op: Copy>(op: NodeOp, admitted: &ipc::gate::Admitted<'m, Op>) -> Self
    {
        let (node, held) = badge::unpack(admitted.badge());
        let rights = if is_kind_flagged(admitted.badge())
        {
            NamespaceRights::NONE
        }
        else
        {
            held
        };
        Self {
            op,
            node,
            rights,
            label: admitted.label(),
            words: admitted.words(),
            data: admitted.data_bytes(),
        }
    }

    /// The request `admitted` as the namespace operation `op` on `node`, the
    /// node its cap leads to, with the rights its badge holds: for a server
    /// that keeps opens. The server resolves the node ([`driver::holder`]), a
    /// node cap's from the badge and an open cap's from the open, which it
    /// alone knows; a request on an open that is not live is answered
    /// [`driver::dead_open`].
    #[must_use]
    pub fn resolved<Op: Copy>(
        op: NodeOp,
        node: NodeId,
        admitted: &ipc::gate::Admitted<'m, Op>,
    ) -> Self
    {
        let (_, rights) = badge::unpack(admitted.badge());
        Self {
            op,
            node,
            rights,
            label: admitted.label(),
            words: admitted.words(),
            data: admitted.data_bytes(),
        }
    }

    /// The operation the request's row names.
    #[must_use]
    pub const fn op(&self) -> NodeOp
    {
        self.op
    }

    /// The node the request's badge names.
    #[must_use]
    pub const fn node(&self) -> NodeId
    {
        self.node
    }

    /// The rights the request acts with.
    #[must_use]
    pub const fn rights(&self) -> NamespaceRights
    {
        self.rights
    }

    /// The first data word: zero when the request carries none.
    #[must_use]
    pub fn first_word(&self) -> u64
    {
        self.words.first().copied().unwrap_or(0)
    }

    /// The path an `NS_LOOKUP`, or an `NS_FORWARD` that carries one, walks,
    /// as the request carries it. `None` for a request of another operation,
    /// and for one without a path of a length the dispatcher walks: an
    /// `NS_FORWARD` of the node itself, or a path longer than
    /// [`MAX_LOOKUP_PATH_LEN`] or than the request's data.
    ///
    /// The components are not checked: the server that resolves the walk
    /// checks every one before it walks any ([`dispatch_request`]), so a
    /// server that relays the walk leaves the check to that one.
    #[must_use]
    pub fn walk(&self) -> Option<&'m [u8]>
    {
        matches!(self.op, NodeOp::Lookup | NodeOp::Forward)
            .then(|| request_path(self.label, self.data))
            .flatten()
    }

    /// The `NS_FORWARD` with which a server relays the walk to another
    /// server's cap, however wide that cap: the same path, walked with the
    /// caller's rights ([`forward::relay_rights_word`]). `None` where
    /// [`Self::walk`] is, and for an `NS_FORWARD` whose rights word sets a
    /// reserved bit; the dispatcher answers either.
    #[must_use]
    pub fn relay(&self) -> Option<ipc::IpcMessage>
    {
        let path = self.walk()?;
        let word = forward::relay_rights_word(self.label, self.rights, self.first_word()).ok()?;
        Some(
            ipc::IpcMessage::builder(ipc::ns_labels::NS_FORWARD | ((path.len() as u64) << 16))
                .word(0, word)
                .bytes(1, path)
                .build(),
        )
    }

    /// The path of a request that walks one: the `/`-separated components,
    /// each of which passes [`validate_name`].
    ///
    /// # Errors
    ///
    /// As [`lookup_path`].
    fn path(&self) -> Result<&'m [u8], WalkError>
    {
        lookup_path(self.label, self.data)
    }
}

/// Serve a single admitted namespace request and reply on its behalf.
///
/// Decodes the request's wire shape per `ns_labels::*`, applies the
/// caller-rights / visibility / name-validation checks documented in
/// `docs/namespace-model.md`, calls into `backend` for the underlying
/// storage operation, mints child caps from `namespace_endpoint` via
/// `cap_derive_badge`, and leaves the reply in `reply` for the caller's
/// loop to send with its next receive (`ipc::serve`).
///
/// Each namespace server owns its own receive loop — the receive
/// surface is not bundled here because every realistic backend
/// multiplexes other protocol layers on the same endpoint (filesystems
/// receive their service-level and file-IO opcodes alongside `NS_*`;
/// composers like vfsd interpose synthetic-tree fast-paths before
/// dispatch). A server gates each message on its table, passes an admitted
/// `NS_*` request here ([`NodeRequest::new`], [`NodeRequest::resolved`]) and
/// handles every other operation itself. Backends do not see the wire layer —
/// they only see decoded `NodeId` / `&[u8]` / `u64` arguments.
///
/// The rights each operation asks are checked here as well as by a table
/// that asks them of the badge ([`driver::TABLE`]), since a server whose own
/// table decides more than one protocol's badges asks no namespace right in
/// its row. No `NS_*` row admits a capability, so the gate deletes every
/// one such a request carries.
///
/// A walk that reaches a forwarded entry ([`EntryTarget::Forwarded`]) is
/// answered [`NsError::NotSupported`] at the entry's component: a backend
/// that holds forwarded entries dispatches through
/// [`dispatch_request_or_forward`].
pub fn dispatch_request<B: NamespaceBackend>(
    backend: &mut B,
    request: &NodeRequest<'_>,
    namespace_endpoint: u64,
    reply: &mut ipc::serve::Reply,
)
{
    // An `NS_LOOKUP` reply's cap is minted for the caller and kept by no
    // one, so a reply that is not delivered deletes it.
    reply.set_or_delete_caps(request_reply(backend, request, namespace_endpoint));
}

/// [`dispatch_request`] for a backend that holds forwarded entries
/// ([`EntryTarget::Forwarded`]): a request whose walk reaches one leaves no
/// reply and returns the walk to forward. The server calls
/// [`ForwardedWalk::cap`] with [`ForwardedWalk::request`] itself, with the
/// bound on the call's time its own and no lock held across the call, and
/// passes the outcome to [`ForwardedWalk::reply`], which leaves the reply in
/// `reply`. Every other request is answered as [`dispatch_request`] answers
/// it, and returns `None`.
#[must_use = "a forwarded walk is answered only by its `reply`"]
pub fn dispatch_request_or_forward<'m, B: NamespaceBackend>(
    backend: &mut B,
    request: &NodeRequest<'m>,
    namespace_endpoint: u64,
    reply: &mut ipc::serve::Reply,
) -> Option<ForwardedWalk<'m>>
{
    match request_answer(backend, request, namespace_endpoint)
    {
        Answer::Reply(msg) =>
        {
            reply.set_or_delete_caps(msg);
            None
        }
        Answer::Forward(walk) => Some(walk),
    }
}

/// What a request leaves for its server: a reply, or a walk to forward.
#[expect(
    clippy::large_enum_variant,
    reason = "the crate is no_std with no allocator to box the reply in, and an answer lives for \
              one return: from the dispatch to the reply slot or the forward"
)]
enum Answer<'m>
{
    Reply(ipc::IpcMessage),
    Forward(ForwardedWalk<'m>),
}

/// The reply [`dispatch_request`] leaves for `request`, for a server that may
/// not send it: one whose backend found it must do more before it can answer
/// serves the request again, and sets a turn's one reply
/// ([`ipc::serve::Reply::set`]) from the last answer. The caller owns the
/// caps of the reply, and deletes those of one it does not send.
#[must_use = "the reply's caps are the caller's to send or delete"]
pub fn request_reply<B: NamespaceBackend>(
    backend: &mut B,
    request: &NodeRequest<'_>,
    namespace_endpoint: u64,
) -> ipc::IpcMessage
{
    match request_answer(backend, request, namespace_endpoint)
    {
        Answer::Reply(msg) => msg,
        Answer::Forward(walk) => walk.unserved(),
    }
}

/// What [`dispatch_request_or_forward`] leaves for `request`.
fn request_answer<'m, B: NamespaceBackend>(
    backend: &mut B,
    request: &NodeRequest<'m>,
    namespace_endpoint: u64,
) -> Answer<'m>
{
    match request.op
    {
        NodeOp::Lookup => handle_lookup(backend, request, namespace_endpoint),
        NodeOp::Forward => forward_answer(backend, request, namespace_endpoint),
        NodeOp::Stat => Answer::Reply(handle_stat(backend, request)),
        NodeOp::Readdir => Answer::Reply(handle_readdir(backend, request)),
    }
}

/// Decode an `NS_LOOKUP` request's `caller_requested` word into a
/// [`NamespaceRights`] mask. The `0xFFFF` sentinel means "everything
/// I'm allowed"; any other value is taken as a rights mask with every
/// bit outside [`rights::DEFINED_MASK`] (reserved and out-of-field)
/// cleared.
///
/// Shared between [`handle_lookup`] and [`forward::relay_rights_word`] so
/// the two paths cannot drift on the sentinel's meaning.
#[must_use]
pub(crate) fn decode_caller_requested(raw_req: u64) -> NamespaceRights
{
    if raw_req == 0xFFFF
    {
        NamespaceRights::ALL
    }
    else
    {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "range-safe: masking to RIGHTS_MASK (24 bits) fits u32"
        )]
        let bits = (raw_req as u32) & RIGHTS_MASK;
        NamespaceRights::from_raw(bits)
    }
}

/// Where an `NS_LOOKUP` walk ended: the entry its last consumed component
/// names, the rights composed for that entry, and the number of components
/// consumed.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
struct WalkEnd
{
    entry: EntryView,
    rights: NamespaceRights,
    consumed: u64,
}

/// A failed `NS_LOOKUP`: the error and the zero-based index, in the
/// request's path, of the component it failed at.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
struct WalkError
{
    error: NsError,
    component: u64,
}

impl WalkError
{
    /// The error reply: the error's label, and the component's index in
    /// `data[0]`.
    fn reply(self) -> ipc::IpcMessage
    {
        ipc::IpcMessage::builder(self.error.as_label())
            .word(0, self.component)
            .build()
    }
}

fn handle_lookup<'m, B: NamespaceBackend>(
    backend: &mut B,
    request: &NodeRequest<'m>,
    namespace_endpoint: u64,
) -> Answer<'m>
{
    if !request.rights.contains(rights::LOOKUP)
    {
        return Answer::Reply(ipc::IpcMessage::new(NsError::PermissionDenied.as_label()));
    }
    let caller_requested = decode_caller_requested(request.first_word());
    walk_answer(
        backend,
        request,
        request.rights,
        caller_requested,
        namespace_endpoint,
    )
}

/// The answer to an `NS_FORWARD` request: the walk of its path from the
/// addressed node as a cap of the badge's rights within the request's bound
/// would make it, requesting the request's rights; with no path, the cap of
/// the addressed node itself at those rights (`README.md` § `NS_FORWARD`).
fn forward_answer<'m, B: NamespaceBackend>(
    backend: &mut B,
    request: &NodeRequest<'m>,
    namespace_endpoint: u64,
) -> Answer<'m>
{
    match forward::forward_start(request.label, request.rights, request.first_word())
    {
        Err(error) => Answer::Reply(ipc::IpcMessage::new(error.as_label())),
        Ok(forward::ForwardStart::Node(rights)) =>
        {
            Answer::Reply(node_reply(namespace_endpoint, request.node, rights))
        }
        Ok(forward::ForwardStart::Walk { acting, requested }) =>
        {
            walk_answer(backend, request, acting, requested, namespace_endpoint)
        }
    }
}

/// The reply of an `NS_FORWARD` with no path: the cap of `node` itself at
/// `rights`, with no kind, no size hint and consumed 0, since no entry was
/// walked.
fn node_reply(namespace_endpoint: u64, node: NodeId, rights: NamespaceRights) -> ipc::IpcMessage
{
    match mint_node_cap(namespace_endpoint, node, rights)
    {
        Ok(cap) => ipc::IpcMessage::builder(0)
            .word(0, 0)
            .word(1, 0)
            .word(2, 0)
            .cap(cap)
            .build(),
        Err(error) => ipc::IpcMessage::new(error.as_label()),
    }
}

/// The answer to a walk of `request`'s path from the node it addresses, held
/// with `dir_rights`, requesting `requested`: the cap of the entry the walk ends at, minted
/// here, or the walk to forward when that entry is a forwarded one.
fn walk_answer<'m, B: NamespaceBackend>(
    backend: &mut B,
    request: &NodeRequest<'m>,
    dir_rights: NamespaceRights,
    requested: NamespaceRights,
    namespace_endpoint: u64,
) -> Answer<'m>
{
    let walked = request.path().and_then(|path| {
        walk_path(backend, request.node, dir_rights, path, requested).map(|end| (path, end))
    });
    let (path, end) = match walked
    {
        Ok(walked) => walked,
        Err(err) => return Answer::Reply(err.reply()),
    };
    let (endpoint, node) = match end.entry.target
    {
        EntryTarget::Local(node) => (namespace_endpoint, node),
        // Mount-boundary crossing: the badge is derived from the peer's
        // unbadged endpoint, rather than copied from a pre-badged mount cap,
        // because the kernel forbids re-badging an already-badged cap
        // (`SYS_CAP_DERIVE` with a badge rejects a badged source), so a stored badged
        // cap could only ever be copied at its original full rights.
        EntryTarget::External { endpoint, node } => (endpoint, node),
        EntryTarget::Forwarded { cap } =>
        {
            return Answer::Forward(ForwardedWalk::new(cap, path, &end));
        }
    };
    Answer::Reply(entry_reply(endpoint, node, &end))
}

/// The reply of a walk that ended at `end`, an entry on `node` of the
/// unbadged `endpoint`: the cap minted for it, with its kind, size hint and
/// the components consumed.
fn entry_reply(endpoint: u64, node: NodeId, end: &WalkEnd) -> ipc::IpcMessage
{
    match mint_node_cap(endpoint, node, end.rights)
    {
        Ok(cap) => ipc::IpcMessage::builder(0)
            .word(0, end.entry.kind as u64)
            .word(1, end.entry.size_hint)
            .word(2, end.consumed)
            .cap(cap)
            .build(),
        Err(error) =>
        {
            let component = end.consumed.saturating_sub(1);
            WalkError { error, component }.reply()
        }
    }
}

/// The path of an `NS_LOOKUP` request with `label` and the data bytes
/// `data`: its `/`-separated components, each
/// of which passes [`validate_name`].
///
/// # Errors
///
/// [`NsError::InvalidName`] at component 0 when the label's length is zero,
/// longer than [`MAX_LOOKUP_PATH_LEN`], or longer than the request's data;
/// at the first component that fails [`validate_name`] (an empty one, from a
/// leading, trailing or doubled `/`, included) otherwise.
fn lookup_path(label: u64, data: &[u8]) -> Result<&[u8], WalkError>
{
    let path = request_path(label, data).ok_or(WalkError {
        error: NsError::InvalidName,
        component: 0,
    })?;
    path_components(path)?;
    Ok(path)
}

/// Check each `/`-separated component of `path` as [`validate_name`] does,
/// scanning the path one character at a time.
///
/// # Errors
///
/// [`NsError::InvalidName`] at the first component that fails
/// [`validate_name`] (an empty one, from a leading, trailing or doubled `/`,
/// included).
pub(crate) fn path_components(path: &[u8]) -> Result<(), WalkError>
{
    let mut scan = PathScan::START;
    let mut rest = path;
    while !rest.is_empty()
    {
        let width;
        (scan, width) = scan.step(rest)?;
        rest = rest.get(width..).unwrap_or_default();
    }
    scan.finish()
}

/// Where a scan of an `NS_LOOKUP` path, one character at a time, stands:
/// the index of the component being scanned, and the scan of its name so
/// far.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) struct PathScan
{
    /// The index of the component being scanned.
    pub(crate) component: u64,
    /// The scan of that component's name so far.
    pub(crate) name: name::NameScan,
}

impl PathScan
{
    /// The scan of no byte: at the start of component 0.
    pub(crate) const START: Self = Self {
        component: 0,
        name: name::NameScan::START,
    };

    /// Scan the character `rest` starts with: a `/` ends the component,
    /// whose name is then judged, and starts the next; any other character
    /// is scanned into the component's name. Answers the scan after it and
    /// its width.
    ///
    /// # Errors
    ///
    /// [`NsError::InvalidName`] at the component when the character, or the
    /// name a `/` ends, fails [`validate_name`]'s rules.
    pub(crate) fn step(self, rest: &[u8]) -> Result<(Self, usize), WalkError>
    {
        let at = |_| WalkError {
            error: NsError::InvalidName,
            component: self.component,
        };
        if rest.first() == Some(&b'/')
        {
            self.name.finish().map_err(at)?;
            // A path holds at most `MAX_LOOKUP_PATH_LEN` components, so the
            // count does not saturate.
            let next = Self {
                component: self.component.saturating_add(1),
                name: name::NameScan::START,
            };
            return Ok((next, 1));
        }
        let (name, width) = self.name.step(rest).map_err(at)?;
        Ok((
            Self {
                component: self.component,
                name,
            },
            width,
        ))
    }

    /// Judge the last component's name at the path's end.
    ///
    /// # Errors
    ///
    /// [`NsError::InvalidName`] at the component when its name fails
    /// [`validate_name`]'s rules.
    pub(crate) fn finish(self) -> Result<(), WalkError>
    {
        self.name.finish().map_err(|_| WalkError {
            error: NsError::InvalidName,
            component: self.component,
        })
    }
}

/// The path bytes of an `NS_LOOKUP` request with `label` and the data bytes
/// `data`: the `path_len` bytes after the rights word, `path_len` being
/// the label's bits 16..32. `None` when `path_len` is zero, longer than
/// [`MAX_LOOKUP_PATH_LEN`], or longer than the data after the rights word.
fn request_path(label: u64, data: &[u8]) -> Option<&[u8]>
{
    let path_len = ((label >> 16) & 0xFFFF) as usize;
    // The rights word takes data bytes 0..8; the path starts at byte 8.
    data.get(8..)
        .and_then(|rest| rest.get(..path_len))
        .filter(|_| path_len != 0 && path_len <= MAX_LOOKUP_PATH_LEN)
}

/// Walk `path` from directory `dir`, which the caller holds with
/// `dir_rights`, applying at each component the checks a separate
/// `NS_LOOKUP` of that component applies: the parent must hold `LOOKUP`,
/// the backend resolves the name, and [`compose_lookup_rights`] filters
/// visibility and composes the entry's rights, which are the parent rights of
/// the next component.
///
/// The walk ends at the last component; at an entry that is not
/// [`EntryTarget::Local`] (a mount point or a forwarded entry), whose next
/// components another server resolves;
/// and at a directory the backend does not continue walks into
/// ([`NamespaceBackend::continues_walk`]). A local entry that is not a
/// directory, with components left after it, fails the walk.
///
/// # Errors
///
/// The [`WalkError`] of the first component that fails:
/// [`NsError::PermissionDenied`] when its parent lacks `LOOKUP` or its
/// composed rights are empty, [`NsError::NotFound`] when it is absent or
/// hidden, [`NsError::NotADirectory`] when it is a local file with
/// components after it, and the backend's own error from
/// [`NamespaceBackend::lookup`].
fn walk_path<B: NamespaceBackend>(
    backend: &mut B,
    dir: NodeId,
    dir_rights: NamespaceRights,
    path: &[u8],
    caller_requested: NamespaceRights,
) -> Result<WalkEnd, WalkError>
{
    let mut parent = dir;
    let mut parent_rights = dir_rights;
    let mut component = 0u64;
    let mut names = path.split(|&b| b == b'/').peekable();
    while let Some(name) = names.next()
    {
        let at = |error| WalkError { error, component };
        if !parent_rights.contains(rights::LOOKUP)
        {
            return Err(at(NsError::PermissionDenied));
        }
        let entry = backend.lookup(parent, name).map_err(at)?;
        let rights = compose_lookup_rights(parent_rights, &entry, caller_requested).map_err(at)?;
        // A path holds at most `MAX_LOOKUP_PATH_LEN` components, so the count
        // does not saturate.
        let consumed = component.saturating_add(1);
        let end = WalkEnd {
            entry,
            rights,
            consumed,
        };
        let EntryTarget::Local(node) = entry.target
        else
        {
            return Ok(end);
        };
        if names.peek().is_none()
        {
            return Ok(end);
        }
        if entry.kind != NodeKind::Dir
        {
            return Err(at(NsError::NotADirectory));
        }
        if !backend.continues_walk(node)
        {
            return Ok(end);
        }
        parent = node;
        parent_rights = rights;
        component = consumed;
    }
    // `split` yields at least one item, so the loop returns before this.
    Err(WalkError {
        error: NsError::InvalidName,
        component: 0,
    })
}

/// Mint the cap a walk returns for `node` on the unbadged `endpoint`,
/// carrying `rights`: this server's namespace endpoint for a local node, a
/// peer's for an external one.
///
/// # Errors
///
/// [`NsError::OutOfResources`] when `cap_derive_badge` fails.
fn mint_node_cap(endpoint: u64, node: NodeId, rights: NamespaceRights) -> Result<u64, NsError>
{
    // SEND_GRANT lets the holder attach caps to IPC requests through the node
    // cap (e.g. the session cap that travels in `caps[0]` of `FS_OPEN`, or
    // `FS_WRITE_MEMORY`'s source page), across a mount as on this server. It
    // does not widen authority: the recipient still validates every received
    // cap. SEND-only would force the kernel to reject any cap-bearing IPC.
    syscall::cap_derive_badge(
        endpoint,
        syscall_abi::RIGHTS_EP_SEND_GRANT,
        pack(node, rights),
    )
    .map_err(|_| NsError::OutOfResources)
}

/// Visibility check and rights composition for an `NS_LOOKUP` hit.
///
/// Returns `parent_rights ∩ entry.max_rights ∩ caller_requested`.
///
/// # Errors
///
/// [`NsError::NotFound`] when `parent_rights` lacks a bit of the entry's
/// `visible_requires` (hidden entries are indistinguishable from absent
/// ones); [`NsError::PermissionDenied`] when the composed rights are
/// empty, whatever the node id: a cap with no rights can do nothing,
/// and refusing it also keeps the minted badge non-zero, as
/// `cap_derive_badge` requires.
fn compose_lookup_rights(
    parent_rights: NamespaceRights,
    entry: &EntryView,
    caller_requested: NamespaceRights,
) -> Result<NamespaceRights, NsError>
{
    if !parent_rights.contains(entry.visible_requires.raw())
    {
        return Err(NsError::NotFound);
    }
    let returned = parent_rights & entry.max_rights & caller_requested;
    if returned.is_empty()
    {
        return Err(NsError::PermissionDenied);
    }
    Ok(returned)
}

fn handle_stat<B: NamespaceBackend>(backend: &mut B, request: &NodeRequest<'_>) -> ipc::IpcMessage
{
    if !request.rights.contains(rights::STAT)
    {
        return ipc::IpcMessage::new(NsError::PermissionDenied.as_label());
    }
    match backend.stat(request.node)
    {
        Ok(stat) => ipc::IpcMessage::builder(0)
            .word(0, stat.size)
            .word(1, stat.mtime_us)
            .word(2, stat.kind as u64)
            .build(),
        Err(err) => ipc::IpcMessage::new(err.as_label()),
    }
}

fn handle_readdir<B: NamespaceBackend>(
    backend: &mut B,
    request: &NodeRequest<'_>,
) -> ipc::IpcMessage
{
    if !request.rights.contains(rights::READDIR)
    {
        return ipc::IpcMessage::new(NsError::PermissionDenied.as_label());
    }
    // An index beyond u32 cannot name an entry: no backend directory
    // holds 2^32 entries, so it is past the end.
    let Ok(idx) = u32::try_from(request.first_word())
    else
    {
        return ipc::IpcMessage::new(ipc::fs_labels::END_OF_DIR);
    };
    match nth_visible_entry(backend, request.node, request.rights, idx)
    {
        Ok(Some(entry)) =>
        {
            let name = entry.as_bytes();
            ipc::IpcMessage::builder(0)
                .word(0, entry.kind as u64)
                .word(1, name.len() as u64)
                .bytes(2, name)
                .build()
        }
        Ok(None) => ipc::IpcMessage::new(ipc::fs_labels::END_OF_DIR),
        // `InvalidOffset` has the code of `END_OF_DIR`, which would end the
        // client's listing as if it were whole.
        Err(NsError::InvalidOffset) => ipc::IpcMessage::new(NsError::IoError.as_label()),
        Err(err) => ipc::IpcMessage::new(err.as_label()),
    }
}

/// Return the `idx`-th entry of `dir` that a caller holding `rights` can
/// see, or `Ok(None)` past the last one.
///
/// Hidden entries (those whose `visible_requires` `rights` does not
/// contain) are skipped without contributing to the index, so the
/// client's index counts visible entries only and hidden and absent
/// entries are indistinguishable. When the backend reports that `dir`
/// hides nothing ([`NamespaceBackend::may_hide_entries`]), backend and
/// visible indices coincide and `idx` is served directly; otherwise the
/// scan restarts at backend index 0 on every request, so a full listing
/// costs O(n²) backend calls.
#[expect(
    clippy::large_stack_frames,
    reason = "the `EntryName`s (about 264 B each) of the `readdir_entry` results and the returned \
              `Result<Option<EntryName>, NsError>` temporaries; on its caller's stack, 32 KiB at \
              the smallest (a std service's main thread)"
)]
fn nth_visible_entry<B: NamespaceBackend>(
    backend: &mut B,
    dir: NodeId,
    rights: NamespaceRights,
    idx: u32,
) -> Result<Option<EntryName>, NsError>
{
    if !backend.may_hide_entries(dir)
    {
        match backend.readdir_entry(dir, idx)?
        {
            None => return Ok(None),
            Some(entry) if rights.contains(entry.visible_requires.raw()) =>
            {
                return Ok(Some(entry));
            }
            // A hidden entry contradicts the backend's report; the scan
            // below still enforces the filter.
            Some(_) =>
            {}
        }
    }
    let mut visible = 0u32;
    let mut backend_idx = 0u32;
    loop
    {
        let Some(entry) = backend.readdir_entry(dir, backend_idx)?
        else
        {
            return Ok(None);
        };
        if rights.contains(entry.visible_requires.raw())
        {
            if visible == idx
            {
                return Ok(Some(entry));
            }
            // `visible < idx` here, so the count cannot pass `u32::MAX`.
            visible = visible.saturating_add(1);
        }
        let Some(next) = backend_idx.checked_add(1)
        else
        {
            return Ok(None);
        };
        backend_idx = next;
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use super::*;

    /// The rows of a server whose table asks no namespace right and reads the
    /// badge in the gate's own layout, so that the dispatcher's own checks
    /// decide.
    const ROWS: [ipc::gate::Row<NodeOp>; 4] = [
        unchecked(NodeOp::Lookup, ipc::ns_labels::NS_LOOKUP),
        unchecked(NodeOp::Forward, ipc::ns_labels::NS_FORWARD),
        unchecked(NodeOp::Stat, ipc::ns_labels::NS_STAT),
        unchecked(NodeOp::Readdir, ipc::ns_labels::NS_READDIR),
    ];

    /// A row of `op` that admits any node cap and any count of words.
    const fn unchecked(op: NodeOp, opcode: u64) -> ipc::gate::Row<NodeOp>
    {
        ipc::gate::Row {
            op,
            opcode,
            mask: !(0xFFFF << 16),
            kind: ipc::badge::Kind::CLIENT,
            rights: ipc::gate::Need::Nothing,
            words: ipc::gate::Count::between(0, 64),
            caps: ipc::gate::Count::exactly(0),
        }
    }

    /// `msg` as an admitted request, the way a server passes it to the
    /// dispatcher.
    fn admitted(msg: &ipc::IpcMessage) -> NodeRequest<'_>
    {
        const TABLE: ipc::gate::Table<NodeOp, ipc::gate::BadgeLayout> =
            ipc::gate::Table::new(&ROWS);
        let request = ipc::gate::gate(&TABLE, msg).unwrap();
        NodeRequest::new(request.op(), &request)
    }

    #[test]
    fn entry_name_round_trips_through_as_bytes()
    {
        let n = EntryName::new(b"hello", NodeKind::File, NamespaceRights::NONE).unwrap();
        assert_eq!(n.as_bytes(), b"hello");
        assert_eq!(n.kind, NodeKind::File);
    }

    #[test]
    fn entry_name_rejects_oversize_input()
    {
        let too_long = [b'x'; MAX_NAME_LEN + 1];
        assert!(EntryName::new(&too_long, NodeKind::File, NamespaceRights::NONE).is_none());
    }

    #[test]
    fn entry_name_accepts_max_length_input()
    {
        let max = [b'x'; MAX_NAME_LEN];
        let n = EntryName::new(&max, NodeKind::Dir, NamespaceRights::NONE).unwrap();
        assert_eq!(n.as_bytes().len(), MAX_NAME_LEN);
        assert_eq!(n.kind, NodeKind::Dir);
    }

    #[test]
    fn node_kind_discriminants_are_stable_wire_values()
    {
        assert_eq!(NodeKind::File as u64, 0);
        assert_eq!(NodeKind::Dir as u64, 1);
    }

    fn entry(max: u32, visible_requires: u32) -> EntryView
    {
        EntryView {
            target: EntryTarget::Local(NodeId::ROOT),
            kind: NodeKind::File,
            size_hint: 0,
            max_rights: NamespaceRights::from_raw(max),
            visible_requires: NamespaceRights::from_raw(visible_requires),
        }
    }

    #[test]
    fn lookup_rights_are_intersection_of_parent_entry_and_request()
    {
        let parent = NamespaceRights::from_raw(rights::LOOKUP | rights::READ | rights::STAT);
        let e = entry(rights::READ | rights::STAT, 0);
        let requested = NamespaceRights::from_raw(rights::READ | rights::WRITE);
        assert_eq!(
            compose_lookup_rights(parent, &e, requested),
            Ok(NamespaceRights::from_raw(rights::READ))
        );
    }

    #[test]
    fn lookup_hides_entry_whose_visibility_the_parent_lacks()
    {
        let parent = NamespaceRights::from_raw(rights::LOOKUP | rights::READ);
        let e = entry(rights::READ, rights::ADMIN);
        assert_eq!(
            compose_lookup_rights(parent, &e, NamespaceRights::ALL),
            Err(NsError::NotFound)
        );
    }

    #[test]
    fn lookup_refuses_empty_composed_rights()
    {
        // A cap with no rights can do nothing, so none is minted.
        let parent = NamespaceRights::from_raw(rights::LOOKUP);
        let e = entry(rights::READ, 0);
        assert_eq!(
            compose_lookup_rights(parent, &e, NamespaceRights::ALL),
            Err(NsError::PermissionDenied)
        );
    }

    /// In-memory directory for the readdir visibility filter: backend
    /// index `i` is `entries[i]`, a `(name, visible_requires)` pair.
    struct ListDir
    {
        entries: &'static [(&'static [u8], u32)],
        /// Backend index at which `readdir_entry` fails, and its error.
        fail_at: Option<(u32, NsError)>,
        /// Value `may_hide_entries` reports.
        hides: bool,
    }

    impl NamespaceBackend for ListDir
    {
        fn lookup(&mut self, _dir: NodeId, _name: &[u8]) -> Result<EntryView, NsError>
        {
            Err(NsError::NotFound)
        }

        fn readdir_entry(&mut self, _dir: NodeId, idx: u32) -> Result<Option<EntryName>, NsError>
        {
            if let Some((at, error)) = self.fail_at
                && at == idx
            {
                return Err(error);
            }
            Ok(self.entries.get(idx as usize).map(|&(name, vis)| {
                EntryName::new(name, NodeKind::File, NamespaceRights::from_raw(vis)).unwrap()
            }))
        }

        fn may_hide_entries(&mut self, _dir: NodeId) -> bool
        {
            self.hides
        }

        fn stat(&mut self, _node: NodeId) -> Result<NodeStat, NsError>
        {
            Err(NsError::NotSupported)
        }

        fn read_inline(
            &mut self,
            _file: NodeId,
            _offset: u64,
            _max_len: usize,
            _dst: &mut [u8],
        ) -> Result<usize, NsError>
        {
            Err(NsError::NotSupported)
        }

        fn read_memory(
            &mut self,
            _file: NodeId,
            _offset: u64,
            _cookie: u64,
        ) -> Result<MemoryReply, NsError>
        {
            Err(NsError::NotSupported)
        }

        fn release_memory(&mut self, _file: NodeId, _cookie: u64) {}

        fn close(&mut self, _node: NodeId) {}
    }

    const MIXED_DIR: &[(&[u8], u32)] = &[(b"a", 0), (b"secret", rights::ADMIN), (b"b", 0)];

    /// Assert that a caller holding `rights` enumerates exactly
    /// `expected`, in order, and then reaches end-of-directory.
    fn assert_listing(rights: u32, expected: &[&[u8]])
    {
        let mut dir = ListDir {
            entries: MIXED_DIR,
            fail_at: None,
            hides: true,
        };
        let r = NamespaceRights::from_raw(rights);
        for (i, want) in (0u32..).zip(expected)
        {
            let got = nth_visible_entry(&mut dir, NodeId::ROOT, r, i)
                .unwrap()
                .unwrap();
            assert_eq!(got.as_bytes(), *want, "visible index {i}");
        }
        let past = u32::try_from(expected.len()).unwrap();
        assert!(
            nth_visible_entry(&mut dir, NodeId::ROOT, r, past)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn readdir_skips_hidden_entries_without_counting_them()
    {
        assert_listing(rights::READDIR, &[b"a", b"b"]);
    }

    #[test]
    fn readdir_lists_hidden_entries_to_a_caller_holding_their_rights()
    {
        assert_listing(rights::READDIR | rights::ADMIN, &[b"a", b"secret", b"b"]);
    }

    // Defect caught: an open's or a session's id read as the node that shares
    // its number.
    #[test]
    fn a_kind_flagged_badge_is_served_no_request()
    {
        let mut dir = ListDir {
            entries: MIXED_DIR,
            fail_at: None,
            hides: false,
        };
        let r = NamespaceRights::ALL;
        let node = pack(NodeId::new(5).unwrap(), r);
        for (label, words) in [
            (ipc::ns_labels::NS_LOOKUP | (1 << 16), &[0xFFFF, 0x61][..]),
            (ipc::ns_labels::NS_FORWARD, &[0xFF_0000_00FF][..]),
            (ipc::ns_labels::NS_READDIR, &[0][..]),
            (ipc::ns_labels::NS_STAT, &[][..]),
        ]
        {
            let mut msg = ipc::IpcMessage::builder(label).words(0, words).build();
            for flag in [OPEN_INSTANCE, SESSION, OPEN_INSTANCE | SESSION]
            {
                msg.badge = node | flag;
                assert_eq!(
                    request_reply(&mut dir, &admitted(&msg), 0).label,
                    NsError::PermissionDenied.as_label(),
                    "label {label:#x}, flag {flag:#x}"
                );
            }
        }
        let mut msg = ipc::IpcMessage::builder(ipc::ns_labels::NS_READDIR)
            .word(0, 0)
            .build();
        msg.badge = node;
        assert_eq!(request_reply(&mut dir, &admitted(&msg), 0).label, 0);
    }

    #[test]
    fn readdir_propagates_a_backend_error_met_while_skipping()
    {
        // The failing entry sits at backend index 1, the hidden one: a
        // caller without ADMIN asking for visible index 1 scans through it.
        let mut dir = ListDir {
            entries: MIXED_DIR,
            fail_at: Some((1, NsError::IoError)),
            hides: true,
        };
        let r = NamespaceRights::from_raw(rights::READDIR);
        assert_eq!(
            nth_visible_entry(&mut dir, NodeId::ROOT, r, 1),
            Err(NsError::IoError)
        );
    }

    #[test]
    fn readdir_rescans_when_a_backend_reporting_no_hidden_entries_returns_one()
    {
        // A backend that claims to hide nothing but returns a hidden entry
        // must not leak it: the filter still applies.
        let mut dir = ListDir {
            entries: MIXED_DIR,
            fail_at: None,
            hides: false,
        };
        let r = NamespaceRights::from_raw(rights::READDIR);
        let got = nth_visible_entry(&mut dir, NodeId::ROOT, r, 1)
            .unwrap()
            .unwrap();
        assert_eq!(got.as_bytes(), b"b");
    }

    #[test]
    fn readdir_serves_backend_index_directly_when_nothing_is_hidden()
    {
        // With `may_hide_entries` false the requested index is the backend
        // index: index 2 is backend entry 2 with no scan from 0.
        let mut dir = ListDir {
            entries: MIXED_DIR,
            fail_at: Some((0, NsError::IoError)),
            hides: false,
        };
        let r = NamespaceRights::from_raw(rights::READDIR);
        let got = nth_visible_entry(&mut dir, NodeId::ROOT, r, 2)
            .unwrap()
            .unwrap();
        assert_eq!(got.as_bytes(), b"b");
    }

    #[test]
    fn readdir_index_beyond_u32_is_end_of_directory()
    {
        let mut dir = ListDir {
            entries: MIXED_DIR,
            fail_at: None,
            hides: true,
        };
        let badge = pack(NodeId::ROOT, NamespaceRights::from_raw(rights::READDIR));
        let mut msg = ipc::IpcMessage::builder(ipc::ns_labels::NS_READDIR)
            .word(0, u64::from(u32::MAX) + 1)
            .build();
        msg.badge = badge;
        assert_eq!(
            handle_readdir(&mut dir, &admitted(&msg)).label,
            ipc::fs_labels::END_OF_DIR
        );

        // In-range control: the same request with index 0 is served, so
        // END_OF_DIR above comes from the range check, not from an empty
        // directory or a refused badge.
        let mut first = ipc::IpcMessage::builder(ipc::ns_labels::NS_READDIR)
            .word(0, 0)
            .build();
        first.badge = badge;
        assert_eq!(handle_readdir(&mut dir, &admitted(&first)).label, 0);
    }

    // Defect caught: a backend's failure answered with the label a client reads
    // as the end of the directory, so the listing is cut short and no error
    // shows.
    #[test]
    fn readdir_never_answers_a_failure_as_the_end_of_the_directory()
    {
        assert_eq!(
            NsError::InvalidOffset.as_label(),
            ipc::fs_labels::END_OF_DIR
        );
        for (error, label) in [
            (NsError::InvalidOffset, NsError::IoError.as_label()),
            (NsError::IoError, NsError::IoError.as_label()),
            (NsError::Busy, NsError::Busy.as_label()),
            (NsError::Held, NsError::Held.as_label()),
        ]
        {
            let mut dir = ListDir {
                entries: MIXED_DIR,
                fail_at: Some((0, error)),
                hides: false,
            };
            let mut msg = ipc::IpcMessage::builder(ipc::ns_labels::NS_READDIR)
                .word(0, 0)
                .build();
            msg.badge = pack(NodeId::ROOT, NamespaceRights::from_raw(rights::READDIR));
            assert_eq!(
                handle_readdir(&mut dir, &admitted(&msg)).label,
                label,
                "{error:?}"
            );
        }
    }

    #[test]
    fn readdir_direct_path_reports_end_of_directory_without_scanning()
    {
        // The failure at index 0 proves no scan from it happens.
        let mut dir = ListDir {
            entries: MIXED_DIR,
            fail_at: Some((0, NsError::IoError)),
            hides: false,
        };
        let r = NamespaceRights::from_raw(rights::READDIR);
        assert_eq!(nth_visible_entry(&mut dir, NodeId::ROOT, r, 3), Ok(None));
    }

    #[test]
    fn readdir_direct_path_propagates_a_backend_error()
    {
        let mut dir = ListDir {
            entries: MIXED_DIR,
            fail_at: Some((2, NsError::IoError)),
            hides: false,
        };
        let r = NamespaceRights::from_raw(rights::READDIR);
        assert_eq!(
            nth_visible_entry(&mut dir, NodeId::ROOT, r, 2),
            Err(NsError::IoError)
        );
    }

    // ── NS_LOOKUP walks ──────────────────────────────────────────────────

    const ALL: u32 = rights::DEFINED_MASK;
    const PEER_ENDPOINT: u64 = 99;
    const LONG: &[u8] = &[b'l'; 200];

    const fn local(node: u64, kind: NodeKind, max: u32, visible_requires: u32) -> EntryView
    {
        EntryView {
            target: EntryTarget::Local(NodeId::from_raw_truncated(node)),
            kind,
            size_hint: node,
            max_rights: NamespaceRights::from_raw(max),
            visible_requires: NamespaceRights::from_raw(visible_requires),
        }
    }

    const fn dir(node: u64, max: u32) -> EntryView
    {
        local(node, NodeKind::Dir, max, 0)
    }

    const fn file(node: u64, max: u32) -> EntryView
    {
        local(node, NodeKind::File, max, 0)
    }

    /// `(parent, name, entry)`: every entry of the walk tests' tree.
    const TREE: &[(u64, &[u8], EntryView)] = &[
        (0, b"a", dir(1, ALL)),
        (1, b"b", dir(7, ALL & !rights::WRITE)),
        (
            7,
            b"f",
            file(8, rights::READ | rights::WRITE | rights::STAT),
        ),
        (
            0,
            b"ro",
            dir(
                2,
                rights::LOOKUP | rights::READDIR | rights::STAT | rights::READ,
            ),
        ),
        (2, b"w", file(9, rights::WRITE)),
        (2, b"x", dir(10, ALL)),
        (10, b"y", file(14, ALL)),
        (0, b"secret", local(3, NodeKind::Dir, ALL, rights::ADMIN)),
        (3, b"s", file(11, ALL)),
        (0, b"f", file(4, ALL)),
        (
            0,
            b"mnt",
            EntryView {
                target: EntryTarget::External {
                    endpoint: PEER_ENDPOINT,
                    node: NodeId::ROOT,
                },
                kind: NodeKind::Dir,
                size_hint: 0,
                max_rights: NamespaceRights::ALL,
                visible_requires: NamespaceRights::NONE,
            },
        ),
        (0, b"nolook", dir(5, rights::STAT | rights::READ)),
        (5, b"x", file(12, ALL)),
        (0, b"syn", dir(6, ALL)),
        (6, b"x", dir(13, ALL)),
        (0, LONG, dir(20, ALL)),
        (20, LONG, dir(21, ALL)),
        (21, LONG, file(22, ALL)),
        // A forwarded entry and a local directory of the same ceiling, both
        // reaching this tree's root, the forwarded one through FWD_CAP (the
        // equivalence tests); and the same pair hidden behind ADMIN.
        (0, b"fwd", forwarded(FWD_MAX, 0)),
        (0, b"loc", local(0, NodeKind::Dir, FWD_MAX, 0)),
        (0, b"hfwd", forwarded(FWD_MAX, rights::ADMIN)),
        (0, b"hloc", local(0, NodeKind::Dir, FWD_MAX, rights::ADMIN)),
    ];

    /// The cap a forwarded entry of [`TREE`] holds: a cap on this tree's
    /// root, of the rights [`FwdServer`] gives it.
    const FWD_CAP: u64 = 77;

    /// The ceiling of the forwarded entries of [`TREE`] and of their local
    /// twins.
    const FWD_MAX: u32 = ALL & !rights::MUTATE_DIR;

    const fn forwarded(max: u32, visible_requires: u32) -> EntryView
    {
        EntryView {
            target: EntryTarget::Forwarded { cap: FWD_CAP },
            kind: NodeKind::Dir,
            size_hint: 5,
            max_rights: NamespaceRights::from_raw(max),
            visible_requires: NamespaceRights::from_raw(visible_requires),
        }
    }

    /// Node 6 is answered by another dispatcher, as a vfsd synthetic node
    /// with a fall-through is.
    const STOP_NODE: u64 = 6;

    struct Tree;

    impl NamespaceBackend for Tree
    {
        fn lookup(&mut self, dir: NodeId, name: &[u8]) -> Result<EntryView, NsError>
        {
            TREE.iter()
                .find(|(parent, n, _)| *parent == dir.raw() && *n == name)
                .map(|&(_, _, entry)| entry)
                .ok_or(NsError::NotFound)
        }

        fn readdir_entry(&mut self, _dir: NodeId, _idx: u32) -> Result<Option<EntryName>, NsError>
        {
            Err(NsError::NotSupported)
        }

        fn continues_walk(&mut self, dir: NodeId) -> bool
        {
            dir.raw() != STOP_NODE
        }

        fn stat(&mut self, _node: NodeId) -> Result<NodeStat, NsError>
        {
            Err(NsError::NotSupported)
        }

        fn read_inline(
            &mut self,
            _file: NodeId,
            _offset: u64,
            _max_len: usize,
            _dst: &mut [u8],
        ) -> Result<usize, NsError>
        {
            Err(NsError::NotSupported)
        }

        fn read_memory(
            &mut self,
            _file: NodeId,
            _offset: u64,
            _cookie: u64,
        ) -> Result<MemoryReply, NsError>
        {
            Err(NsError::NotSupported)
        }

        fn release_memory(&mut self, _file: NodeId, _cookie: u64) {}

        fn close(&mut self, _node: NodeId) {}
    }

    /// Where a client walk ended: the entry reached with its rights, or the
    /// error and the index of the failing component in the whole path.
    type Outcome = Result<(EntryView, NamespaceRights), (NsError, u64)>;

    /// The walk one component per request: each request's server checks
    /// `LOOKUP` on the badge of the cap it is sent to, looks the name up and
    /// composes its rights; the client refuses a non-final entry that is not
    /// a directory and sends the next component to the minted cap. A cap
    /// minted on another server ends the walk within this backend.
    fn per_component(dir_rights: u32, path: &[u8], requested: u32) -> Outcome
    {
        let requested = NamespaceRights::from_raw(requested);
        let mut node = NodeId::ROOT;
        let mut parent_rights = NamespaceRights::from_raw(dir_rights);
        let mut names = path.split(|&b| b == b'/').peekable();
        let mut index = 0u64;
        while let Some(name) = names.next()
        {
            if !parent_rights.contains(rights::LOOKUP)
            {
                return Err((NsError::PermissionDenied, index));
            }
            let entry = Tree.lookup(node, name).map_err(|e| (e, index))?;
            let got =
                compose_lookup_rights(parent_rights, &entry, requested).map_err(|e| (e, index))?;
            if names.peek().is_none()
            {
                return Ok((entry, got));
            }
            let EntryTarget::Local(next) = entry.target
            else
            {
                return Ok((entry, got));
            };
            if entry.kind != NodeKind::Dir
            {
                return Err((NsError::NotADirectory, index));
            }
            node = next;
            parent_rights = got;
            index += 1;
        }
        unreachable!("split yields a component")
    }

    /// The walk a client makes with [`client::PathWalk`]: each request
    /// carries the components that fit, the server walks them with
    /// [`walk_path`], and the client continues from the reached entry. Also
    /// returns the number of requests made.
    fn multi_component(dir_rights: u32, path: &[u8], requested: u32) -> (Outcome, u32)
    {
        let requested = NamespaceRights::from_raw(requested);
        let mut walk = client::PathWalk::new(path);
        let mut node = NodeId::ROOT;
        let mut parent_rights = NamespaceRights::from_raw(dir_rights);
        let mut done = 0u64;
        let mut requests = 0u32;
        let mut reached = None;
        while let Some(request) = walk.request()
        {
            requests += 1;
            let end = match walk_path(&mut Tree, node, parent_rights, request.path(), requested)
            {
                Ok(end) => end,
                Err(e) => return (Err((e.error, done + e.component)), requests),
            };
            match walk.advance(&request, end.consumed, end.entry.kind as u64)
            {
                Ok(()) =>
                {}
                Err(client::StepError::NotADirectory) =>
                {
                    return (
                        Err((NsError::NotADirectory, done + end.consumed - 1)),
                        requests,
                    );
                }
                Err(client::StepError::ConsumedOutOfRange) => panic!("consumed out of range"),
            }
            done += end.consumed;
            reached = Some((end.entry, end.rights));
            match end.entry.target
            {
                EntryTarget::Local(next) =>
                {
                    node = next;
                    parent_rights = end.rights;
                }
                EntryTarget::External { .. } | EntryTarget::Forwarded { .. } => break,
            }
        }
        (reached.ok_or((NsError::InvalidName, 0)), requests)
    }

    /// Assert that the multi-component walk of `path` ends as the
    /// per-component walk does, and return that outcome.
    fn assert_same_walk(dir_rights: u32, path: &[u8], requested: u32) -> Outcome
    {
        let one = per_component(dir_rights, path, requested);
        let (multi, _) = multi_component(dir_rights, path, requested);
        assert_eq!(multi, one, "path {:?}", core::str::from_utf8(path));
        one
    }

    #[test]
    fn a_multi_component_lookup_narrows_rights_at_every_step_as_separate_lookups_do()
    {
        let (entry, got) = assert_same_walk(ALL, b"a/b/f", ALL).unwrap();
        assert_eq!(entry.target, EntryTarget::Local(NodeId::new(8).unwrap()));
        assert_eq!(got, NamespaceRights::from_raw(rights::READ | rights::STAT));
        assert_same_walk(ALL, b"a/b/f", rights::LOOKUP | rights::READ).unwrap();
        assert_same_walk(ALL, b"ro/x/y", ALL).unwrap();
        // The whole path is one request.
        assert_eq!(multi_component(ALL, b"a/b/f", ALL).1, 1);
    }

    #[test]
    fn a_hidden_component_fails_a_multi_component_lookup_as_an_absent_one()
    {
        assert_eq!(
            assert_same_walk(ALL & !rights::ADMIN, b"secret/s", ALL),
            Err((NsError::NotFound, 0))
        );
        assert_same_walk(ALL, b"secret/s", ALL).unwrap();
    }

    #[test]
    fn a_missing_component_is_reported_at_its_index()
    {
        assert_eq!(
            assert_same_walk(ALL, b"a/b/zz", ALL),
            Err((NsError::NotFound, 2))
        );
    }

    #[test]
    fn a_multi_component_lookup_ends_at_a_mount_with_the_cap_a_separate_lookup_mints()
    {
        let end = walk_path(
            &mut Tree,
            NodeId::ROOT,
            NamespaceRights::ALL,
            b"mnt/x/y",
            NamespaceRights::ALL,
        )
        .unwrap();
        assert_eq!(end.consumed, 1);
        assert_eq!(
            end.entry.target,
            EntryTarget::External {
                endpoint: PEER_ENDPOINT,
                node: NodeId::ROOT
            }
        );
        assert_same_walk(rights::LOOKUP | rights::READ, b"mnt/x/y", ALL).unwrap();
    }

    #[test]
    fn a_file_before_the_last_component_is_not_a_directory()
    {
        assert_eq!(
            assert_same_walk(ALL, b"f/x", ALL),
            Err((NsError::NotADirectory, 0))
        );
        assert_eq!(
            assert_same_walk(ALL, b"a/b/f/x", ALL),
            Err((NsError::NotADirectory, 2))
        );
    }

    #[test]
    fn a_directory_reached_without_lookup_refuses_the_next_component()
    {
        assert_eq!(
            assert_same_walk(ALL, b"nolook/x", ALL),
            Err((NsError::PermissionDenied, 1))
        );
    }

    #[test]
    fn a_component_whose_composed_rights_are_empty_is_refused()
    {
        assert_eq!(
            assert_same_walk(ALL, b"ro/w", ALL),
            Err((NsError::PermissionDenied, 1))
        );
    }

    #[test]
    fn a_walk_ends_at_a_directory_the_backend_does_not_continue_into()
    {
        let end = walk_path(
            &mut Tree,
            NodeId::ROOT,
            NamespaceRights::ALL,
            b"syn/x",
            NamespaceRights::ALL,
        )
        .unwrap();
        assert_eq!(end.consumed, 1);
        assert_eq!(
            end.entry.target,
            EntryTarget::Local(NodeId::new(STOP_NODE).unwrap())
        );
        // The client continues from the returned cap.
        assert_same_walk(ALL, b"syn/x", ALL).unwrap();
        assert_eq!(multi_component(ALL, b"syn/x", ALL).1, 2);
    }

    #[test]
    fn a_path_longer_than_one_request_walks_as_separate_lookups_do()
    {
        let mut path = [b'l'; 3 * 201 - 1];
        path[200] = b'/';
        path[401] = b'/';
        let (entry, _) = assert_same_walk(ALL, &path, ALL).unwrap();
        assert_eq!(entry.target, EntryTarget::Local(NodeId::new(22).unwrap()));
        assert_eq!(multi_component(ALL, &path, ALL).1, 2);
        // A failure in the second request names its index in the whole path.
        path[598] = b'z';
        assert_eq!(
            assert_same_walk(ALL, &path, ALL),
            Err((NsError::NotFound, 2))
        );
    }

    /// An `NS_LOOKUP` request for `path` on a root cap holding `rights`.
    fn lookup_request(path: &[u8], len: u64, rights: u32) -> ipc::IpcMessage
    {
        let mut msg = ipc::IpcMessage::builder(ipc::ns_labels::NS_LOOKUP | (len << 16))
            .word(0, 0xFFFF)
            .bytes(1, path)
            .build();
        msg.badge = pack(NodeId::ROOT, NamespaceRights::from_raw(rights));
        msg
    }

    #[test]
    fn an_ns_lookup_error_reply_names_the_failing_component()
    {
        let reply = request_reply(&mut Tree, &admitted(&lookup_request(b"a/b/zz", 6, ALL)), 0);
        assert_eq!(reply.label, NsError::NotFound.as_label());
        assert_eq!(reply.word(0), 2);
        assert_eq!(reply.caps(), &[] as &[u64]);
    }

    #[test]
    fn an_ns_lookup_path_with_an_empty_component_is_an_invalid_name()
    {
        for (path, index) in [(&b"a//b"[..], 1), (b"/a", 0), (b"a/", 1), (b"a/../b", 1)]
        {
            let reply = request_reply(
                &mut Tree,
                &admitted(&lookup_request(path, path.len() as u64, ALL)),
                0,
            );
            assert_eq!(reply.label, NsError::InvalidName.as_label(), "{path:?}");
            assert_eq!(reply.word(0), index, "{path:?}");
        }
    }

    #[test]
    fn an_ns_lookup_length_outside_the_request_is_an_invalid_name()
    {
        let too_long = (MAX_LOOKUP_PATH_LEN + 1) as u64;
        for len in [0, 7, too_long]
        {
            let reply = request_reply(&mut Tree, &admitted(&lookup_request(b"a/b/f", len, ALL)), 0);
            assert_eq!(reply.label, NsError::InvalidName.as_label(), "len {len}");
        }
    }

    #[test]
    fn an_ns_lookup_without_lookup_is_refused_before_its_path_is_read()
    {
        let reply = request_reply(
            &mut Tree,
            &admitted(&lookup_request(b"a//b", 4, ALL & !rights::LOOKUP)),
            0,
        );
        assert_eq!(reply.label, NsError::PermissionDenied.as_label());
    }

    /// The checked-in inputs of the fuzz target `namespace-protocol` of the
    /// `kinds` given (`seeds`, `regressions`).
    fn fuzz_inputs(kinds: &[&str]) -> std::vec::Vec<std::vec::Vec<u8>>
    {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/namespace-protocol");
        let mut inputs = std::vec::Vec::new();
        for kind in kinds
        {
            let Ok(entries) = std::fs::read_dir(dir.join(kind))
            else
            {
                continue;
            };
            for entry in entries
            {
                inputs.push(std::fs::read(entry.unwrap().path()).unwrap());
            }
        }
        inputs
    }

    // Defect caught: a parser change that breaks its contract on an input
    // the fuzz target once found or started from; `cargo xtask test` replays
    // every checked-in input of fuzz/namespace-protocol/ on each change.
    #[test]
    fn every_checked_in_fuzz_input_holds_the_parser_contract()
    {
        let inputs = fuzz_inputs(&["seeds", "regressions"]);
        assert!(
            !inputs.is_empty(),
            "no checked-in input under fuzz/namespace-protocol"
        );
        for bytes in &inputs
        {
            property::namespace_protocol_holds(bytes);
        }
    }

    // Defect caught: a forwarded entry of a kind answered as another when the
    // entry ends the path.
    #[test]
    fn a_forwarded_entry_of_every_kind_is_answered_by_contract()
    {
        let upstream = ipc::IpcMessage::builder(0)
            .word(0, 0)
            .word(1, 0)
            .word(2, 0)
            .cap(7)
            .build();
        for kind in NodeKind::ALL
        {
            property::forward_reply_holds(2, 0, kind, 5, &upstream);
        }
    }

    // Defect caught: seeds that no longer reach an accepted lookup path, so
    // the search starts from no request a server walks.
    #[test]
    fn a_seed_is_a_lookup_request_the_server_walks()
    {
        let walked = fuzz_inputs(&["seeds"]).iter().any(|bytes| {
            let words: std::vec::Vec<u64> = bytes
                .as_chunks::<8>()
                .0
                .iter()
                .map(|word| u64::from_le_bytes(*word))
                .collect();
            let msg = ipc::IpcMessage::builder(words[0])
                .words(0, &words[2..])
                .build();
            lookup_path(msg.label, msg.data_bytes()).is_ok_and(|path| path.contains(&b'/'))
        });
        assert!(walked, "no seed is a lookup of more than one component");
    }

    /// The outcome a walk gives its client: the kind, the components
    /// consumed and the rights of the cap reached, or the error and the index
    /// of the failing component.
    type Reached = Result<(u64, u64, u32), (NsError, u64)>;

    /// The upstream server's answer to `request`, a forwarded walk's
    /// `NS_FORWARD`, sent to a cap of rights `held` on [`Tree`]'s root, and the
    /// rights of the cap it mints (in place of the minted cap, a stand-in
    /// handle).
    fn upstream_answer(request: &ipc::IpcMessage, held: u32) -> (ipc::IpcMessage, u32)
    {
        const MINTED: u64 = 0xC0DE;
        let held = NamespaceRights::from_raw(held);
        let error = |e: NsError, at: u64| {
            (
                WalkError {
                    error: e,
                    component: at,
                }
                .reply(),
                0,
            )
        };
        match forward::forward_start(request.label, held, request.word(0))
        {
            Err(e) => error(e, 0),
            Ok(forward::ForwardStart::Node(minted)) =>
            {
                let reply = ipc::IpcMessage::builder(0)
                    .word(0, 0)
                    .word(1, 0)
                    .word(2, 0)
                    .cap(MINTED)
                    .build();
                (reply, minted.raw())
            }
            Ok(forward::ForwardStart::Walk { acting, requested }) =>
            {
                let end = lookup_path(request.label, request.data_bytes())
                    .and_then(|path| walk_path(&mut Tree, NodeId::ROOT, acting, path, requested));
                match end
                {
                    Err(e) => error(e.error, e.component),
                    Ok(end) =>
                    {
                        let reply = ipc::IpcMessage::builder(0)
                            .word(0, end.entry.kind as u64)
                            .word(1, end.entry.size_hint)
                            .word(2, end.consumed)
                            .cap(MINTED)
                            .build();
                        (reply, end.rights.raw())
                    }
                }
            }
        }
    }

    /// The walk of `path` from [`Tree`]'s root, held with `dir_rights`,
    /// requesting `requested`, as a client sees it: through a forwarded entry,
    /// the forwarding server's walk, the upstream server's `NS_FORWARD` on a
    /// cap of rights `held`, and the forwarded walk's reply.
    fn through_forward(dir_rights: u32, path: &[u8], requested: u32, held: u32) -> Reached
    {
        let mut msg =
            ipc::IpcMessage::builder(ipc::ns_labels::NS_LOOKUP | ((path.len() as u64) << 16))
                .word(0, u64::from(requested))
                .bytes(1, path)
                .build();
        msg.badge = pack(NodeId::ROOT, NamespaceRights::from_raw(dir_rights));
        match request_answer(&mut Tree, &admitted(&msg), 0)
        {
            Answer::Reply(reply) =>
            {
                assert_ne!(
                    reply.label, 0,
                    "a walk through a forwarded entry minted here"
                );
                Err((NsError::from_label(reply.label).unwrap(), reply.word(0)))
            }
            Answer::Forward(walk) =>
            {
                assert_eq!(walk.cap(), FWD_CAP);
                let (upstream, minted) = upstream_answer(&walk.request(), held);
                let reply = walk.composed(&upstream);
                if reply.label == 0
                {
                    assert_eq!(
                        reply.caps(),
                        upstream.caps(),
                        "the upstream cap passes through"
                    );
                    Ok((reply.word(0), reply.word(2), minted))
                }
                else
                {
                    assert_eq!(reply.caps(), &[] as &[u64]);
                    Err((NsError::from_label(reply.label).unwrap(), reply.word(0)))
                }
            }
        }
    }

    /// The same walk with the forwarded entry's local twin in its place: a
    /// directory of the same ceiling and visibility on the same node, walked
    /// by this server alone.
    fn through_local(dir_rights: u32, path: &[u8], requested: u32) -> Reached
    {
        let requested = NamespaceRights::from_raw(requested);
        let dir_rights = NamespaceRights::from_raw(dir_rights);
        // The request's own badge is checked first, as for any `NS_LOOKUP`.
        if !dir_rights.contains(rights::LOOKUP)
        {
            return Err((NsError::PermissionDenied, 0));
        }
        path_components(path)
            .and_then(|()| walk_path(&mut Tree, NodeId::ROOT, dir_rights, path, requested))
            .map(|end| (end.entry.kind as u64, end.consumed, end.rights.raw()))
            .map_err(|e| (e.error, e.component))
    }

    /// Every rights mask the equivalence tests hold or request: each single
    /// right, each mask without one, and the sets the walk tests use.
    fn rights_masks() -> std::vec::Vec<u32>
    {
        let mut masks = std::vec![
            ALL,
            rights::LOOKUP,
            rights::LOOKUP | rights::READ | rights::STAT
        ];
        for bit in 0..8
        {
            masks.push(1 << bit);
            masks.push(ALL & !(1 << bit));
        }
        masks
    }

    #[test]
    fn a_walk_through_a_forwarded_entry_ends_as_the_walk_through_a_local_twin_does()
    {
        let rests: &[&[u8]] = &[
            b"",
            b"/a",
            b"/a/b",
            b"/a/b/f",
            b"/a/zz",
            b"/f/x",
            b"/ro/w",
            b"/ro/x/y",
            b"/secret",
            b"/secret/s",
            b"/nolook/x",
            b"/syn/x",
            b"/mnt",
            b"/mnt/x",
            b"/a//b",
            b"/fwd/a/b/f",
        ];
        for (fwd, loc) in [(&b"fwd"[..], &b"loc"[..]), (b"hfwd", b"hloc")]
        {
            for rest in rests
            {
                let forwarded = [fwd, rest].concat();
                let local = [loc, rest].concat();
                for dir_rights in rights_masks()
                {
                    for requested in rights_masks()
                    {
                        // A cap of every right on the upstream server: the
                        // view service's, whose own rights must not reach
                        // the caller.
                        let via_forward = through_forward(dir_rights, &forwarded, requested, ALL);
                        let via_local = through_local(dir_rights, &local, requested);
                        assert_eq!(
                            via_forward,
                            via_local,
                            "path {:?}, rights {dir_rights:#x}, requested {requested:#x}",
                            core::str::from_utf8(&forwarded)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_forwarded_walk_hides_what_the_callers_rights_hide_whatever_the_upstream_cap_holds()
    {
        // The caller lacks ADMIN: `secret` beyond the forwarded entry is as
        // absent as it is to the caller's own walk, though the upstream cap
        // holds ADMIN.
        let caller = ALL & !rights::ADMIN;
        assert_eq!(
            through_forward(caller, b"fwd/secret/s", ALL, ALL),
            Err((NsError::NotFound, 1))
        );
        // A forwarded entry hidden behind ADMIN is absent itself.
        assert_eq!(
            through_forward(caller, b"hfwd/a", ALL, ALL),
            Err((NsError::NotFound, 0))
        );
    }

    #[test]
    fn a_forwarded_walk_acts_with_no_more_than_the_upstream_cap_holds()
    {
        // The upstream cap lacks READ: no cap beyond it carries READ, though
        // the caller's rights do.
        let held = ALL & !rights::READ;
        for path in [&b"fwd"[..], b"fwd/a/b/f", b"fwd/f"]
        {
            let (_, _, minted) = through_forward(ALL, path, ALL, held).unwrap();
            assert_eq!(
                minted & rights::READ,
                0,
                "path {:?}",
                core::str::from_utf8(path)
            );
        }
    }

    #[test]
    fn a_walk_that_ends_at_a_forwarded_entry_forwards_no_component()
    {
        let mut msg = ipc::IpcMessage::builder(ipc::ns_labels::NS_LOOKUP | (3 << 16))
            .word(0, u64::from(rights::READ | rights::LOOKUP))
            .bytes(1, b"fwd")
            .build();
        msg.badge = pack(NodeId::ROOT, NamespaceRights::from_raw(ALL));
        let Answer::Forward(walk) = request_answer(&mut Tree, &admitted(&msg), 0)
        else
        {
            panic!("the walk was not forwarded");
        };
        let request = walk.request();
        assert_eq!(request.label, ipc::ns_labels::NS_FORWARD);
        let k = u64::from(rights::READ | rights::LOOKUP);
        assert_eq!(request.word(0), k | (k << 32));
        // The other server's re-mint keeps the entry's own kind and size
        // hint and consumes the entry's component.
        let (upstream, _) = upstream_answer(&request, ALL);
        let reply = walk.composed(&upstream);
        assert_eq!(
            (reply.label, reply.word(0), reply.word(1), reply.word(2)),
            (0, NodeKind::Dir as u64, 5, 1)
        );
    }

    #[test]
    fn a_forwarded_walk_carries_the_components_after_the_entry()
    {
        let mut msg = ipc::IpcMessage::builder(ipc::ns_labels::NS_LOOKUP | (8 << 16))
            .word(0, 0xFFFF)
            .bytes(1, b"fwd/x/yz")
            .build();
        msg.badge = pack(NodeId::ROOT, NamespaceRights::from_raw(ALL));
        let Answer::Forward(walk) = request_answer(&mut Tree, &admitted(&msg), 0)
        else
        {
            panic!("the walk was not forwarded");
        };
        let request = walk.request();
        assert_eq!(request.label, ipc::ns_labels::NS_FORWARD | (4 << 16));
        assert_eq!(request.data_bytes().get(8..12), Some(&b"x/yz"[..]));
        let k = u64::from(FWD_MAX);
        assert_eq!(request.word(0), k | (k << 32));
    }

    #[test]
    fn a_server_that_does_not_forward_answers_a_forwarded_entry_not_supported_at_it()
    {
        let reply = request_reply(&mut Tree, &admitted(&lookup_request(b"a/b/f", 5, ALL)), 0);
        assert_ne!(reply.label, NsError::NotSupported.as_label());
        let reply = request_reply(&mut Tree, &admitted(&lookup_request(b"fwd/a", 5, ALL)), 0);
        assert_eq!(
            (reply.label, reply.word(0), reply.caps().len()),
            (NsError::NotSupported.as_label(), 0, 0)
        );
    }

    #[test]
    fn a_malformed_upstream_reply_is_an_io_error_at_the_entry_with_no_cap()
    {
        let walk = forward::ForwardedWalk::of_parts(2, 3, NodeKind::Dir, 0);
        let io = (NsError::IoError.as_label(), 1, 0);
        let shape = |m: &ipc::IpcMessage| (m.label, m.word(0), m.caps().len());
        // Two caps; consumed past the carried components; a kind no node has;
        // an error past the carried components; an error with a cap; an
        // unknown label.
        let bad = [
            ipc::IpcMessage::builder(0).word(2, 1).cap(5).cap(6).build(),
            ipc::IpcMessage::builder(0).word(2, 4).cap(5).build(),
            ipc::IpcMessage::builder(0)
                .word(0, NodeKind::ALL.len() as u64)
                .word(2, 1)
                .cap(5)
                .build(),
            ipc::IpcMessage::builder(NsError::NotFound.as_label())
                .word(0, 3)
                .build(),
            ipc::IpcMessage::builder(NsError::NotFound.as_label())
                .cap(5)
                .build(),
            ipc::IpcMessage::new(0x55),
        ];
        for upstream in bad
        {
            assert_eq!(shape(&walk.composed(&upstream)), io);
        }
        let ok = ipc::IpcMessage::builder(0)
            .word(0, 1)
            .word(1, 9)
            .word(2, 3)
            .cap(5)
            .build();
        let got = walk.composed(&ok);
        assert_eq!(
            (got.word(0), got.word(1), got.word(2), got.caps()),
            (1, 9, 5, &[5][..])
        );
        let err = ipc::IpcMessage::builder(NsError::NotFound.as_label())
            .word(0, 2)
            .build();
        assert_eq!(
            shape(&walk.composed(&err)),
            (NsError::NotFound.as_label(), 4, 0)
        );
    }

    #[test]
    fn an_ns_forward_with_no_path_mints_the_node_at_the_rights_in_common()
    {
        let held = NamespaceRights::from_raw(rights::READ | rights::STAT);
        let word = forward_rights_word(
            NamespaceRights::from_raw(rights::READ | rights::WRITE),
            NamespaceRights::ALL,
        );
        assert_eq!(
            forward::forward_start(ipc::ns_labels::NS_FORWARD, held, word),
            Ok(forward::ForwardStart::Node(NamespaceRights::from_raw(
                rights::READ
            )))
        );
        // Nothing in common: no cap is minted.
        let word = forward_rights_word(
            NamespaceRights::from_raw(rights::WRITE),
            NamespaceRights::ALL,
        );
        assert_eq!(
            forward::forward_start(ipc::ns_labels::NS_FORWARD, held, word),
            Err(NsError::PermissionDenied)
        );
        // A reserved bit is refused.
        assert_eq!(
            forward::forward_start(ipc::ns_labels::NS_FORWARD, held, 1 << 30),
            Err(NsError::NotSupported)
        );
    }

    #[test]
    fn a_relay_acts_with_the_callers_rights_and_asks_for_its_request()
    {
        let caller = NamespaceRights::from_raw(rights::LOOKUP | rights::STAT);
        let badge = pack(NodeId::ROOT, caller);
        // The rights word and the path of the relay of an admitted request
        // for the path `a`.
        let relay = |label: u64, word: u64| {
            let mut msg = ipc::IpcMessage::builder(label)
                .word(0, word)
                .bytes(1, b"a")
                .build();
            msg.badge = badge;
            let admitted = ipc::gate::gate(&driver::TABLE, &msg).unwrap();
            let driver::DriverOp::Node(op) = admitted.op()
            else
            {
                panic!("a namespace label is another operation");
            };
            let relayed = NodeRequest::new(op, &admitted).relay()?;
            assert_eq!(relayed.label, ipc::ns_labels::NS_FORWARD | (1 << 16));
            assert_eq!(relayed.data_bytes().get(8), Some(&b'a'));
            Some(relayed.word(0))
        };
        let lookup = relay(ipc::ns_labels::NS_LOOKUP | (1 << 16), 0xFFFF);
        assert_eq!(
            lookup,
            Some(forward_rights_word(NamespaceRights::ALL, caller))
        );
        let narrow = forward_rights_word(
            NamespaceRights::from_raw(rights::READ),
            NamespaceRights::from_raw(rights::LOOKUP | rights::READ),
        );
        assert_eq!(
            relay(ipc::ns_labels::NS_FORWARD | (1 << 16), narrow),
            Some(forward_rights_word(
                NamespaceRights::from_raw(rights::READ),
                NamespaceRights::from_raw(rights::LOOKUP)
            ))
        );
        assert_eq!(
            relay(ipc::ns_labels::NS_FORWARD | (1 << 16), 1 << 30),
            None,
            "a reserved bit was relayed"
        );
        assert_eq!(
            relay(ipc::ns_labels::NS_LOOKUP | (9 << 16), 0xFFFF),
            None,
            "a path longer than the request's data was relayed"
        );
        assert_eq!(
            relay(ipc::ns_labels::NS_FORWARD, narrow),
            None,
            "a forward of the node itself was relayed as a walk"
        );
    }
}

/// Proofs of the request decoders: `request_path` on every request of up to
/// one header and one path past the longest, and `path_components` by steps,
/// as `name.rs` proves `validate_name`: each step of the scan, from any
/// state, over every rest of up to five bytes; the end of the scan from any
/// state; and the whole check on every path of up to three bytes, so the
/// scan starts, ends a component at a `/` (`a/b`), refuses an empty one,
/// and ends.
/// `lookup_path` is `request_path` followed by `path_components`.
#[cfg(kani)]
mod proofs
{
    use super::{MAX_LOOKUP_PATH_LEN, PathScan, name::NameScan, property};

    /// A request's data: the 8-byte header, the longest path, and a word past
    /// it.
    const DATA_BOUND: usize = 8 + MAX_LOOKUP_PATH_LEN + 8;

    /// Any state a path scan can stand in, and more.
    fn any_scan() -> PathScan
    {
        PathScan {
            component: kani::any(),
            name: NameScan {
                len: kani::any(),
                dots_only: kani::any(),
            },
        }
    }

    /// Every request's path is cut inside its data, or the request refused.
    #[kani::proof]
    fn every_lookup_path_is_cut_inside_its_request()
    {
        let data: [u8; DATA_BOUND] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= data.len());
        property::request_path_holds(kani::any(), &data[..len]);
    }

    /// Step of the path scan: from any state, every rest of up to five bytes
    /// either ends a component at a `/` or steps its name. The longest loop
    /// is the character check's comparison of up to four bytes, so an unwind
    /// bound of 6 covers it.
    #[kani::proof]
    #[kani::unwind(6)]
    fn each_character_of_a_path_steps_its_scan()
    {
        let rest: [u8; 5] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= rest.len());
        property::path_step_holds(any_scan(), &rest[..len]);
    }

    /// End of the path scan: from any state, the last component is judged as
    /// a name.
    #[kani::proof]
    fn every_path_scan_ends_on_its_last_component()
    {
        property::path_finish_holds(any_scan());
    }

    /// Base of the path scan: every path of up to three bytes is checked
    /// component by component. The longest loops are the walks of the three
    /// bytes, the scan's and the property's split and name checks, so an
    /// unwind bound of 5 covers every loop.
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_short_lookup_path_is_checked_component_by_component()
    {
        let path: [u8; 3] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= path.len());
        property::components_holds(&path[..len]);
    }
}
