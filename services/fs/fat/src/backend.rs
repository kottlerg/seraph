// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/fat/src/backend.rs

//! [`NamespaceBackend`] implementation over FAT16/FAT32 storage.
//!
//! Adapts the existing path / directory / cluster-chain machinery in
//! `dir.rs` and `fat.rs` to the trait surface that
//! `namespace_protocol::dispatch_request` consumes. The backend is
//! lightweight and cheap to assemble per request — `main.rs` constructs
//! a fresh [`FatfsBackend`] on each `NS_*` dispatch over borrowed
//! references to the long-lived [`FatState`], [`PageCache`], and node
//! table.
//!
//! Node identity is per-server as required by the protocol crate.
//! `NodeId(0)` is the FAT root directory regardless of FAT type
//! (`FatType::Fat16` uses the fixed-area sentinel cluster 0; `Fat32`
//! uses `state.root_cluster`). Non-root nodes are allocated lazily
//! at lookup time and indexed into [`NodeTable`], which recycles them
//! under a generation once their on-disk entry is removed or renamed, or the
//! last session endpoint that reached them has ended.

use fat_parse::node_slab::{self, Bounds, NodeSlab, Record};

use crate::alloc::FatError;
use crate::bpb::{FatState, FatType};
use crate::cache::PageCache;
use crate::charge::ChargedPages;
use crate::dir::{
    DirEntry, DirEntryLocation, MAX_LFN_UTF8, find_in_directory, read_dir_entry_at_index,
};
use namespace_protocol::{
    EntryName, EntryTarget, EntryView, MemoryReply, NamespaceBackend, NamespaceRights, NodeId,
    NodeKind, NodeStat, NsError, rights,
};

// A node identifier is the slab's index and generation, packed to fill the
// namespace protocol's NodeId.
const _: () =
    assert!(node_slab::INDEX_BITS + node_slab::GENERATION_BITS == namespace_protocol::NODE_ID_BITS);

/// Per-NodeId metadata captured at lookup time.
///
/// `cluster` is the FAT start-cluster for files, or the directory
/// cluster for directories. The root is never a `FatNode` (it is
/// `NodeId(0)`), so a directory node's cluster lies in the data region,
/// and one outside it, from a corrupt entry, is refused when the node is
/// used as a directory. Only an empty file reports `cluster == 0`.
///
/// A node holds no open-instance state: each `FS_OPEN` of it is a record of
/// its own in a session's pages ([`fs_session::sessions::Sessions`]), naming the node by
/// id.
#[derive(Copy, Clone)]
pub struct FatNode
{
    pub cluster: u32,
    pub size: u32,
    pub kind: NodeKind,
    /// On-disk position of this entry's 8.3 record, which a write, a
    /// truncate and a rename patch in place. Every node has one: a node is
    /// made only for an entry a directory walk found or one just written.
    pub loc: DirEntryLocation,
}

/// A node in the table's pages: its cluster and size in one word, its kind,
/// and its entry's location.
impl Record for FatNode
{
    const WORDS: usize = 3;

    fn write(&self, to: &mut [u64])
    {
        // An entry's offset lies within its sector, below 2^32.
        let offset = u32::try_from(self.loc.offset_in_sector).unwrap_or(u32::MAX);
        let words = [
            u64::from(self.cluster) | (u64::from(self.size) << 32),
            self.kind as u64,
            u64::from(self.loc.sector_lba) | (u64::from(offset) << 32),
        ];
        for (slot, value) in to.iter_mut().zip(words)
        {
            *slot = value;
        }
    }

    fn read(from: &[u64]) -> Self
    {
        let w = |i: usize| from.get(i).copied().unwrap_or(0);
        let low = |x: u64| u32::try_from(x & u64::from(u32::MAX)).unwrap_or(0);
        Self {
            cluster: low(w(0)),
            size: low(w(0) >> 32),
            kind: if w(1) == NodeKind::Dir as u64
            {
                NodeKind::Dir
            }
            else
            {
                NodeKind::File
            },
            loc: DirEntryLocation {
                sector_lba: low(w(2)),
                offset_in_sector: usize::try_from(w(2) >> 32).unwrap_or(0),
            },
        }
    }
}

/// Holds of ended endpoints one turn drops ([`NodeTable::drain`]): enough that
/// a large walk's are gone in some tens of turns, few enough that the next
/// request waits for no more than searches of the table in memory. A tuning
/// value: it bounds no capacity.
const DRAIN_BATCH: usize = 1024;

// Every endpoint's tag is one the table takes.
const _: () = assert!(fs_session::endpoints::MAX_SESSION_ENDPOINTS < node_slab::MAX_TAGS as usize);

/// An endpoint's tag as the table takes it.
fn slab_tag(endpoint: u64) -> u32
{
    u32::try_from(endpoint).unwrap_or(u32::MAX)
}

/// The non-root nodes minted by [`FatfsBackend::lookup`] and by
/// `FS_CREATE`, `FS_MKDIR` and `FS_RENAME`, over a [`NodeSlab`] in pages
/// charged to fatfs's sub-node outside the system reserve ([`ChargedPages`]).
///
/// `NodeId(0)` is reserved as the fatfs root and never appears here. Every
/// other `NodeId` packs a slab index and its generation. Every lookup of one
/// on-disk entry returns its one node, which lives until `FS_REMOVE` or
/// `FS_RENAME` unlinks the entry, or until every endpoint that reached it has
/// ended; `FS_CLOSE` frees an open, never a node, since a node cap is not
/// closed and `stat()`-style lookups never close anything. A freed index is reused under a new generation, so a cap kept
/// past the removal of its file names no node rather than the one that
/// reused the index. The slab holds one node per distinct live entry looked
/// up, within its [`Bounds`], in pages taken as it grows and
/// never given back while the volume is mounted.
///
/// # Who holds a node
///
/// Each request that reaches or makes a node holds it for the endpoint it came
/// in on, by that endpoint's tag (`fs_session::endpoints::tag_of`), once
/// however often it asks. A node cap is minted on that endpoint and dies with
/// it, so once every endpoint that holds a node has ended no cap names it
/// that could still be used, and the node is freed. The service endpoint ends
/// only with the driver. vfsd gives a session caps on nodes vfsd
/// itself reached through the service endpoint, which that endpoint holds.
///
/// The holds of the session endpoints together are bounded, and one endpoint
/// may hold no more than what is still free (`fs_session::share`), so a client
/// that walks a large tree keeps no other client from a walk; the service
/// endpoint may have every node the sessions cannot. An ended endpoint's holds
/// are dropped a batch a turn ([`Self::drain`]), and its tag serves no new
/// endpoint meanwhile ([`Self::is_draining`]).
///
/// # Invariant: a path once walked is warm
///
/// A node the service endpoint reached stays in the table while its entry
/// exists: nothing drops it but the removal or rename of the entry itself, and
/// no memory pressure gives its page back. One only session endpoints reached
/// stays while one of them lives. Every operation that puts a file at a path
/// mints the file's node there: `FS_CREATE` and the open-or-create path
/// reserve the node before they write the entry, and `FS_RENAME` reserves the
/// destination's before it inserts it and mints it once the source is
/// unlinked. So a walk on the service endpoint of a path whose nodes are in
/// the table takes no new page of it, and a walk that needs one is the walk of
/// a path no live endpoint has reached. A session endpoint's walk takes one
/// too when its holds need it. memmgr refuses a
/// page charged outside the reserve at `CRITICAL`, so a walk of a warm path
/// succeeds then and a cold one fails `OutOfResources` without drawing on
/// the reserve; a restarted service's walk to its own binary is warm
/// (services/memmgr/docs/memory-pool.md § Distribution policy).
pub struct NodeTable
{
    /// Keyed by the on-disk slot of a node's 8.3 entry
    /// ([`DirEntryLocation::key`]). Two distinct entries never share one, and
    /// repeated walks of one file always rediscover it.
    slab: NodeSlab<FatNode, ChargedPages>,
    /// The node [`Self::invalidate_for_loc`] last freed, whose opens the
    /// dispatching thread releases under the open-file table's lock after the
    /// request. One request frees at most one node (its `FS_REMOVE` or
    /// `FS_RENAME` unlinks one entry), so one id suffices and holding it
    /// allocates nothing.
    orphaned_node: Option<NodeId>,
}

impl NodeTable
{
    /// An empty table whose pages come from `pages`, its bounds those of a
    /// machine of `ram_pages` pages of RAM. Takes no page.
    pub fn new(pages: ChargedPages, ram_pages: u64) -> Self
    {
        Self {
            slab: NodeSlab::new(pages, Bounds::for_ram(ram_pages)),
            orphaned_node: None,
        }
    }

    /// Look up the [`FatNode`] for a non-root [`NodeId`]. Returns `None`
    /// for the reserved root id (0) and for every id whose node was freed
    /// (its entry removed or renamed, or its last holder ended). Used by the
    /// `service_loop` node-cap dispatch arms in `main.rs`.
    #[must_use]
    pub fn get(&self, id: NodeId) -> Option<FatNode>
    {
        self.slab.get(id.raw())
    }

    /// Public-to-the-crate wrapper around `alloc` so dispatch handlers
    /// in `main.rs` can mint a new node entry directly for
    /// freshly-created files / directories, held for the endpoint of the tag
    /// `endpoint`.
    #[must_use]
    pub fn alloc_for_dispatch(&mut self, endpoint: u64, node: FatNode) -> Option<NodeId>
    {
        self.alloc(endpoint, node)
    }

    /// Make room for one new node held for the endpoint of the tag `endpoint`: the next [`Self::alloc_for_dispatch`] of
    /// an on-disk slot the table does not hold then cannot fail. A create or
    /// a rename reserves before it writes the directory entry, so a table
    /// that cannot grow refuses it with no entry made. `Err` carries the
    /// `fs_errors` code that refuses the request: the code that refused the
    /// table's page ([`ChargedPages::take_refusal`]: `OUT_OF_MEMORY` when
    /// memmgr or the kernel refuses memory, `TOO_MANY_OPEN` or `IO_ERROR`
    /// for the other refusals, as for any memmgr page), and `TOO_MANY_OPEN`
    /// when the table refuses with no page refused, at its bound or the
    /// endpoint's.
    pub fn reserve(&mut self, endpoint: u64) -> Result<(), u64>
    {
        // A refusal recorded before this reserve is not its own.
        let _ = self.slab.source_mut().take_refusal();
        match self.slab.reserve(slab_tag(endpoint))
        {
            Some(()) => Ok(()),
            None => Err(self
                .slab
                .source_mut()
                .take_refusal()
                .unwrap_or(ipc::fs_errors::TOO_MANY_OPEN)),
        }
    }

    /// The id of the node for `node`'s on-disk slot, recording `node` when
    /// the slot has none, held for the endpoint of the tag `endpoint`. `None`
    /// when the table cannot grow, or is at its bound or the endpoint's.
    fn alloc(&mut self, endpoint: u64, node: FatNode) -> Option<NodeId>
    {
        let raw = self
            .slab
            .acquire(slab_tag(endpoint), node.loc.key(), || node)?;
        NodeId::new(raw)
    }

    /// End the holds of the session endpoint of the tag `endpoint`, whose end
    /// leaves no request to use them: [`Self::drain`] drops them.
    pub fn end_endpoint(&mut self, endpoint: u64)
    {
        self.slab.end_holder(slab_tag(endpoint));
    }

    /// Whether holds of an ended endpoint of the tag `endpoint` are still to
    /// be dropped, so the tag serves no other endpoint yet.
    #[must_use]
    pub fn is_draining(&self, endpoint: u64) -> bool
    {
        self.slab.is_draining(slab_tag(endpoint))
    }

    /// Whether [`Self::drain`] has holds to drop.
    #[must_use]
    pub const fn has_drain(&self) -> bool
    {
        self.slab.has_drain()
    }

    /// Drop a batch of the holds of ended endpoints, at most [`DRAIN_BATCH`],
    /// and free each node left with no holder. No open names such a node: the
    /// opens of an ended endpoint end with it, and an open is made through a
    /// node cap of its own session's endpoint.
    pub fn drain(&mut self)
    {
        let _ = self.slab.drain(DRAIN_BATCH, |node| node.loc.key());
    }

    /// Free the node whose on-disk slot is `loc`.
    /// Called from `FS_REMOVE` / `FS_RENAME`: every cap on the unlinked entry
    /// stops resolving, and a follow-on `FS_CREATE` that lands at the same
    /// disk slot gets a fresh node rather than the stale one. The freed
    /// node's id is kept for [`Self::take_orphaned_node`].
    pub fn invalidate_for_loc(&mut self, loc: DirEntryLocation)
    {
        let key = loc.key();
        let id = self.slab.id_of(key).and_then(NodeId::new);
        if self.slab.remove_key(key).is_some()
            && let Some(id) = id
        {
            debug_assert!(
                self.orphaned_node.is_none(),
                "two nodes freed by one request"
            );
            self.orphaned_node = Some(id);
        }
    }

    /// The node a removal or rename freed since the last call, for the
    /// dispatching thread to release its opens: no open cap resolves to the node
    /// any more, so each open's pages would otherwise wait for an
    /// `FS_CLOSE`.
    pub fn take_orphaned_node(&mut self) -> Option<NodeId>
    {
        self.orphaned_node.take()
    }

    /// Update the cluster and size fields of a non-root node entry.
    /// Used by `FS_WRITE` after extending the file's cluster chain.
    pub fn update_size_and_cluster(&mut self, id: NodeId, new_cluster: u32, new_size: u32)
    {
        if let Some(mut node) = self.slab.get(id.raw())
        {
            node.cluster = new_cluster;
            node.size = new_size;
            let _ = self.slab.set(id.raw(), node);
        }
    }
}

/// The namespace protocol's answer to a failed directory walk: the
/// driver's own heap exhaustion is `OutOfResources`, every other failure
/// (a block read that failed, a corrupt directory or chain) `IoError`, so
/// a client tells either from a name the directory does not hold
/// (`NotFound`). A walk returns only `Io`, `Corrupt` and `NoMemory`.
fn ns_error(err: FatError) -> NsError
{
    match err
    {
        FatError::NoMemory => NsError::OutOfResources,
        FatError::Io
        | FatError::Corrupt
        | FatError::NoSpace
        | FatError::FileTooLarge
        | FatError::Exists => NsError::IoError,
    }
}

/// `NamespaceBackend` over a FAT volume.
///
/// Holds borrowed access to fatfs's long-lived state. Constructed
/// per-request by the dispatching thread and dropped after the reply
/// is sent.
pub struct FatfsBackend<'a>
{
    state: &'a mut FatState,
    cache: &'a PageCache,
    ipc_buf: *mut u64,
    nodes: &'a mut NodeTable,
    /// The tag of the endpoint the request came in on, which holds the nodes
    /// it reaches.
    endpoint: u64,
}

impl<'a> FatfsBackend<'a>
{
    pub fn new(
        state: &'a mut FatState,
        cache: &'a PageCache,
        ipc_buf: *mut u64,
        nodes: &'a mut NodeTable,
        endpoint: u64,
    ) -> Self
    {
        Self {
            state,
            cache,
            ipc_buf,
            nodes,
            endpoint,
        }
    }

    fn root_cluster_sentinel(&self) -> u32
    {
        match self.state.fat_type
        {
            FatType::Fat32 => self.state.root_cluster,
            // FAT16 fixed-root sentinel — `dir.rs` already treats
            // cluster 0 as "the fixed-area root".
            FatType::Fat16 => 0,
        }
    }

    /// The cluster of directory `dir`: the root sentinel for `NodeId(0)`,
    /// else a directory node's cluster.
    ///
    /// # Errors
    /// [`NsError::NotFound`] when `dir` is absent from the table (its entry
    /// was removed or renamed); [`NsError::NotADirectory`] when it names a
    /// file; [`NsError::IoError`] when it names a directory whose
    /// cluster lies outside the data region. That cluster comes from a
    /// corrupt directory entry: cluster 0 would name the FAT16 fixed root,
    /// so serving it would turn a cap on the subdirectory into one on the
    /// root.
    fn cluster_for(&self, dir: NodeId) -> Result<u32, NsError>
    {
        if dir.raw() == 0
        {
            return Ok(self.root_cluster_sentinel());
        }
        let node = self.nodes.get(dir).ok_or(NsError::NotFound)?;
        if node.kind != NodeKind::Dir
        {
            return Err(NsError::NotADirectory);
        }
        if !self.state.is_data_cluster(node.cluster)
        {
            return Err(NsError::IoError);
        }
        Ok(node.cluster)
    }

    /// The kind of node an on-disk entry is, by its directory attribute.
    pub fn entry_kind(entry: &DirEntry) -> NodeKind
    {
        if entry.attr & 0x10 != 0
        {
            NodeKind::Dir
        }
        else
        {
            NodeKind::File
        }
    }
}

impl NamespaceBackend for FatfsBackend<'_>
{
    fn lookup(&mut self, dir: NodeId, name: &[u8]) -> Result<EntryView, NsError>
    {
        let dir_cluster = self.cluster_for(dir)?;

        // Resolves a single component against `dir_cluster` and also
        // surfaces the on-disk `DirEntryLocation` so the write-side
        // dispatch can patch metadata in place without re-scanning the
        // parent directory.
        let (entry, loc) =
            match find_in_directory(dir_cluster, name, self.state, self.cache, self.ipc_buf)
            {
                Ok(Some(found)) => found,
                Ok(None) => return Err(NsError::NotFound),
                Err(e) => return Err(ns_error(e)),
            };

        let kind = Self::entry_kind(&entry);
        let node_id = self
            .nodes
            .alloc(
                self.endpoint,
                FatNode {
                    cluster: entry.cluster,
                    size: entry.size,
                    kind,
                    loc,
                },
            )
            .ok_or(NsError::OutOfResources)?;

        // Rights composition (`parent ∩ entry.max ∩ requested`) means a
        // dir's `max_rights` ceiling must include every bit a child
        // file or subdir might legitimately inherit — otherwise the
        // walk drops `READ` (or `WRITE`) on a leaf because an
        // intermediate dir cleared it. Dirs therefore carry the full
        // mask (the request gate still checks each operation's right on
        // the leaf's badge, `driver::TABLE`); files narrow to the
        // file-only set.
        let max = match kind
        {
            NodeKind::Dir => NamespaceRights::ALL,
            NodeKind::File => NamespaceRights::from_raw(
                rights::STAT | rights::READ | rights::WRITE | rights::EXEC,
            ),
            // A FAT volume holds no socket or FIFO: `kind` is a file's or a
            // directory's.
            NodeKind::Socket | NodeKind::Fifo => NamespaceRights::NONE,
        };
        Ok(EntryView {
            target: EntryTarget::Local(node_id),
            kind,
            size_hint: u64::from(entry.size),
            // FAT directory `DIR_ATTR_READ_ONLY` is not honoured here;
            // tracked as a follow-up Issue.
            max_rights: max,
            visible_requires: NamespaceRights::NONE,
        })
    }

    fn readdir_entry(&mut self, dir: NodeId, idx: u32) -> Result<Option<EntryName>, NsError>
    {
        let dir_cluster = self.cluster_for(dir)?;
        let entry = match read_dir_entry_at_index(
            dir_cluster,
            u64::from(idx),
            self.state,
            self.cache,
            self.ipc_buf,
        )
        {
            Ok(Some(entry)) => entry,
            Ok(None) => return Ok(None),
            Err(e) => return Err(ns_error(e)),
        };
        let mut name_buf = [0u8; MAX_LFN_UTF8];
        // A long name past the protocol's name limit is listed under its
        // short name.
        let len = entry.write_display_name(&mut name_buf, namespace_protocol::MAX_NAME_LEN);
        let kind = Self::entry_kind(&entry);
        // No FAT entry is hidden: `lookup` reports `visible_requires`
        // NONE for every entry, and readdir MUST agree with it.
        // `write_display_name` writes at most the buffer.
        EntryName::new(
            name_buf.get(..len).unwrap_or_default(),
            kind,
            NamespaceRights::NONE,
        )
        .map_or(Err(NsError::IoError), |name| Ok(Some(name)))
    }

    fn may_hide_entries(&mut self, _dir: NodeId) -> bool
    {
        // FAT stores no visibility rights: every entry's `visible_requires` is NONE
        // (see `lookup` and `readdir_entry`), so `NS_READDIR` can index the
        // directory directly.
        false
    }

    fn stat(&mut self, node: NodeId) -> Result<NodeStat, NsError>
    {
        if node.raw() == 0
        {
            return Ok(NodeStat {
                size: 0,
                mtime_us: 0,
                kind: NodeKind::Dir,
            });
        }
        let n = self.nodes.get(node).ok_or(NsError::NotFound)?;
        Ok(NodeStat {
            size: u64::from(n.size),
            mtime_us: 0,
            kind: n.kind,
        })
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
