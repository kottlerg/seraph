// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/src/tmpfs/backend.rs

//! The tmpfs trees as a namespace backend: the walks, stats and listings of
//! the `NS_*` labels, served through `namespace_protocol::dispatch_request`,
//! which checks each request's rights and mints the node caps a walk
//! reaches.

use namespace_protocol::rights::{EXEC, READ, STAT, WRITE};
use namespace_protocol::{
    EntryName, EntryTarget, EntryView, MemoryReply, NamespaceBackend, NamespaceRights, NodeId,
    NodeKind, NodeStat, NsError,
};
use viewd_tmpfs::{Error, Kind, NodeRef};

use super::pages::Trees;

/// The rights a node cap on a file carries at most: a file has no entries.
pub(super) const FILE_CEILING: NamespaceRights =
    NamespaceRights::from_raw(STAT | READ | WRITE | EXEC);

/// The rights a node cap on a directory carries at most.
pub(super) const DIR_CEILING: NamespaceRights = NamespaceRights::ALL;

/// The rights a node cap on a socket carries at most: `WRITE` connects.
pub(super) const SOCKET_CEILING: NamespaceRights = NamespaceRights::from_raw(STAT | WRITE);

/// The rights a node cap on a FIFO carries at most: `READ` opens its read
/// end, `WRITE` its write end.
pub(super) const FIFO_CEILING: NamespaceRights = NamespaceRights::from_raw(STAT | READ | WRITE);

/// The ceiling of a node of `kind`.
pub(super) const fn ceiling(kind: Kind) -> NamespaceRights
{
    match kind
    {
        Kind::Dir => DIR_CEILING,
        Kind::File => FILE_CEILING,
        Kind::Socket => SOCKET_CEILING,
        Kind::Fifo => FIFO_CEILING,
    }
}

/// The namespace protocol's kind of `kind`.
pub(super) const fn node_kind(kind: Kind) -> NodeKind
{
    match kind
    {
        Kind::Dir => NodeKind::Dir,
        Kind::File => NodeKind::File,
        Kind::Socket => NodeKind::Socket,
        Kind::Fifo => NodeKind::Fifo,
    }
}

/// The node `node` names, as a tree reads it.
pub(super) const fn node_ref(node: NodeId) -> Option<NodeRef>
{
    NodeRef::unpack(node.raw())
}

/// The node id of `node`.
pub(super) const fn node_id(node: NodeRef) -> NodeId
{
    NodeId::from_raw_truncated(node.pack())
}

/// The wire error of a tree's refusal of a walk, a stat or a listing.
const fn ns_error(e: Error) -> NsError
{
    match e
    {
        Error::Stale | Error::NotFound => NsError::NotFound,
        Error::NotDir => NsError::NotADirectory,
        Error::IsDir => NsError::IsADirectory,
        Error::InvalidName => NsError::InvalidName,
        Error::WrongKind => NsError::NotSupported,
        Error::Exists | Error::NotEmpty | Error::TooManyNodes | Error::NoSpace | Error::Refused =>
        {
            NsError::IoError
        }
    }
}

/// The trees, borrowed for one request.
pub(super) struct Backend<'t>
{
    pub(super) trees: &'t mut Trees,
}

impl NamespaceBackend for Backend<'_>
{
    fn lookup(&mut self, dir: NodeId, name: &[u8]) -> Result<EntryView, NsError>
    {
        let dir = node_ref(dir).ok_or(NsError::NotFound)?;
        let (tree, src) = self.trees.tree(dir.tree).ok_or(NsError::NotFound)?;
        let (node, kind) = tree.lookup(src, dir, name).map_err(ns_error)?;
        // A directory's size is its number of entries, no hint of bytes.
        let size_hint = match kind
        {
            Kind::Dir => 0,
            Kind::File | Kind::Socket | Kind::Fifo =>
            {
                tree.stat(src, node).map_or(0, |stat| stat.size)
            }
        };
        Ok(EntryView {
            target: EntryTarget::Local(node_id(node)),
            kind: node_kind(kind),
            size_hint,
            max_rights: ceiling(kind),
            visible_requires: NamespaceRights::NONE,
        })
    }

    fn readdir_entry(&mut self, dir: NodeId, idx: u32) -> Result<Option<EntryName>, NsError>
    {
        let dir = node_ref(dir).ok_or(NsError::NotFound)?;
        let (tree, src) = self.trees.tree(dir.tree).ok_or(NsError::NotFound)?;
        match tree.entry(src, dir, idx).map_err(ns_error)?
        {
            Some(entry) =>
            {
                EntryName::new(entry.name(), node_kind(entry.kind), NamespaceRights::NONE)
                    .map(Some)
                    .ok_or(NsError::IoError)
            }
            None => Ok(None),
        }
    }

    fn may_hide_entries(&mut self, _dir: NodeId) -> bool
    {
        false
    }

    fn stat(&mut self, node: NodeId) -> Result<NodeStat, NsError>
    {
        let node = node_ref(node).ok_or(NsError::NotFound)?;
        let (tree, src) = self.trees.tree(node.tree).ok_or(NsError::NotFound)?;
        let stat = tree.stat(src, node).map_err(ns_error)?;
        Ok(NodeStat {
            size: stat.size,
            mtime_us: 0,
            kind: node_kind(stat.kind),
        })
    }

    // The reads are `FS_READ` and `FS_READ_MEMORY`, which the tmpfs thread
    // serves itself; no `NS_*` label reaches these.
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
