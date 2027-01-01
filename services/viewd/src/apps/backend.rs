// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/src/apps/backend.rs

//! The app trees as a namespace backend: the walks, stats and listings of
//! the `NS_*` labels, served through `namespace_protocol::dispatch_request`,
//! which checks each request's rights and mints the node caps a walk
//! reaches. A node's id names its app and its node in the app's tree
//! (`viewd_apps::AppNode`).

use namespace_protocol::rights::{EXEC, LOOKUP, READ, READDIR, STAT};
use namespace_protocol::{
    EntryName, EntryTarget, EntryView, MemoryReply, NamespaceBackend, NamespaceRights, NodeId,
    NodeKind, NodeStat, NsError,
};
use viewd_apps::{AppNode, Kind, Miss};

use super::Apps;
use crate::bound::Bound;

/// The rights a node cap on a file of an app tree carries at most: read
/// and run.
pub(super) const FILE_CEILING: NamespaceRights = NamespaceRights::from_raw(STAT | READ | EXEC);

/// The rights a node cap on a directory of an app tree carries at most:
/// walked and listed, and the read and run rights its files take.
pub(super) const DIR_CEILING: NamespaceRights =
    NamespaceRights::from_raw(LOOKUP | READDIR | STAT | READ | EXEC);

/// The namespace protocol's kind of `kind`.
const fn node_kind(kind: Kind) -> NodeKind
{
    match kind
    {
        Kind::Dir => NodeKind::Dir,
        Kind::File => NodeKind::File,
    }
}

/// The ceiling of a node of `kind`.
const fn ceiling(kind: Kind) -> NamespaceRights
{
    match kind
    {
        Kind::Dir => DIR_CEILING,
        Kind::File => FILE_CEILING,
    }
}

/// The wire error of a tree's miss.
const fn ns_error(miss: Miss) -> NsError
{
    match miss
    {
        Miss::NotFound => NsError::NotFound,
        Miss::NotDir => NsError::NotADirectory,
    }
}

/// The app trees, for one request.
pub(super) struct Backend<'a>
{
    pub(super) apps: &'a Apps,
    /// The bound of the request's reads of the store.
    pub(super) bound: &'a Bound,
}

impl Backend<'_>
{
    /// The app and the tree `node` names: `NotFound` for a node of no app,
    /// `IoError` for an app whose tree cannot be had (its seal refused, or
    /// unread).
    fn tree(&self, node: NodeId) -> Result<(AppNode, std::sync::Arc<viewd_apps::Index>), NsError>
    {
        let node = AppNode::unpack(node.raw()).ok_or(NsError::NotFound)?;
        let tree = self
            .apps
            .tree(node.app, self.bound)
            .ok_or(NsError::IoError)?;
        Ok((node, tree))
    }
}

impl NamespaceBackend for Backend<'_>
{
    fn lookup(&mut self, dir: NodeId, name: &[u8]) -> Result<EntryView, NsError>
    {
        let (dir, tree) = self.tree(dir)?;
        let (node, kind) = tree.lookup(dir.node, name).map_err(ns_error)?;
        let id = AppNode { app: dir.app, node }
            .pack()
            .ok_or(NsError::IoError)?;
        Ok(EntryView {
            target: EntryTarget::Local(NodeId::from_raw_truncated(id)),
            kind: node_kind(kind),
            size_hint: tree.size(node).unwrap_or(0),
            max_rights: ceiling(kind),
            visible_requires: NamespaceRights::NONE,
        })
    }

    fn readdir_entry(&mut self, dir: NodeId, idx: u32) -> Result<Option<EntryName>, NsError>
    {
        let (dir, tree) = self.tree(dir)?;
        let index = usize::try_from(idx).map_err(|_| NsError::InvalidOffset)?;
        match tree.entry(dir.node, index).map_err(ns_error)?
        {
            Some((name, kind)) => EntryName::new(name, node_kind(kind), NamespaceRights::NONE)
                .map(Some)
                .ok_or(NsError::IoError),
            None => Ok(None),
        }
    }

    fn may_hide_entries(&mut self, _dir: NodeId) -> bool
    {
        false
    }

    fn stat(&mut self, node: NodeId) -> Result<NodeStat, NsError>
    {
        let (node, tree) = self.tree(node)?;
        let kind = tree.kind(node.node).ok_or(NsError::NotFound)?;
        Ok(NodeStat {
            size: tree.size(node.node).unwrap_or(0),
            mtime_us: 0,
            kind: node_kind(kind),
        })
    }

    // The reads are `FS_READ` and `FS_READ_MEMORY`, which the apps thread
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
