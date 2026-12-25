// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/src/tmpfs/entries.rs

//! The labels of the tmpfs backend that start a session or an open, or
//! change a directory's entries, each on a node cap: `FS_SESSION`,
//! `FS_OPEN`, `FS_CREATE`, `FS_MKDIR`, `FS_REMOVE` and `FS_RENAME`
//! (services/fs/docs/fs-driver-protocol.md).

use fs_session::request::{OpenRequest, Started, record_open, request_session, start_session};
use fs_session::sweep::SweepSchedule;
use ipc::IpcMessage;
use ipc::serve::Reply;
use namespace_protocol::driver::{self, CreateOpen};
use namespace_protocol::rights::LOOKUP;
use namespace_protocol::{NamespaceRights, NodeId, NodeKind, OpenRef};
use viewd_tmpfs::{Kind, NodeRef};

use super::backend::{ceiling, node_id, node_kind, node_ref};
use super::files::reply_keeping_none;
use super::{Request, Tmpfs, Undo};

/// The rights the cap on a new entry of `kind` carries: those of the
/// directory cap `request` came on, narrowed to the kind's ceiling;
/// `PERMISSION_DENIED` when none is left, since no cap carries no right.
pub(super) fn entry_rights(request: &Request<'_, '_>, kind: Kind) -> Result<NamespaceRights, u64>
{
    let rights = request.rights.intersect(ceiling(kind));
    if rights.is_empty()
    {
        return Err(ipc::fs_errors::PERMISSION_DENIED);
    }
    Ok(rights)
}

impl Tmpfs
{
    /// Make the entry `name` of `kind` in the directory `request` names:
    /// the new node, or the `fs_errors` code.
    fn make(&self, request: &Request<'_, '_>, name: &[u8], kind: Kind) -> Result<NodeRef, u64>
    {
        let dir = node_ref(request.node).ok_or(ipc::fs_errors::INVALID_BADGE)?;
        self.trees()
            .apply(dir.tree, |tree, src| tree.create(src, dir, name, kind))
    }

    /// A node cap on `node` carrying `rights`, minted on the tmpfs endpoint.
    pub(super) fn mint(&self, node: NodeRef, rights: NamespaceRights) -> Option<u64>
    {
        syscall::cap_derive_badge(
            self.endpoint,
            syscall_abi::RIGHTS_EP_SEND_GRANT,
            namespace_protocol::pack(node_id(node), rights),
        )
        .ok()
    }

    /// Whether `node` names a live node, of `kind` when one is asked for.
    fn is_live(&self, node: NodeId, kind: Option<Kind>) -> bool
    {
        let Some(node) = node_ref(node)
        else
        {
            return false;
        };
        let mut trees = self.trees();
        trees.tree(node.tree).is_some_and(|(tree, src)| {
            tree.stat(src, node)
                .is_ok_and(|stat| kind.is_none_or(|kind| stat.kind == kind))
        })
    }

    /// `FS_SESSION` on a live node: a session charged through the request's
    /// charge-only handle, its session cap and the client's liveness copy in
    /// the reply.
    pub(super) fn start_session(
        &self,
        request: &Request<'_, '_>,
        sweeps: &mut SweepSchedule,
        reply: &mut Reply,
    ) -> Option<Undo>
    {
        if !self.is_live(request.node, None)
        {
            reply_keeping_none(request.admitted, ipc::fs_errors::INVALID_BADGE, reply);
            return None;
        }
        let Some((&handle, rest)) = request.admitted.caps().split_first()
        else
        {
            reply.set_status(ipc::fs_errors::INVALID_ARGUMENT);
            return None;
        };
        for &cap in rest
        {
            let _ = syscall::cap_delete(cap);
        }
        match start_session(handle, self.endpoint, 0, &self.sessions, sweeps, self)
        {
            Ok(Started {
                id,
                session_cap,
                liveness,
            }) =>
            {
                let answer = IpcMessage::builder(ipc::fs_errors::SUCCESS)
                    .cap(session_cap)
                    .cap(liveness)
                    .build();
                reply.set_or_delete_caps(answer);
                Some(Undo::Session(id))
            }
            Err(code) =>
            {
                reply.set_status(code);
                None
            }
        }
    }

    /// The open `open` recorded in `session` and its open cap: the cap, or
    /// the `fs_errors` code, the open closed.
    fn record(&self, session: u64, open: OpenRequest) -> Result<(u64, u64), u64>
    {
        let id = record_open(session, open, &self.sessions, self)?;
        let Some(cap) = open.mint(id)
        else
        {
            // Closing the open deletes its release SEND.
            self.sessions().close(OpenRef(id), self);
            return Err(ipc::fs_errors::IO_ERROR);
        };
        Ok((id, cap))
    }

    /// `FS_OPEN` on a file's node cap: an open in the session the request's
    /// session cap names, with the release SEND it carries, and its open cap
    /// in the reply.
    pub(super) fn open(&self, request: &Request<'_, '_>, reply: &mut Reply) -> Option<Undo>
    {
        if !self.is_live(request.node, Some(Kind::File))
        {
            reply_keeping_none(request.admitted, ipc::fs_errors::INVALID_BADGE, reply);
            return None;
        }
        let (session, release_send) = match request_session(request.admitted.caps(), self.endpoint)
        {
            Ok(session) => session,
            Err(code) =>
            {
                reply_keeping_none(request.admitted, code, reply);
                return None;
            }
        };
        let open = OpenRequest {
            node_id: request.node,
            rights: request.rights,
            service: self.endpoint,
            release_send,
        };
        match self.record(session, open)
        {
            Ok((id, cap)) =>
            {
                reply.set_or_delete_caps(
                    IpcMessage::builder(ipc::fs_errors::SUCCESS)
                        .cap(cap)
                        .build(),
                );
                Some(Undo::Open(OpenRef(id)))
            }
            Err(code) =>
            {
                reply.set_status(code);
                None
            }
        }
    }

    /// Make the entry `name` of `kind` in the directory `request` names and
    /// reply with its kind in word 0 and its node cap, which carries the
    /// rights [`entry_rights`] gives it; a refusal's code otherwise, no entry
    /// made. A cap that cannot be minted leaves the entry and answers
    /// `IO_ERROR`.
    pub(super) fn make_entry(
        &self,
        request: &Request<'_, '_>,
        name: &[u8],
        kind: Kind,
        reply: &mut Reply,
    )
    {
        let made = entry_rights(request, kind)
            .and_then(|rights| self.make(request, name, kind).map(|node| (node, rights)));
        let (node, rights) = match made
        {
            Ok(made) => made,
            Err(code) =>
            {
                reply.set_status(code);
                return;
            }
        };
        match self.mint(node, rights)
        {
            Some(cap) => reply.set_or_delete_caps(
                IpcMessage::builder(ipc::fs_errors::SUCCESS)
                    .word(0, node_kind(kind) as u64)
                    .cap(cap)
                    .build(),
            ),
            None => reply.set_status(ipc::fs_errors::IO_ERROR),
        }
    }

    /// `FS_CREATE`: a new empty file in the directory, its node cap in the
    /// reply; with `CREATE_OPEN`, opened in the request's session instead
    /// ([`Self::create_open`]).
    pub(super) fn create(&self, request: &Request<'_, '_>, reply: &mut Reply) -> Option<Undo>
    {
        let (name, how) = match driver::decode_named(request.admitted)
        {
            Ok(named) => named,
            Err(code) =>
            {
                reply_keeping_none(request.admitted, code, reply);
                return None;
            }
        };
        if how != CreateOpen::No
        {
            return self.create_open(request, name, how, reply);
        }
        // A plain create takes no cap, and the gate admits the ones a
        // create-open carries.
        for &cap in request.admitted.caps()
        {
            let _ = syscall::cap_delete(cap);
        }
        self.make_entry(request, name, Kind::File, reply);
        None
    }

    /// `FS_CREATE` with `CREATE_OPEN`: the open recorded in the request's
    /// session first, then the file made, or with `CREATE_OPEN_EXISTING` the
    /// file the directory holds under `name` found; the file's kind in word
    /// 0, its size in word 1, and the open cap in the reply.
    fn create_open(
        &self,
        request: &Request<'_, '_>,
        name: &[u8],
        how: CreateOpen,
        reply: &mut Reply,
    ) -> Option<Undo>
    {
        // The open cap carries the rights a node cap on the new file would.
        let rights = match entry_rights(request, Kind::File)
        {
            Ok(rights) => rights,
            Err(code) =>
            {
                reply_keeping_none(request.admitted, code, reply);
                return None;
            }
        };
        let (session, release_send) = match request_session(request.admitted.caps(), self.endpoint)
        {
            Ok(session) => session,
            Err(code) =>
            {
                reply_keeping_none(request.admitted, code, reply);
                return None;
            }
        };
        // The open names the root until the file exists; no request reaches
        // it before then, since its cap is not handed out yet.
        let open = OpenRequest {
            node_id: NodeId::ROOT,
            rights,
            service: self.endpoint,
            release_send,
        };
        let (id, open_cap) = match self.record(session, open)
        {
            Ok(recorded) => recorded,
            Err(code) =>
            {
                reply.set_status(code);
                return None;
            }
        };
        let file = self.file_to_open(request, name, how);
        let file = file.and_then(|(file, size)| {
            if self.sessions().set_node(OpenRef(id), node_id(file))
            {
                Ok(size)
            }
            else
            {
                Err(ipc::fs_errors::INVALID_BADGE)
            }
        });
        match file
        {
            Ok(size) =>
            {
                reply.set_or_delete_caps(
                    IpcMessage::builder(ipc::fs_errors::SUCCESS)
                        .word(0, NodeKind::File as u64)
                        .word(1, size)
                        .cap(open_cap)
                        .build(),
                );
                Some(Undo::Open(OpenRef(id)))
            }
            Err(code) =>
            {
                let _ = syscall::cap_delete(open_cap);
                self.sessions().close(OpenRef(id), self);
                reply.set_status(code);
                None
            }
        }
    }

    /// The file a create-open opens and its size: with
    /// `CREATE_OPEN_EXISTING`, the one the directory holds under `name`
    /// (`IS_A_DIRECTORY` for a directory, `PERMISSION_DENIED` when the
    /// parent's rights lack `LOOKUP`, without which no request resolves a
    /// name in it); otherwise a new entry.
    fn file_to_open(
        &self,
        request: &Request<'_, '_>,
        name: &[u8],
        how: CreateOpen,
    ) -> Result<(NodeRef, u64), u64>
    {
        let dir = node_ref(request.node).ok_or(ipc::fs_errors::INVALID_BADGE)?;
        let found = self.trees().apply(dir.tree, |tree, src| {
            if how != CreateOpen::NewOrExisting
            {
                return Ok(None);
            }
            match tree.lookup(src, dir, name)
            {
                Ok((file, kind)) => Ok(Some((
                    file,
                    kind,
                    tree.stat(src, file).map_or(0, |s| s.size),
                ))),
                Err(viewd_tmpfs::Error::NotFound) => Ok(None),
                Err(e) => Err(e),
            }
        })?;
        match found
        {
            Some(_) if !request.rights.contains(LOOKUP) => Err(ipc::fs_errors::PERMISSION_DENIED),
            Some((_, Kind::Dir, _)) => Err(ipc::fs_errors::IS_A_DIRECTORY),
            Some((file, Kind::File, size)) => Ok((file, size)),
            // A socket or a FIFO holds no bytes to open.
            Some((_, Kind::Socket | Kind::Fifo, _)) => Err(ipc::fs_errors::INVALID_ARGUMENT),
            None => self.make(request, name, Kind::File).map(|file| (file, 0)),
        }
    }

    /// `FS_MKDIR`: a new empty directory, its node cap in the reply.
    pub(super) fn mkdir(&self, request: &Request<'_, '_>, reply: &mut Reply)
    {
        let name = match driver::decode_named(request.admitted)
        {
            Ok((name, _)) => name,
            Err(code) =>
            {
                reply.set_status(code);
                return;
            }
        };
        self.make_entry(request, name, Kind::Dir, reply);
    }

    /// `FS_REMOVE`: the entry, a file, a socket, a FIFO or an empty
    /// directory, removed, and every open of it closed; a socket's or a
    /// FIFO's objects go with it, every cap handed out on them revoked.
    pub(super) fn remove(&self, request: &Request<'_, '_>, reply: &mut Reply)
    {
        let removed = driver::decode_named(request.admitted).and_then(|(name, _)| {
            let dir = node_ref(request.node).ok_or(ipc::fs_errors::INVALID_BADGE)?;
            self.trees()
                .apply(dir.tree, |tree, src| tree.remove(src, dir, name))
        });
        match removed
        {
            Ok(node) =>
            {
                self.sessions().close_node(node_id(node), self);
                reply.set_status(ipc::fs_errors::SUCCESS);
            }
            Err(code) => reply.set_status(code),
        }
    }

    /// `FS_RENAME`: an entry of the directory renamed within it.
    pub(super) fn rename(&self, request: &Request<'_, '_>, reply: &mut Reply)
    {
        let renamed = driver::decode_rename(request.admitted).and_then(|(from, to)| {
            let dir = node_ref(request.node).ok_or(ipc::fs_errors::INVALID_BADGE)?;
            self.trees()
                .apply(dir.tree, |tree, src| tree.rename(src, dir, from, to))
        });
        reply.set_status(match renamed
        {
            Ok(()) => ipc::fs_errors::SUCCESS,
            Err(code) => code,
        });
    }
}
