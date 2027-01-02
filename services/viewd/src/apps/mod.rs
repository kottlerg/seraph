// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/src/apps/mod.rs

//! The app trees: each app of the view's `/apps` served read-only from its
//! store directory, by seal hash, on the apps endpoint, as a filesystem
//! driver serves its namespace endpoint (services/viewd/docs/apps.md,
//! services/fs/docs/fs-driver-protocol.md).
//!
//! sessiond makes the apps endpoint and keeps its original, and hands viewd a
//! copy in the named bootstrap round (`viewd_labels::APPS_NAME`). `INIT`
//! starts one thread that receives on it ([`Apps::start`]); the view's
//! `/apps/<identifier>` entries are forwarded to the roots of the app trees
//! ([`Apps::root`]), which the namespace threads mint without a call.
//!
//! An app's tree is its seal's lines ([`trees`]): at its first reach procmgr
//! verifies the seal (`READ_APP_FILE` of the reserved path `seal`, which no
//! seal lists, so its `NOT_IN_SEAL` answers that the seal verified), and viewd
//! reads the seal's body back from the store, checked against the row's seal
//! hash, so its lines are those procmgr verified. A file is served only as the
//! line it names commits it ([`files`]): each read reads its block into memory
//! viewd alone maps and hands it over only once the block's path in the file's
//! hash tree, the nodes of the tree file the store keeps beside it, checks up
//! to the line's root (`viewd_apps::FileCheck`); `FS_OPEN` checks the tree
//! file's length and top node.
//!
//! Every request passes the request gate on
//! `namespace_protocol::driver::TABLE` before a handler sees it, then
//! `viewd_apps::action`, which refuses every request that would change a
//! tree. The `NS_*` labels go to `namespace_protocol::dispatch_request`
//! over the trees ([`backend`]); the `FS_*` labels to the handlers of
//! [`files`]. The sessions, opens and held pages are `fs_session`'s: their
//! records in pages each session's client pays for, and the pages a read
//! lends charged through the same session's charge-only handle. An open is
//! its record alone: the store's files the reads go through are held in a
//! cache every client shares ([`files::Reader`]).
//!
//! # Threads and locks
//!
//! One thread serves the endpoint, each request's reads of the store within one
//! [`Bound`] of `viewd_apps::REQUEST_DEADLINE_MS`; the namespace threads only mint the
//! roots ([`Apps::root`]), which reads no lock. The sessions, with the
//! pages they lend, and the trees each sit under a lock, and no handler takes
//! one with the other held. The files held open are the apps thread's own.

mod backend;
mod files;
mod trees;

pub(crate) use self::trees::{Unread, read_bounded};

use std::sync::{Mutex, MutexGuard, PoisonError};

use fs_session::ends::Ends;
use fs_session::sessions::Sessions;
use fs_session::sweep::{SweepMark, SweepSchedule};
use ipc::IpcMessage;
use ipc::gate::{Admitted, gate};
use ipc::serve::{Reply, next_request};
use namespace_protocol::driver::{self, DriverOp, Holder};
use namespace_protocol::{NamespaceRights, NodeId, NodeRequest, OpenRef};
use viewd_apps::{Action, AppNode, Held};

use self::files::Reader;
use self::trees::Trees;
use crate::bound::Bound;
use crate::tmpfs::pages::Pages;

/// Left by the donation-end thread when memmgr signals the end of a donation
/// (`crate::start_donation_end`); the apps thread takes it after a turn.
static SWEEP: SweepMark = SweepMark::new();

/// What a success reply left in the reply slot hands the client, undone when
/// that reply is not delivered, since the client then holds no cap through
/// which to undo it.
#[derive(Clone, Copy)]
enum Undo
{
    /// The page an `FS_READ_MEMORY` reply hands over, held on `open` under
    /// `cookie`: released as `FS_RELEASE_MEMORY` would.
    Page
    {
        open: OpenRef, cookie: u64
    },
    /// The open an `FS_OPEN` reply names: closed.
    Open(OpenRef),
    /// The session, by id, an `FS_SESSION` reply names: ended.
    Session(u64),
}

/// Where an app of the view lies: its store directory and the row's pin and
/// seal hash, which procmgr verifies its seal under, and its identifier, for
/// the log.
pub(crate) struct Place
{
    pub(crate) directory: Vec<u8>,
    pub(crate) pin: [u8; 64],
    pub(crate) seal_hash: [u8; 64],
    pub(crate) identifier: Vec<u8>,
}

/// The app trees of one session's view.
pub(crate) struct Apps
{
    /// viewd's copy of the apps endpoint: it receives on it and mints the
    /// node, open and session caps on it.
    endpoint: u64,
    /// The view's apps, by their index in the view.
    places: Vec<Place>,
    sessions: Mutex<Sessions<Pages>>,
    trees: Mutex<Trees>,
}

impl Apps
{
    /// Serve the apps `places` names on `endpoint`, its sessions in a window
    /// of `session_window` pages and their index in pages charged through
    /// `scratch`, the session-scratch node's charge-only handle, what clients
    /// derive from ended through `ends`, and start
    /// the thread that serves them. The `viewd_errors` code otherwise.
    pub(crate) fn start(
        endpoint: u64,
        scratch: u64,
        (session_window, ends): (u64, Ends),
        places: Vec<Place>,
    ) -> Result<&'static Self, u64>
    {
        let reader = Reader::new().ok_or_else(|| {
            std::os::seraph::log!(error: "apps: no memory for the read buffers");
            ipc::viewd_errors::OUT_OF_MEMORY
        })?;
        let apps: &'static Self = Box::leak(Box::new(Self {
            endpoint,
            places,
            sessions: Mutex::new(crate::tmpfs::no_sessions(session_window, scratch, ends)),
            trees: Mutex::new(Trees::new()),
        }));
        std::thread::Builder::new()
            .spawn(move || apps.serve(reader))
            .map_err(|e| {
                std::os::seraph::log!(error: "apps: thread not started: {e}");
                ipc::viewd_errors::OUT_OF_MEMORY
            })?;
        Ok(apps)
    }

    /// A node cap on the root of the tree of the view's app at `index`,
    /// carrying `rights`: a SEND on the apps endpoint badged with the root's
    /// node id. The tree is read at its first request, not here, so a
    /// namespace thread mints it without a call. `None` when the view holds
    /// no such app or the cap cannot be made.
    pub(crate) fn root(&self, index: usize, rights: NamespaceRights) -> Option<u64>
    {
        if index >= self.places.len()
        {
            return None;
        }
        let id = AppNode {
            app: index,
            node: 0,
        }
        .pack()?;
        syscall::cap_derive_badge(
            self.endpoint,
            syscall_abi::RIGHTS_EP_SEND_GRANT,
            namespace_protocol::pack(NodeId::from_raw_truncated(id), rights),
        )
        .ok()
    }

    /// The mark the apps thread takes when a donation has ended, and the
    /// endpoint it is woken on.
    pub(crate) fn sweep_loop(&self) -> (&'static SweepMark, u64)
    {
        (&SWEEP, self.endpoint)
    }

    fn sessions(&self) -> MutexGuard<'_, Sessions<Pages>>
    {
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn trees(&self) -> MutexGuard<'_, Trees>
    {
        self.trees.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Serve the apps endpoint for viewd's lifetime, the store read through
    /// `reader`. A receive that keeps
    /// failing exits viewd (`ipc::recv_guard`), and sessiond ends the
    /// session.
    fn serve(&'static self, mut reader: Reader) -> !
    {
        let ipc_buf = std::os::seraph::current_ipc_buf();
        let mut guard = ipc::recv_guard::RecvGuard::new(recv_pool::log_recv_failure);
        let mut reply = Reply::new();
        let mut pending: Option<Undo> = None;
        let mut sweeps = SweepSchedule::new();
        loop
        {
            // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
            let received = unsafe { next_request(self.endpoint, &mut reply, ipc_buf) };
            self.settle(&mut pending, &reply);
            let msg = match received
            {
                Ok(msg) => msg,
                Err(e) =>
                {
                    guard.on_failure(e);
                    continue;
                }
            };
            guard.on_success();
            // A store's server that does not answer holds the thread to the
            // request's bound, and fails that request alone.
            let bound = Bound::start(viewd_apps::REQUEST_DEADLINE_MS);
            pending = self.answer(&msg, (&mut sweeps, &mut reader), &bound, &mut reply);
            if bound.left().is_zero()
            {
                // The log drops a line past the deadline of a read, so what the
                // read logged at its failure is lost; this line stands for it.
                std::os::seraph::log!(
                    warn: "apps: a request was ended at its deadline of {} ms",
                    viewd_apps::REQUEST_DEADLINE_MS
                );
            }
            self.sweep_marked(&mut sweeps, &mut pending, &mut reply, ipc_buf);
        }
    }

    /// Sweep the sessions when a donation has ended since the last turn
    /// ([`fs_session::donation`]): the turn's reply goes out first, and
    /// `pending` is settled by it.
    fn sweep_marked(
        &self,
        sweeps: &mut SweepSchedule,
        pending: &mut Option<Undo>,
        reply: &mut Reply,
        ipc_buf: *mut u64,
    )
    {
        if !SWEEP.take()
        {
            return;
        }
        // SAFETY: `ipc_buf` is the calling thread's registered IPC buffer.
        unsafe { reply.flush(self.endpoint, ipc_buf) };
        self.settle(pending, reply);
        fs_session::request::sweep_sessions(&self.sessions, sweeps);
    }

    /// After the send of the slot's reply: undo `pending` when that reply was
    /// not delivered, and clear it either way.
    fn settle(&self, pending: &mut Option<Undo>, reply: &Reply)
    {
        if reply.is_set()
        {
            return;
        }
        let Some(undo) = pending.take()
        else
        {
            return;
        };
        if !reply.undelivered()
        {
            return;
        }
        match undo
        {
            Undo::Page { open, cookie } =>
            {
                self.sessions().release_held(open, cookie);
            }
            Undo::Open(open) =>
            {
                self.sessions().close(open);
            }
            Undo::Session(id) =>
            {
                self.sessions().end_session_by_id(id);
            }
        }
    }

    /// Answer `msg` into `reply`: what to undo when the reply is not
    /// delivered.
    fn answer(
        &self,
        msg: &IpcMessage,
        (sweeps, reader): (&mut SweepSchedule, &mut Reader),
        bound: &Bound,
        reply: &mut Reply,
    ) -> Option<Undo>
    {
        let admitted = match gate(&driver::TABLE, msg)
        {
            Ok(admitted) => admitted,
            Err(refused) =>
            {
                reply.set(refused.reply());
                return None;
            }
        };
        let holder = driver::holder(&admitted);
        let (node, rights, open) = match holder
        {
            Holder::Service => (NodeId::ROOT, NamespaceRights::NONE, None),
            Holder::Node(node, rights) => (node, rights, None),
            Holder::Open(open, rights) =>
            {
                let Some(node) = self.sessions().node(open)
                else
                {
                    reply_keeping_none(&admitted, driver::dead_open(admitted.label()), reply);
                    return None;
                };
                (node, rights, Some(open))
            }
        };
        let request = Request {
            admitted: &admitted,
            node,
            rights,
            bound,
        };
        match (viewd_apps::action(admitted.op(), Held::of(&holder)), open)
        {
            (Action::Refuse(code), _) =>
            {
                reply_keeping_none(&admitted, code, reply);
                None
            }
            (Action::Namespace(op), _) =>
            {
                namespace_protocol::dispatch_request(
                    &mut backend::Backend { apps: self, bound },
                    &NodeRequest::resolved(op, request.node, &admitted),
                    self.endpoint,
                    reply,
                );
                None
            }
            (Action::Session, _) => self.start_session(&request, sweeps, reply),
            (Action::Open, _) => self.open(&request, reader, reply),
            (Action::Read, _) =>
            {
                self.read(&request, reader, reply);
                None
            }
            (Action::ReadMemory, Some(open)) => self.read_memory(&request, reader, open, reply),
            (Action::ReleaseMemory, Some(open)) =>
            {
                let released = self.sessions().release_held(open, admitted.word(0));
                reply.set_status(
                    if released
                    {
                        ipc::fs_errors::SUCCESS
                    }
                    else
                    {
                        ipc::fs_errors::INVALID_BADGE
                    },
                );
                None
            }
            (Action::Close, Some(open)) =>
            {
                let closed = self.sessions().close(open);
                reply.set_status(
                    if closed
                    {
                        ipc::fs_errors::SUCCESS
                    }
                    else
                    {
                        ipc::fs_errors::INVALID_BADGE
                    },
                );
                None
            }
            // `action` gives these only on an open cap, which names an open.
            (Action::ReadMemory | Action::ReleaseMemory | Action::Close, None) =>
            {
                reply_keeping_none(&admitted, ipc::fs_errors::INVALID_BADGE, reply);
                None
            }
        }
    }
}

/// Reply `code` holding none of the request's caps: an `FS_WRITE_MEMORY`
/// source page goes back, as the protocol promises in every outcome, and
/// any other cap is deleted.
fn reply_keeping_none(admitted: &Admitted<'_, DriverOp>, code: u64, reply: &mut Reply)
{
    let mut builder = IpcMessage::builder(code);
    for &cap in admitted.caps()
    {
        if admitted.op() == DriverOp::WriteMemory
        {
            builder = builder.cap(cap);
        }
        else
        {
            let _ = syscall::cap_delete(cap);
        }
    }
    reply.set_or_delete_caps(builder.build());
}

/// An admitted `FS_*` request and what its badge names: the node (an open
/// cap's open's node) and the rights the badge carries.
struct Request<'a, 'm>
{
    admitted: &'a Admitted<'m, DriverOp>,
    node: NodeId,
    rights: NamespaceRights,
    /// The bound of its reads of the store.
    bound: &'a Bound,
}

impl fs_session::Driver for Apps
{
    fn fund_headroom(&self, _endpoint: u64) -> bool
    {
        crate::tmpfs::pages::hold_headroom()
    }
}
