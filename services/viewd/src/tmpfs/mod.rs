// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/src/tmpfs/mod.rs

//! The tmpfs backend: the session's in-memory trees, served on the tmpfs
//! endpoint as a filesystem driver serves its namespace endpoint
//! (services/viewd/docs/tmpfs.md, services/fs/docs/fs-driver-protocol.md).
//!
//! sessiond makes the tmpfs endpoint and keeps its original, and hands viewd
//! a copy in the named bootstrap round ([`viewd_labels::TMPFS_NAME`]).
//! `INIT` hands it the charge-only handles of the session-scratch node and
//! the jobs node; viewd makes the trees ([`pages::Trees`]) and starts one
//! thread that receives on the endpoint. The view's `/temp`, `/runtime`
//! and `/scratch` entries are forwarded to the roots of their trees, a
//! launch view's `/scratch` to its job's, and a session that keeps its owner
//! storage in memory has its owner root on the owner tree's root
//! ([`Tmpfs::root`]).
//!
//! Every request passes the request gate on
//! `namespace_protocol::driver::TABLE` before a handler sees it. The
//! `NS_*` labels go to `namespace_protocol::dispatch_request` over the
//! trees ([`backend`]); the `FS_*` labels to the handlers of [`files`],
//! [`entries`] and [`rendezvous`]. The sessions, opens and held pages are
//! `fs_session`'s, as every driver keeps them: their records in pages each
//! session's client pays for. An `FS_READ_MEMORY` lends the client a page of
//! its own, charged to its node through its session's handle and holding a
//! copy of the file's page (`fs_session::lent`), so a later write never
//! changes a page a client has mapped, and a reader takes nothing from the
//! tree.
//!
//! # Threads and locks
//!
//! One thread serves the endpoint. The sessions, with the pages they lend, and
//! the trees each sit under a lock. A lent page is filled from its tree with
//! the sessions locked (`fs_session::request::lend_page`), and the end of a
//! job's `/scratch` ends its tree with them locked ([`Tmpfs::end_job`]), so
//! the order is sessions, then the trees; no handler takes the sessions with
//! another lock held.
//!
//! A `JOB_BADGE` makes a job's tree on the request thread, and the drain
//! thread ends it (`crate::launch`), its sockets' and FIFOs' objects with it.
//! A cap on such an object is therefore derived with the trees locked
//! ([`rendezvous`]): the end of the tree either revokes it or has ended the
//! object before the request reads it.

mod backend;
mod entries;
mod files;
pub(crate) mod pages;
mod rendezvous;

use std::sync::{Mutex, MutexGuard, PoisonError};

use fs_session::charged::{Held, PageWindow};
use fs_session::ends::Ends;
use fs_session::sessions::Sessions;
use fs_session::sweep::{SweepMark, SweepSchedule};
use fs_session::tally::{Limits, Tally};
use ipc::IpcMessage;
use ipc::gate::gate;
use ipc::serve::{Reply, next_request};
use namespace_protocol::driver::{self, DriverOp, Holder};
use namespace_protocol::{NamespaceRights, NodeId, NodeRequest, OpenRef};
use viewd_tmpfs::NodeRef;

use self::pages::{JobScratch, OwnerStorage, Pages, Trees};

/// Pages each tree window of viewd's address space reserves: the pages
/// its trees hold at once, the node's max binding first while it is below
/// the window, and a page past the window refused `NO_SPACE`
/// (docs/limits.md).
const TREE_WINDOW_PAGES: u64 = 1 << 18;

/// The pages an endpoint's session window reserves
/// (`viewd_tmpfs::session_pages`), from the max of the session's jobs node,
/// which the charge-only handle `jobs` names.
///
/// # Errors
///
/// `IO_ERROR` when memmgr does not state it.
pub(crate) fn session_window_pages(jobs: u64) -> Result<u64, u64>
{
    let request = IpcMessage::new(ipc::memmgr_labels::NODE_QUERY_USAGE);
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
    match unsafe { ipc::ipc_call(jobs, &request, std::os::seraph::current_ipc_buf()) }
    {
        Ok(reply) if reply.label == ipc::memmgr_errors::SUCCESS =>
        {
            Ok(viewd_tmpfs::session_pages(reply.word(1)))
        }
        _ =>
        {
            std::os::seraph::log!(error: "the jobs node's max does not read");
            Err(ipc::viewd_errors::IO_ERROR)
        }
    }
}

/// The tag the sessions on the tmpfs endpoint are counted under.
const TMPFS_TAG: u64 = 1;

/// The tag the sessions on the apps endpoint are counted under.
pub(crate) const APPS_TAG: u64 = 2;

/// What the sessions on each of viewd's two tree endpoints hold, none yet, each
/// endpoint with a window of `window` pages: slots for four windows and a session
/// for each page of one, divided between the endpoints, so one alone holds at
/// most a window of slots and a quarter as many sessions, and a program that
/// takes all it may of one tree keeps no program from the other. viewd's
/// requests name no job, so a tree's clients have one bound together. `None`
/// when the heap cannot hold the counts.
pub(crate) fn session_tally(window: u64) -> Option<Tally>
{
    let limits = Limits {
        sessions: window,
        slots: window.saturating_mul(4),
    };
    Tally::new(limits, 2)
}

/// The table of an endpoint's sessions, none yet: their pages and the pages
/// lent to them in a window of `pages` pages of viewd's address space, and
/// their index in one that a full window's fits, its pages charged through
/// `scratch`, the session-scratch node's charge-only handle, and what their
/// clients derive from ended through `ends`. A page past a
/// window is refused `TOO_MANY_OPEN` (docs/limits.md).
pub(crate) fn no_sessions(pages: u64, scratch: u64, ends: Ends) -> Sessions<Pages>
{
    let aspace = std::os::seraph::startup_info().self_aspace;
    Sessions::new(
        Held::new(PageWindow::reserve(pages, aspace), ends),
        Pages::new(
            PageWindow::reserve(viewd_tmpfs::index_pages(pages), aspace),
            scratch,
            ipc::fs_errors::TOO_MANY_OPEN,
        ),
    )
}

/// Left by the donation-end thread when memmgr signals the end of a donation
/// (`crate::start_donation_end`); the tmpfs thread takes it after a turn.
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
    /// The open an `FS_OPEN` or create-open reply names: closed.
    Open(OpenRef),
    /// The session, by id, an `FS_SESSION` reply names: ended.
    Session(u64),
    /// The socket `node` an `FS_BIND` reply names, made in the directory
    /// `dir`: removed, since the reply's receive cap was the only one.
    Socket
    {
        dir: NodeRef, node: NodeRef
    },
}

/// The trees of [`Tmpfs::start`], each in a window of the address space
/// `aspace`; the `viewd_errors` code otherwise.
fn make_trees(
    (endpoint, ends): (u64, &Ends),
    charges: [u64; 2],
    owner: OwnerStorage,
    aspace: u64,
) -> Result<Trees, u64>
{
    let [scratch, jobs] = charges.map(|charge| {
        Pages::new(
            PageWindow::reserve(TREE_WINDOW_PAGES, aspace),
            charge,
            ipc::fs_errors::NO_SPACE,
        )
        .anchored(endpoint, ends.clone())
    });
    Trees::new(scratch, jobs, owner).map_err(|code| {
        std::os::seraph::log!(error: "tmpfs: the trees were not made, code {code:#x}");
        ipc::viewd_errors::OUT_OF_MEMORY
    })
}

/// The tmpfs backend of one session's view.
pub(crate) struct Tmpfs
{
    /// viewd's copy of the tmpfs endpoint: it receives on it and mints the
    /// node, open and session caps on it.
    endpoint: u64,
    /// The process's reaper, for the objects of the jobs' trees.
    ends: Ends,
    trees: Mutex<Trees>,
    sessions: Mutex<Sessions<Pages>>,
    /// The page of viewd's address space an `FS_WRITE_MEMORY` maps its
    /// source page at.
    copy_va: u64,
}

impl Tmpfs
{
    /// Make the trees on the charge-only handles `charges` (the
    /// session-scratch node's, then the jobs node's), the owner tree too when
    /// `owner` keeps the owner storage in memory, served on `endpoint` with
    /// its sessions in a window of `window` pages, what clients derive from
    /// ended through `ends`, and start the thread that serves them.
    /// The `viewd_errors` code otherwise; the handles are then the caller's
    /// still, and the pages taken stay charged until viewd ends, which the
    /// refused `INIT` brings.
    pub(crate) fn start(
        endpoint: u64,
        charges: [u64; 2],
        owner: OwnerStorage,
        (window, ends): (u64, Ends),
    ) -> Result<&'static Self, u64>
    {
        let aspace = std::os::seraph::startup_info().self_aspace;
        let [scratch, _] = charges;
        let trees = make_trees((endpoint, &ends), charges, owner, aspace)?;
        let copy_va = std::os::seraph::reserve_pages(1)
            .map(|range| range.va_start())
            .map_err(|_| ipc::viewd_errors::OUT_OF_MEMORY)?;
        let tmpfs: &'static Self = Box::leak(Box::new(Self {
            endpoint,
            ends: ends.clone(),
            trees: Mutex::new(trees),
            sessions: Mutex::new(no_sessions(window, scratch, ends)),
            copy_va,
        }));
        std::thread::Builder::new()
            .spawn(move || tmpfs.serve())
            .map_err(|e| {
                std::os::seraph::log!(error: "tmpfs: thread not started: {e}");
                ipc::viewd_errors::OUT_OF_MEMORY
            })?;
        Ok(tmpfs)
    }

    /// Make the `/scratch` of a new job, charged through `handle`, the
    /// charge-only handle of the job's node: its name. The handle is
    /// the view service's from then on, deleted at [`Self::end_job`].
    ///
    /// # Errors
    ///
    /// The `viewd_errors` code, the handle then the caller's: `LIMIT` when
    /// no job tree id is free, `INVALID_ARGUMENT` for a handle memmgr
    /// refuses, `IO_ERROR` when the call for the root's page fails, and
    /// `OUT_OF_MEMORY` when the node gives no page.
    pub(crate) fn start_job(&self, handle: u64) -> Result<JobScratch, u64>
    {
        self.trees()
            .start_job(handle, (self.endpoint, &self.ends))
            .map_err(|refusal| match refusal
            {
                None => ipc::viewd_errors::LIMIT,
                Some(ipc::fs_errors::INVALID_ARGUMENT) => ipc::viewd_errors::INVALID_ARGUMENT,
                Some(ipc::fs_errors::IO_ERROR) => ipc::viewd_errors::IO_ERROR,
                Some(_) => ipc::viewd_errors::OUT_OF_MEMORY,
            })
    }

    /// End the job's `/scratch` `scratch`: every open of its
    /// nodes closed in every session, the pages handed over on it given back,
    /// then every page and object of the tree given back and the handle it was
    /// charged through deleted. A node or open cap on it names nothing from
    /// then on.
    pub(crate) fn end_job(&self, scratch: JobScratch)
    {
        let Some(root) = self.trees().job_root(scratch)
        else
        {
            return;
        };
        let mut sessions = self.sessions();
        sessions.close_nodes_where(|node| {
            backend::node_ref(node).is_some_and(|node| node.tree == root.tree)
        });
        let handle = self.trees().end_job(scratch);
        drop(sessions);
        if let Some(handle) = handle
        {
            let _ = syscall::cap_delete(handle);
        }
    }

    /// Whether the job's `/scratch` `scratch` is not yet ended.
    pub(crate) fn holds_job(&self, scratch: JobScratch) -> bool
    {
        self.trees().job_root(scratch).is_some()
    }

    /// A node cap on the root of the job's `/scratch` `scratch` carrying
    /// `rights`, as [`Self::root`]; `None` once the job's tree is ended.
    pub(crate) fn job_root(&self, scratch: JobScratch, rights: NamespaceRights) -> Option<u64>
    {
        let root = self.trees().job_root(scratch)?;
        self.mint_root(root, rights)
    }

    /// A node cap on the root of tree `id` carrying `rights`: a SEND on the
    /// tmpfs endpoint badged with the root's node id. `None` when the tree is
    /// not held or the cap cannot be made.
    pub(crate) fn root(&self, id: u8, rights: NamespaceRights) -> Option<u64>
    {
        let root = self.trees().root(id)?;
        self.mint_root(root, rights)
    }

    /// A node cap on `root` carrying `rights`.
    fn mint_root(&self, root: NodeRef, rights: NamespaceRights) -> Option<u64>
    {
        syscall::cap_derive_badge(
            self.endpoint,
            syscall_abi::RIGHTS_EP_SEND_GRANT,
            namespace_protocol::pack(backend::node_id(root), rights),
        )
        .ok()
    }

    /// The mark the tmpfs thread takes when a donation has ended, and the
    /// endpoint it is woken on.
    pub(crate) fn sweep_loop(&self) -> (&'static SweepMark, u64)
    {
        (&SWEEP, self.endpoint)
    }

    fn trees(&self) -> MutexGuard<'_, Trees>
    {
        self.trees.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn sessions(&self) -> MutexGuard<'_, Sessions<Pages>>
    {
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Serve the tmpfs endpoint for viewd's lifetime. A receive that keeps
    /// failing exits viewd (`ipc::recv_guard`), and sessiond ends the
    /// session.
    fn serve(&'static self) -> !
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
            pending = self.answer(&msg, &mut sweeps, &mut reply);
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
            Undo::Socket { dir, node } =>
            {
                // A refusal is a tree that ended meanwhile, the socket with it.
                let _ = self
                    .trees()
                    .apply(dir.tree, |tree, src| tree.remove_node(src, dir, node));
            }
        }
    }

    /// Answer `msg` into `reply`: what to undo when the reply is not
    /// delivered.
    fn answer(
        &self,
        msg: &IpcMessage,
        sweeps: &mut SweepSchedule,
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
        let (node, rights, open) = match driver::holder(&admitted)
        {
            // The tmpfs endpoint is no vfsd mount: nothing is served on an
            // un-badged SEND, which only the donation-end thread's wake cap
            // carries, for a call that asks for nothing.
            Holder::Service =>
            {
                files::reply_keeping_none(&admitted, ipc::fs_errors::UNKNOWN_OPCODE, reply);
                return None;
            }
            Holder::Node(node, rights) => (node, rights, None),
            Holder::Open(open, rights) =>
            {
                let Some(node) = self.sessions().node(open)
                else
                {
                    let code = driver::dead_open(admitted.label());
                    files::reply_keeping_none(&admitted, code, reply);
                    return None;
                };
                (node, rights, Some(open))
            }
        };
        let request = Request {
            admitted: &admitted,
            node,
            rights,
        };
        self.dispatch(&request, open, sweeps, reply)
    }

    /// `FS_RELEASE_MEMORY` of the page held under `cookie` on `open`, or
    /// `FS_CLOSE` of `open` when `cookie` is `None`: `INVALID_BADGE` when
    /// `open` is not live. A cookie no page of a live open is held under
    /// releases nothing and is answered `SUCCESS`.
    fn end_open(&self, open: OpenRef, cookie: Option<u64>, reply: &mut Reply)
    {
        let ended = match cookie
        {
            Some(cookie) => self.sessions().release_held(open, cookie),
            None => self.sessions().close(open),
        };
        reply.set_status(
            if ended
            {
                ipc::fs_errors::SUCCESS
            }
            else
            {
                ipc::fs_errors::INVALID_BADGE
            },
        );
    }

    /// Answer the admitted `request`, on the open `open` when its cap is an
    /// open cap, by its operation: what to undo when the reply is not
    /// delivered.
    fn dispatch(
        &self,
        request: &Request<'_, '_>,
        open: Option<OpenRef>,
        sweeps: &mut SweepSchedule,
        reply: &mut Reply,
    ) -> Option<Undo>
    {
        let admitted = request.admitted;
        match (admitted.op(), open)
        {
            (DriverOp::Node(op), _) =>
            {
                namespace_protocol::dispatch_request(
                    &mut backend::Backend {
                        trees: &mut self.trees(),
                    },
                    &NodeRequest::resolved(op, request.node, admitted),
                    self.endpoint,
                    reply,
                );
                None
            }
            (DriverOp::Session, None) => self.start_session(request, sweeps, reply),
            (DriverOp::Open, None) => self.open(request, reply),
            (DriverOp::Create, None) => self.create(request, reply),
            (DriverOp::Mkdir, None) =>
            {
                self.mkdir(request, reply);
                None
            }
            (DriverOp::Remove, None) =>
            {
                self.remove(request, reply);
                None
            }
            (DriverOp::Rename, None) =>
            {
                self.rename(request, reply);
                None
            }
            (
                DriverOp::Bind
                | DriverOp::Connect
                | DriverOp::Mkfifo
                | DriverOp::OpenFifoRead
                | DriverOp::OpenFifoWrite,
                None,
            ) => self.rendezvous(request, reply),
            (DriverOp::Read, _) =>
            {
                self.read(request, reply);
                None
            }
            (DriverOp::Write, _) =>
            {
                self.write(request, reply);
                None
            }
            (DriverOp::WriteMemory, _) =>
            {
                self.write_memory(request, reply);
                None
            }
            (DriverOp::Truncate, _) =>
            {
                self.truncate(request, reply);
                None
            }
            (DriverOp::ReadMemory, Some(open)) => self.read_memory(request, open, reply),
            (DriverOp::ReleaseMemory, Some(open)) =>
            {
                self.end_open(open, Some(admitted.word(0)), reply);
                None
            }
            (DriverOp::Close, Some(open)) =>
            {
                self.end_open(open, None, reply);
                None
            }
            // The gate admits the open's own labels only on an open cap and
            // the directory labels only on a node cap; a mount's labels only
            // on the un-badged SEND, refused above.
            (
                DriverOp::Session
                | DriverOp::Open
                | DriverOp::Create
                | DriverOp::Mkdir
                | DriverOp::Remove
                | DriverOp::Rename
                | DriverOp::Bind
                | DriverOp::Connect
                | DriverOp::Mkfifo
                | DriverOp::OpenFifoRead
                | DriverOp::OpenFifoWrite
                | DriverOp::Mount
                | DriverOp::Unmount
                | DriverOp::Endpoint(_),
                _,
            )
            | (DriverOp::ReadMemory | DriverOp::ReleaseMemory | DriverOp::Close, None) =>
            {
                files::reply_keeping_none(admitted, ipc::fs_errors::INVALID_BADGE, reply);
                None
            }
        }
    }
}

/// An admitted `FS_*` request and what its badge names: the node (an open
/// cap's open's node) and the rights the badge carries.
struct Request<'a, 'm>
{
    admitted: &'a ipc::gate::Admitted<'m, DriverOp>,
    node: NodeId,
    rights: NamespaceRights,
}

impl fs_session::Driver for Tmpfs
{
    fn fund_headroom(&self, _endpoint: u64) -> bool
    {
        pages::hold_headroom()
    }
}
