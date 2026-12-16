// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/src/tree.rs

//! The view's namespace: its tree, served through
//! `namespace_protocol::dispatch_request_or_forward`, and the forwarded
//! entries' caps (services/viewd/docs/view.md).
//!
//! viewd's own nodes are the root, `/apps`, `/commands` with a file per
//! name, and `/settings`. Every other entry is forwarded: `/system` and
//! `/programs` from the session's vfsd root, `/files` and the settings
//! directories from the owner root, `/temp`, `/runtime` and `/scratch` to
//! the roots of the tmpfs trees (`crate::tmpfs`), and an app's entry to the
//! root of its app tree, served from its store directory
//! (`crate::apps`). An entry's
//! cap is walked to when a walk first reaches it, outside every lock, and
//! held until a forward to it fails as stale, when it is dropped and walked
//! to again.

use std::sync::{Arc, Mutex, PoisonError};

use ipc::IpcMessage;
use ipc::gate::gate;
use ipc::serve::{Reply, next_request};
use ipc::viewd_labels::{self as vl, Endpoint};
use namespace_protocol::rights::{EXEC, LOOKUP, MUTATE_DIR, READ, READDIR, STAT, WRITE};
use namespace_protocol::{
    EntryName, EntryTarget, EntryView, MemoryReply, NamespaceBackend, NamespaceRights, NodeId,
    NodeKind, NodeStat, NsError,
};
use syscall_abi::SyscallError;
use viewd_compose::{SETTINGS_COMMON, View};

use crate::apps::Apps;
use crate::tmpfs::Tmpfs;
use crate::tmpfs::pages::{RUNTIME, SCRATCH, TEMP};
use crate::walk::{self, CALL_TIMEOUT_MS, Unreached};

/// The rights of `/commands`, whose entries are viewd's own: walked and
/// listed.
const OWN_DIR: NamespaceRights = NamespaceRights::from_raw(LOOKUP | READDIR | STAT);

/// The rights of a command's file: its name, nothing in it.
const COMMAND_FILE: NamespaceRights = NamespaceRights::from_raw(STAT);

/// The rights of a read-only forwarded directory: an app's store directory,
/// `/system` and `/programs`.
const READ_ONLY: NamespaceRights = NamespaceRights::from_raw(LOOKUP | READDIR | STAT | READ | EXEC);

/// The rights of a forwarded directory of the owner's storage, and of the
/// roots of the tmpfs trees.
const READ_WRITE: NamespaceRights =
    NamespaceRights::from_raw(LOOKUP | READDIR | STAT | READ | WRITE | MUTATE_DIR);

/// The node of `/apps`.
const APPS: u64 = 1;
/// The node of `/commands`.
const COMMANDS: u64 = 2;
/// The node of `/settings`.
const SETTINGS: u64 = 3;
/// The node of the first name of `/commands`; name `j` is node
/// `COMMAND_BASE + j`.
const COMMAND_BASE: u64 = 0x1000;

/// The path of `/system` in the session's vfsd root.
const SYSTEM_PATH: &[u8] = b"system";
/// The path of `/programs` in the session's vfsd root.
const PROGRAMS_PATH: &[u8] = b"programs";
/// The path of `/files` in the owner root.
pub(crate) const FILES_PATH: &[u8] = b"files";

/// A forwarded entry of the view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target
{
    /// `/apps/<identifier>` of the view's app at this index.
    App(usize),
    /// `/files`.
    Files,
    /// `/settings/common`.
    SettingsCommon,
    /// `/settings/<identifier>` of the view's app at this index.
    Settings(usize),
    /// `/system`.
    System,
    /// `/programs`.
    Programs,
    /// `/temp`, the session scratch.
    Temp,
    /// `/runtime`, the rendezvous tree.
    Runtime,
    /// `/scratch`, the leader's job scratch.
    Scratch,
}

/// A forwarded entry's cap, deleted when the last holder drops it: a walk
/// that forwards to it holds it for its call, so a cap dropped as stale
/// meanwhile is never deleted, and its slot never reused, under that call.
#[derive(Debug)]
struct Held
{
    target: Target,
    cap: u64,
}

impl Drop for Held
{
    fn drop(&mut self)
    {
        let _ = syscall::cap_delete(self.cap);
    }
}

/// The view of one session, read-only after `INIT` apart from the
/// forwarded entries' caps.
pub(crate) struct Viewd
{
    view: View,
    /// The store directory of each set, by the set's index.
    stores: Vec<Vec<u8>>,
    /// The view flags (`viewd_labels::VIEW_FLAGS`).
    flags: u64,
    /// The owner root, when the session holds owner storage.
    owner: Option<u64>,
    /// The namespace endpoint, which the node caps are minted from.
    namespace: u64,
    /// The tmpfs backend, whose trees' roots `/temp`, `/runtime` and
    /// `/scratch` are.
    tmpfs: &'static Tmpfs,
    /// The apps backend, whose trees' roots the `/apps/<identifier>` are.
    apps: &'static Apps,
    /// The forwarded entries' caps walked to so far.
    forwards: Mutex<Vec<Arc<Held>>>,
}

impl Viewd
{
    /// The view `view` of sets whose store directories are `stores`, with
    /// `flags` and the owner root `owner`, served on `namespace`, its
    /// in-memory trees `tmpfs`'s and its app trees `apps`'s.
    pub(crate) const fn new(
        view: View,
        stores: Vec<Vec<u8>>,
        flags: u64,
        (owner, tmpfs, apps): (Option<u64>, &'static Tmpfs, &'static Apps),
        namespace: u64,
    ) -> Self
    {
        Self {
            view,
            stores,
            flags,
            owner,
            namespace,
            tmpfs,
            apps,
            forwards: Mutex::new(Vec::new()),
        }
    }

    /// The composed view.
    pub(crate) const fn view(&self) -> &View
    {
        &self.view
    }

    /// The store directory of the view's app at `index`: its install path.
    pub(crate) fn app_directory(&self, index: usize) -> Option<Vec<u8>>
    {
        let app = self.view.apps().get(index)?;
        let store = self.stores.get(app.set)?;
        Some(viewd_compose::store_dir(store, &app.seal_hash))
    }

    /// The names of the root, in order: those the view's flags and owner
    /// storage give it.
    fn root_names(&self) -> impl Iterator<Item = &'static [u8]> + '_
    {
        let owned = self.owner.is_some();
        [
            (&b"apps"[..], true),
            (b"commands", true),
            (b"files", owned),
            (b"settings", owned),
            (b"system", self.flags & vl::VIEW_SYSTEM != 0),
            (b"programs", self.flags & vl::VIEW_PROGRAMS != 0),
            (b"temp", true),
            (b"runtime", true),
            (b"scratch", true),
        ]
        .into_iter()
        .filter_map(|(name, present)| present.then_some(name))
    }

    /// The cap of `target` held, when one is.
    fn held(&self, target: Target) -> Option<Arc<Held>>
    {
        self.forwards
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|held| held.target == target)
            .cloned()
    }

    /// Hold `cap` for `target`: the cap held for it already, when a walk
    /// held one meanwhile, and `cap` is deleted.
    fn hold(&self, target: Target, cap: u64) -> Arc<Held>
    {
        let fresh = Arc::new(Held { target, cap });
        let mut forwards = self.forwards.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(held) = forwards.iter().find(|held| held.target == target)
        {
            return Arc::clone(held);
        }
        forwards.push(Arc::clone(&fresh));
        fresh
    }

    /// Drop the held cap `cap` from the table: the next walk that reaches its
    /// entry walks to it again.
    fn forget(&self, cap: u64)
    {
        self.forwards
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|held| held.cap != cap);
    }

    /// Walk to `target`'s directory: a tmpfs tree's is its root, a node cap
    /// minted on the tmpfs endpoint, and an app's the root of its app tree, a
    /// node cap minted on the apps endpoint.
    fn walk_to(&self, target: Target, ipc_buf: *mut u64) -> Result<u64, Unreached>
    {
        let root = std::os::seraph::root_dir_cap();
        let tree = |id| self.tmpfs.root(id, READ_WRITE).ok_or(Unreached::Failed);
        match target
        {
            Target::Temp => tree(TEMP),
            Target::Runtime => tree(RUNTIME),
            Target::Scratch => tree(SCRATCH),
            Target::App(index) => self.apps.root(index, READ_ONLY).ok_or(Unreached::Absent),
            Target::System => walk::directory(root, SYSTEM_PATH, READ_ONLY, ipc_buf),
            Target::Programs => walk::directory(root, PROGRAMS_PATH, READ_ONLY, ipc_buf),
            Target::Files =>
            {
                let owner = self.owner.ok_or(Unreached::Absent)?;
                walk::directory(owner, FILES_PATH, READ_WRITE, ipc_buf)
            }
            Target::SettingsCommon =>
            {
                let owner = self.owner.ok_or(Unreached::Absent)?;
                walk::made_directory(owner, SETTINGS_COMMON, ipc_buf)
            }
            Target::Settings(index) =>
            {
                let owner = self.owner.ok_or(Unreached::Absent)?;
                let app = self.view.apps().get(index).ok_or(Unreached::Absent)?;
                let path = viewd_compose::settings_path(&app.pin, &app.identifier);
                walk::made_directory(owner, &path, ipc_buf)
            }
        }
    }

    /// Serve the namespace request `msg`, the gate having admitted it, and
    /// leave its reply in `reply`. A walk forwarded to an entry whose cap
    /// is stale (`InvalidCapability`, `NoReceiver`) is walked again once,
    /// to the entry's cap walked to anew.
    fn serve_node(&self, msg: &IpcMessage, ipc_buf: *mut u64, reply: &mut Reply)
    {
        for pass in 0..2
        {
            let mut tree = Tree {
                viewd: self,
                ipc_buf,
                forwarded: None,
            };
            let Some(walk) = namespace_protocol::dispatch_request_or_forward(
                &mut tree,
                msg,
                self.namespace,
                reply,
            )
            else
            {
                return;
            };
            // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
            let upstream = unsafe {
                ipc::ipc_call_timeout(walk.cap(), &walk.request(), ipc_buf, CALL_TIMEOUT_MS)
            };
            match upstream
            {
                Err(e) if is_stale(e) =>
                {
                    self.forget(walk.cap());
                    if pass == 0
                    {
                        continue;
                    }
                    walk.reply(Err(NsError::IoError), reply);
                }
                Err(_) => walk.reply(Err(NsError::IoError), reply),
                Ok(answer) => walk.reply(Ok(answer), reply),
            }
            return;
        }
    }
}

/// Whether a forward's call failed because its cap no longer reaches a
/// server: the server's endpoint is gone, or no thread receives on it.
fn is_stale(error: i64) -> bool
{
    error == SyscallError::InvalidCapability as i64 || error == SyscallError::NoReceiver as i64
}

/// The backend one request is dispatched through: the view, and the
/// forwarded entry's cap the dispatch reached, held until the forward ends.
struct Tree<'v>
{
    viewd: &'v Viewd,
    ipc_buf: *mut u64,
    forwarded: Option<Arc<Held>>,
}

impl Tree<'_>
{
    /// The forwarded entry of `target`, walked to when no cap is held for
    /// it.
    fn forwarded(&mut self, target: Target, rights: NamespaceRights) -> Result<EntryView, NsError>
    {
        let held = if let Some(held) = self.viewd.held(target)
        {
            held
        }
        else
        {
            let cap = self
                .viewd
                .walk_to(target, self.ipc_buf)
                .map_err(Unreached::ns_error)?;
            self.viewd.hold(target, cap)
        };
        let cap = held.cap;
        self.forwarded = Some(held);
        Ok(EntryView {
            target: EntryTarget::Forwarded { cap },
            kind: NodeKind::Dir,
            size_hint: 0,
            max_rights: rights,
            visible_requires: NamespaceRights::NONE,
        })
    }

    /// One of viewd's own entries.
    const fn local(node: u64, kind: NodeKind, rights: NamespaceRights)
    -> Result<EntryView, NsError>
    {
        match NodeId::new(node)
        {
            Some(node) => Ok(EntryView {
                target: EntryTarget::Local(node),
                kind,
                size_hint: 0,
                max_rights: rights,
                visible_requires: NamespaceRights::NONE,
            }),
            None => Err(NsError::IoError),
        }
    }

    /// The index of the command node `node`, when it is one.
    fn command_of(&self, node: u64) -> Option<usize>
    {
        let index = usize::try_from(node.checked_sub(COMMAND_BASE)?).ok()?;
        (index < self.viewd.view.commands().len()).then_some(index)
    }
}

impl NamespaceBackend for Tree<'_>
{
    fn lookup(&mut self, dir: NodeId, name: &[u8]) -> Result<EntryView, NsError>
    {
        let view = &self.viewd.view;
        match dir.raw()
        {
            0 if self.viewd.root_names().any(|present| present == name) => match name
            {
                // A walk narrows each step by its parent's rights, so `/apps`
                // and `/settings` carry their entries' rights. The request
                // gate admits only walks, stats and listings, so the rights
                // past those reach nothing on viewd's own nodes.
                b"apps" => Self::local(APPS, NodeKind::Dir, READ_ONLY),
                b"commands" => Self::local(COMMANDS, NodeKind::Dir, OWN_DIR),
                b"settings" => Self::local(SETTINGS, NodeKind::Dir, READ_WRITE),
                b"files" => self.forwarded(Target::Files, READ_WRITE),
                b"system" => self.forwarded(Target::System, READ_ONLY),
                b"programs" => self.forwarded(Target::Programs, READ_ONLY),
                b"temp" => self.forwarded(Target::Temp, READ_WRITE),
                b"runtime" => self.forwarded(Target::Runtime, READ_WRITE),
                b"scratch" => self.forwarded(Target::Scratch, READ_WRITE),
                _ => Err(NsError::NotFound),
            },
            APPS => match view.app(name)
            {
                Some((index, _)) => self.forwarded(Target::App(index), READ_ONLY),
                None => Err(NsError::NotFound),
            },
            COMMANDS => match view.commands().iter().position(|c| c.name == name)
            {
                Some(index) => Self::local(
                    COMMAND_BASE.saturating_add(index as u64),
                    NodeKind::File,
                    COMMAND_FILE,
                ),
                None => Err(NsError::NotFound),
            },
            SETTINGS if name == b"common" => self.forwarded(Target::SettingsCommon, READ_WRITE),
            SETTINGS => match view.app(name)
            {
                Some((index, _)) => self.forwarded(Target::Settings(index), READ_WRITE),
                None => Err(NsError::NotFound),
            },
            _ => Err(NsError::NotFound),
        }
    }

    fn readdir_entry(&mut self, dir: NodeId, idx: u32) -> Result<Option<EntryName>, NsError>
    {
        let index = usize::try_from(idx).map_err(|_| NsError::InvalidOffset)?;
        let view = &self.viewd.view;
        let (name, kind): (Option<&[u8]>, NodeKind) = match dir.raw()
        {
            0 => (self.viewd.root_names().nth(index), NodeKind::Dir),
            APPS => (
                view.apps().get(index).map(|app| app.identifier.as_slice()),
                NodeKind::Dir,
            ),
            COMMANDS => (
                view.commands().get(index).map(|c| c.name.as_slice()),
                NodeKind::File,
            ),
            SETTINGS => (
                match index.checked_sub(1)
                {
                    None => Some(b"common".as_slice()),
                    Some(app) => view.apps().get(app).map(|app| app.identifier.as_slice()),
                },
                NodeKind::Dir,
            ),
            _ => return Err(NsError::NotADirectory),
        };
        match name
        {
            Some(name) => EntryName::new(name, kind, NamespaceRights::NONE)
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
        let kind = match node.raw()
        {
            0 | APPS | COMMANDS | SETTINGS => NodeKind::Dir,
            raw if self.command_of(raw).is_some() => NodeKind::File,
            _ => return Err(NsError::NotFound),
        };
        Ok(NodeStat {
            size: 0,
            mtime_us: 0,
            kind,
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

/// Serve the namespace endpoint `namespace` on `viewd`'s view for viewd's
/// lifetime, beside the other receivers. A receive that keeps failing exits
/// viewd (`ipc::recv_guard`), and sessiond ends the session.
pub(crate) fn serve_namespace(viewd: &'static Viewd, namespace: u64) -> !
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_pool::log_recv_failure);
    // The other receivers (`NAMESPACE_THREADS`) receive on it too.
    let mut reply = Reply::pooled();
    loop
    {
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
        let msg = match unsafe { next_request(namespace, &mut reply, ipc_buf) }
        {
            Ok(msg) => msg,
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        guard.on_success();
        match gate(&vl::TABLE, &msg)
        {
            Err(refused) => reply.set(refused.reply()),
            Ok(admitted) if admitted.op().endpoint() != Endpoint::Namespace =>
            {
                crate::delete_caps(admitted.caps());
                reply.set(crate::wrong_kind());
            }
            Ok(_) => viewd.serve_node(&msg, ipc_buf, &mut reply),
        }
    }
}
