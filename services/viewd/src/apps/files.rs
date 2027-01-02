// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/src/apps/files.rs

//! The file labels of the app trees: `FS_SESSION` and `FS_OPEN` on a node
//! cap, `FS_READ` on a node cap or an open cap, and `FS_READ_MEMORY` on an
//! open cap, each block checked against the seal's line before a byte of it
//! is handed over (services/viewd/docs/apps.md § Block checks).
//!
//! An open is its session's record alone, which the client's node pays for:
//! it names the node, and holds no file of the store. The files behind the
//! opens' and the node caps' reads are held in a cache every client shares
//! (`viewd_apps::FileCache`), the apps thread's own ([`Reader`]), and a read
//! of a file it does not hold opens it. A held file is the store's file and
//! its tree file (`seal.tree/<root>` in the app's directory), open, with the
//! nodes of the last block's path, once checked, in memory of viewd's.
//!
//! `FS_OPEN` opens the store's file afresh, checks that it is as long as its
//! line and, for a file over one block, that its tree file is as long as the
//! line's tree and its top node hashes to the line's root
//! (`viewd_apps::FileCheck::open`), as every opening does; it reads no block.
//! A read reads its block into a buffer of viewd's, reads and checks the
//! nodes of its path not kept, each into a buffer of viewd's before it is
//! hashed, checks the block's leaf against its level-0 node
//! (`viewd_apps::FileCheck::block`), and hands over only the checked bytes:
//! `FS_READ` in its reply, `FS_READ_MEMORY` as a copy in a page charged
//! through the open's session's charge-only handle and lent map-only. A file
//! of one block is checked by its SHA-512 at each read.
//!
//! The seal's own files, `seal` and `seal.<i>` (`viewd_apps::SealFile`),
//! have no line and no tree and are not held: `FS_OPEN` checks the store's
//! file's length, and each read reads the whole file into a buffer on the
//! heap, checks it against what commits it (`SealFile::check`), copies out
//! what it asked for and frees the buffer before it replies.

use std::fs::File;
use std::io::{ErrorKind, Read, Seek, SeekFrom};

use fs_session::lent::{self, Lent, LentBytes};
use fs_session::request::{
    OpenRequest, Started, lend_page, record_open, request_session, start_session,
};
use fs_session::sweep::SweepSchedule;
use ipc::IpcMessage;
use ipc::serve::Reply;
use namespace_protocol::driver;
use namespace_protocol::{NodeId, OpenRef};
use objsig::app::store;
use objsig::app::tree::BLOCK_LEN;
use syscall_abi::PAGE_SIZE;
use viewd_apps::{
    AppNode, Checked, Failed, Fault, FileCache, FileCheck, FileLine, HeapCache, Kind, SealFile,
    Sha512Tree, Walk,
};

use super::{Apps, Request, Undo, reply_keeping_none};
use crate::bound::Bound;
use crate::tmpfs::APPS_TAG;

/// Bytes of a block, the unit a read checks.
const BLOCK: u64 = BLOCK_LEN as u64;

// A block is copied into one page, and a read's offset in its page is its
// offset in its block.
const _: () = assert!(BLOCK == PAGE_SIZE);

/// What a file of an app tree is: a file a line of the seal names, or a
/// file of the seal itself.
enum Served
{
    Line(FileLine),
    Seal(SealFile),
}

impl Served
{
    /// The file's length.
    const fn length(&self) -> u64
    {
        match self
        {
            Self::Line(line) => line.length,
            Self::Seal(seal) => seal.length(),
        }
    }
}

/// A buffer of one block.
type Block = [u8; BLOCK_LEN];

/// What the apps thread reads the store with, its own: the files it holds
/// open, and the buffers their blocks and nodes are read into and checked in.
pub(super) struct Reader
{
    files: FileCache<LineOpen>,
    /// Three blocks: a node an opening checks, a block, and a node of the
    /// block's path.
    blocks: Vec<u8>,
}

impl Reader
{
    /// A reader that holds no file; `None` when its buffers cannot be had.
    pub(super) fn new() -> Option<Self>
    {
        let mut blocks = Vec::new();
        blocks.try_reserve_exact(BLOCK_LEN.saturating_mul(3)).ok()?;
        blocks.resize(BLOCK_LEN.saturating_mul(3), 0);
        Some(Self {
            files: FileCache::default(),
            blocks,
        })
    }
}

/// A file a line names, held open: the store's file and its tree file, its
/// line and its check.
struct LineOpen
{
    file: File,
    /// The file's tree file; `None` for a file of one block or none.
    tree: Option<File>,
    line: FileLine,
    check: FileCheck,
}

impl LineOpen
{
    /// Block `index` read from the store into `block` and checked against
    /// the line by its path, the nodes not in `nodes` read into `scratch`:
    /// its checked bytes.
    fn checked_block<'b>(
        &mut self,
        nodes: &mut HeapCache,
        index: u64,
        block: &'b mut Block,
        scratch: &mut Block,
    ) -> Result<Checked<'b>, Fault>
    {
        let geometry = self.check.geometry().ok_or(Fault::Length)?;
        let len = geometry.block_len(index).ok_or(Fault::Length)?;
        let block = block.get_mut(..len).ok_or(Fault::Length)?;
        read_at(&mut self.file, index.saturating_mul(BLOCK), block)
            .map_err(|e| read_fault(&e, Fault::Length))?;
        let block: &'b [u8] = block;
        let mut walk = Walk {
            hash: &Sha512Tree,
            cache: nodes,
            read: tree_read(&mut self.tree),
            scratch,
        };
        self.check.block(&mut walk, index, block)
    }

    /// The bytes of the file from `offset` to `end`, within the file, into
    /// `out`, each block read and checked first: how many.
    fn copy_range(
        &mut self,
        nodes: &mut HeapCache,
        (offset, end): (u64, u64),
        (block, scratch): (&mut Block, &mut Block),
        out: &mut [u8],
    ) -> Result<usize, Fault>
    {
        let mut done = 0usize;
        let mut at = offset;
        while at < end
        {
            let checked = self.checked_block(nodes, at / BLOCK, block, scratch)?;
            let from = usize::try_from(at % BLOCK).unwrap_or(0);
            let want = usize::try_from(end.saturating_sub(at)).unwrap_or(0);
            let bytes = checked.bytes().get(from..).unwrap_or_default();
            let take = bytes.len().min(want);
            if take == 0
            {
                break;
            }
            out.get_mut(done..done.saturating_add(take))
                .ok_or(Fault::Length)?
                .copy_from_slice(bytes.get(..take).unwrap_or_default());
            done = done.saturating_add(take);
            at = at.saturating_add(take as u64);
        }
        Ok(done)
    }
}

/// The node of an app tree `node` names; `INVALID_BADGE` for one of no app.
fn app_node(node: NodeId) -> Result<AppNode, u64>
{
    AppNode::unpack(node.raw()).ok_or(ipc::fs_errors::INVALID_BADGE)
}

/// Whether a call on the store that failed with `error` was refused memory,
/// by the driver or by the max of viewd's own node.
fn no_memory(error: &std::io::Error) -> bool
{
    matches!(
        error.kind(),
        ErrorKind::OutOfMemory | ErrorKind::QuotaExceeded
    )
}

/// The fault of a read of the store that failed with `error`, `short` when
/// the file ends before what was asked for.
fn read_fault(error: &std::io::Error, short: Fault) -> Fault
{
    if error.kind() == ErrorKind::UnexpectedEof
    {
        short
    }
    else if no_memory(error)
    {
        Fault::Memory
    }
    else
    {
        Fault::Store
    }
}

/// The code of a call to open a file of the store that failed with
/// `error`: the memory and the place it needs are viewd's own, so what the
/// max of viewd's node refuses is no `LIMIT` of the client's.
fn open_code(error: &std::io::Error) -> u64
{
    if no_memory(error)
    {
        ipc::fs_errors::OUT_OF_MEMORY
    }
    else if error.kind() == ErrorKind::ResourceBusy
    {
        ipc::fs_errors::TOO_MANY_OPEN
    }
    else
    {
        ipc::fs_errors::IO_ERROR
    }
}

/// Whether a read of the store that ended with `code` may have failed for a held
/// disk: a call unanswered, a walk its server would not admit for a sleep until
/// the time was up, or a storage error.
const fn undone(code: u64) -> bool
{
    code == ipc::fs_errors::IO_ERROR
}

/// Read `file` from `offset` into the whole of `out`.
fn read_at(file: &mut File, offset: u64, out: &mut [u8]) -> std::io::Result<()>
{
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(out)
}

/// The read of a check's nodes from `tree`, the tree file: `Tree` when it
/// has none, or ends before them.
fn tree_read(tree: &mut Option<File>) -> impl FnMut(u64, &mut [u8]) -> Result<(), Fault> + '_
{
    move |offset, out| {
        let file = tree.as_mut().ok_or(Fault::Tree)?;
        read_at(file, offset, out).map_err(|e| read_fault(&e, Fault::Tree))
    }
}

/// A copy of `line`; `OUT_OF_MEMORY` when the heap cannot hold its path.
fn copy_of(line: &FileLine) -> Result<FileLine, u64>
{
    let mut path = Vec::new();
    path.try_reserve_exact(line.path.len())
        .map_err(|_| ipc::fs_errors::OUT_OF_MEMORY)?;
    path.extend_from_slice(&line.path);
    Ok(FileLine {
        path,
        role: line.role,
        length: line.length,
        digest: line.digest,
        tree: line.tree,
    })
}

impl Apps
{
    /// Log why the file at `path` of the view's app at `app` does not check
    /// against its line, or a file of the seal against what commits it, or
    /// cannot be read: the code to answer.
    fn refuse(&self, app: usize, path: &[u8], fault: Fault) -> u64
    {
        let ident = self.places.get(app).map_or_else(String::new, |place| {
            String::from_utf8_lossy(&place.identifier).into_owned()
        });
        let path = String::from_utf8_lossy(path);
        let why = match fault
        {
            Fault::Length => "is not as long as its line",
            Fault::Hash => "does not hash to its line",
            Fault::Tree => "has a tree file that does not check against its line",
            Fault::Memory => "could not be checked for want of memory",
            Fault::Store => "could not be read from its store",
        };
        std::os::seraph::log!(warn: "apps: {ident}/{path} {why}");
        match fault
        {
            Fault::Memory => ipc::fs_errors::OUT_OF_MEMORY,
            Fault::Length | Fault::Hash | Fault::Tree | Fault::Store => ipc::fs_errors::IO_ERROR,
        }
    }

    /// The kind of the node `node` of an app tree: `INVALID_BADGE` for a
    /// node of no app or no node, `IO_ERROR` for an app whose tree cannot be
    /// had.
    fn node_kind(&self, node: NodeId, bound: &Bound) -> Result<Kind, u64>
    {
        let node = app_node(node)?;
        let tree = self.tree(node.app, bound).ok_or(ipc::fs_errors::IO_ERROR)?;
        tree.kind(node.node).ok_or(ipc::fs_errors::INVALID_BADGE)
    }

    /// What the node `node`, a file of an app tree, serves: by the file
    /// `reader` holds for it, or by its tree. `INVALID_BADGE` for a node of no
    /// app or no node and for a directory, `IO_ERROR` for an app whose tree
    /// cannot be had.
    fn served(&self, reader: &Reader, node: AppNode, bound: &Bound) -> Result<Served, u64>
    {
        if let Some(file) = reader.files.held(node)
        {
            return copy_of(&file.line).map(Served::Line);
        }
        let tree = self.tree(node.app, bound).ok_or(ipc::fs_errors::IO_ERROR)?;
        match tree.kind(node.node)
        {
            None | Some(Kind::Dir) => Err(ipc::fs_errors::INVALID_BADGE),
            Some(Kind::File) =>
            {
                if let Some(seal) = tree.seal_file(node.node)
                {
                    return Ok(Served::Seal(seal));
                }
                let line = tree.line(node.node).ok_or(ipc::fs_errors::INVALID_BADGE)?;
                copy_of(line).map(Served::Line)
            }
        }
    }

    /// The store's file at `path` of the view's app at `app`, opened, `length`
    /// bytes long: `IO_ERROR` otherwise, logged for another length, and
    /// [`open_code`]'s when the store does not open it.
    fn store_file(&self, app: usize, path: &[u8], length: u64) -> Result<File, u64>
    {
        let place = self.places.get(app).ok_or(ipc::fs_errors::IO_ERROR)?;
        let full = [place.directory.as_slice(), b"/", path].concat();
        let full = String::from_utf8(full).map_err(|_| ipc::fs_errors::IO_ERROR)?;
        let file = File::open(&full).map_err(|e| open_code(&e))?;
        let size = file.metadata().map_err(|e| open_code(&e))?.len();
        if size != length
        {
            return Err(self.refuse(app, path, Fault::Length));
        }
        Ok(file)
    }

    /// The store's file of `seal`, a file of the seal of the view's app at
    /// `app`, opened, as long as the tree gives it, as [`Self::store_file`]
    /// opens it.
    fn seal_store_file(&self, app: usize, seal: &SealFile) -> Result<File, u64>
    {
        let name = seal.name().ok_or(ipc::fs_errors::OUT_OF_MEMORY)?;
        self.store_file(app, &name, seal.length())
    }

    /// The whole of `seal`, a file of the seal of the view's app at `app`,
    /// read from the store into `into`, a buffer on the heap, and checked
    /// against what commits it: its checked bytes, or `IO_ERROR`, logged,
    /// and `OUT_OF_MEMORY` when the heap cannot hold it.
    fn seal_bytes<'b>(
        &self,
        app: usize,
        seal: &SealFile,
        into: &'b mut Vec<u8>,
    ) -> Result<Checked<'b>, u64>
    {
        let mut file = self.seal_store_file(app, seal)?;
        let len = usize::try_from(seal.length()).map_err(|_| ipc::fs_errors::IO_ERROR)?;
        into.clear();
        into.try_reserve_exact(len)
            .map_err(|_| ipc::fs_errors::OUT_OF_MEMORY)?;
        into.resize(len, 0);
        let fault = |fault| {
            seal.name().map_or(ipc::fs_errors::OUT_OF_MEMORY, |name| {
                self.refuse(app, &name, fault)
            })
        };
        file.read_exact(into)
            .map_err(|e| fault(read_fault(&e, Fault::Length)))?;
        let into: &'b [u8] = into;
        seal.check(into).map_err(fault)
    }

    /// The bytes of `seal`, a file of the seal of the view's app at `app`,
    /// from `offset` into `out`, the whole file read and checked first: how
    /// many.
    fn read_seal(
        &self,
        app: usize,
        seal: &SealFile,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, u64>
    {
        let mut whole = Vec::new();
        let checked = self.seal_bytes(app, seal, &mut whole)?;
        let from = usize::try_from(offset).unwrap_or(usize::MAX);
        let bytes = checked.bytes().get(from..).unwrap_or_default();
        let take = bytes.len().min(out.len());
        out.get_mut(..take)
            .ok_or(ipc::fs_errors::IO_ERROR)?
            .copy_from_slice(bytes.get(..take).unwrap_or_default());
        Ok(take)
    }

    /// The tree file of `line` of the view's app at `app`, opened, and its
    /// length: `None` for a line with no tree; `IO_ERROR`, logged, when the
    /// store holds none, and [`open_code`]'s when it is short of what the
    /// opening takes.
    fn tree_file(&self, app: usize, line: &FileLine) -> Result<Option<(File, u64)>, u64>
    {
        let Some(root) = line.tree
        else
        {
            return Ok(None);
        };
        let place = self.places.get(app).ok_or(ipc::fs_errors::IO_ERROR)?;
        let name = store::tree_file_name(&root);
        let path = [
            place.directory.as_slice(),
            b"/",
            store::TREES.as_bytes(),
            b"/",
            &name,
        ]
        .concat();
        let path = String::from_utf8(path).map_err(|_| ipc::fs_errors::IO_ERROR)?;
        let opened = File::open(&path).and_then(|file| {
            let size = file.metadata()?.len();
            Ok((file, size))
        });
        opened.map(Some).map_err(|e| match open_code(&e)
        {
            ipc::fs_errors::IO_ERROR => self.refuse(app, &line.path, Fault::Tree),
            code => code,
        })
    }

    /// `FS_SESSION` on a node of an app tree: a session charged through the
    /// request's charge-only handle, its session cap and the client's
    /// liveness copy in the reply.
    pub(super) fn start_session(
        &self,
        request: &Request<'_, '_>,
        sweeps: &mut SweepSchedule,
        reply: &mut Reply,
    ) -> Option<Undo>
    {
        if let Err(code) = self.node_kind(request.node, request.bound)
        {
            reply_keeping_none(request.admitted, code, reply);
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
        let started = start_session(
            handle,
            self.endpoint,
            APPS_TAG,
            &self.sessions,
            sweeps,
            self,
        );
        match started
        {
            Ok(Started {
                id,
                session_cap,
                liveness,
            }) =>
            {
                reply.set_or_delete_caps(
                    IpcMessage::builder(ipc::fs_errors::SUCCESS)
                        .cap(session_cap)
                        .cap(liveness)
                        .build(),
                );
                Some(Undo::Session(id))
            }
            Err(code) =>
            {
                reply.set_status(code);
                None
            }
        }
    }

    /// `FS_OPEN` on a file's node cap: the store's file opened afresh, its
    /// length and its tree file's top node checked against its line, and an
    /// open in the session the request's session cap names; its open cap in
    /// the reply.
    pub(super) fn open(
        &self,
        request: &Request<'_, '_>,
        reader: &mut Reader,
        reply: &mut Reply,
    ) -> Option<Undo>
    {
        let file = app_node(request.node)
            .and_then(|node| Ok((node, self.served(reader, node, request.bound)?)));
        let file = match file
        {
            Ok(file) => file,
            Err(code) =>
            {
                reply_keeping_none(request.admitted, code, reply);
                return None;
            }
        };
        let session = match request_session(request.admitted.caps(), self.endpoint)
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
            endpoint: APPS_TAG,
        };
        match self.open_file((reader, request.bound), session, file, open)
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

    /// [`Self::open`]'s steps: the open's id and its cap, or the code to
    /// answer, nothing of the open kept.
    fn open_file(
        &self,
        (reader, bound): (&mut Reader, &Bound),
        session: u64,
        (node, served): (AppNode, Served),
        open: OpenRequest,
    ) -> Result<(u64, u64), u64>
    {
        // Before any call on the store, which the client of an ended session
        // could otherwise go on asking for at no charge.
        if self.sessions().charge_handle(session).is_none()
        {
            return Err(ipc::fs_errors::INVALID_BADGE);
        }
        // Each file a step closes, one the opening put out of the cache among
        // them, is closed within the bound: its close is a call on its own
        // store's server.
        match served
        {
            Served::Line(line) => bound.run(
                |code| undone(*code),
                || self.open_afresh(reader, node, copy_of(&line)?),
            ),
            Served::Seal(seal) => bound.run(
                |code| undone(*code),
                || self.seal_store_file(node.app, &seal).map(drop),
            ),
        }?;
        let id = record_open(session, open, &self.sessions, self)?;
        let Some(cap) = open.mint(id)
        else
        {
            self.sessions().close(OpenRef(id));
            return Err(ipc::fs_errors::IO_ERROR);
        };
        Ok((id, cap))
    }

    /// Open `line`'s file, at `node`, and hold it in `reader`, the file whose
    /// place it takes closed; the code to answer otherwise.
    fn open_afresh(&self, reader: &mut Reader, node: AppNode, line: FileLine) -> Result<(), u64>
    {
        let Reader { files, blocks } = reader;
        let (blocks, _) = blocks.as_chunks_mut::<BLOCK_LEN>();
        let scratch = blocks.first_mut().ok_or(ipc::fs_errors::IO_ERROR)?;
        files.open(node, |nodes| self.open_line(node.app, line, nodes, scratch))
    }

    /// `line`'s file of the view's app at `app`, opened: its length and its
    /// tree file's top node, read into `scratch`, checked against the line,
    /// with the memory of the tree's nodes in `nodes`; the code to answer
    /// otherwise.
    fn open_line(
        &self,
        app: usize,
        line: FileLine,
        nodes: &mut HeapCache,
        scratch: &mut Block,
    ) -> Result<LineOpen, u64>
    {
        let refuse = |fault| self.refuse(app, &line.path, fault);
        let mut check = FileCheck::new(&line).map_err(refuse)?;
        nodes.reserve(check.levels()).map_err(refuse)?;
        let file = self.store_file(app, &line.path, line.length)?;
        let (mut tree, tree_size) = match self.tree_file(app, &line)?
        {
            Some((tree, size)) => (Some(tree), size),
            None => (None, 0),
        };
        let mut walk = Walk {
            hash: &Sha512Tree,
            cache: nodes,
            read: tree_read(&mut tree),
            scratch,
        };
        let opened = check.open(&mut walk, tree_size);
        drop(walk);
        opened.map_err(refuse)?;
        Ok(LineOpen {
            file,
            tree,
            line,
            check,
        })
    }

    /// Run `read` on `line`'s file, at `node`, as `reader` holds it or
    /// opened for it (`viewd_apps::FileCache::read`), with a buffer for a block
    /// and one for the nodes of its path: what it returns, or the code to
    /// answer, logged.
    fn read_line<R>(
        &self,
        reader: &mut Reader,
        node: AppNode,
        line: FileLine,
        mut read: impl FnMut(
            &mut LineOpen,
            &mut HeapCache,
            (&mut Block, &mut Block),
        ) -> Result<R, Fault>,
    ) -> Result<R, u64>
    {
        let Reader { files, blocks } = reader;
        let ([opening, block, scratch], _) = blocks.as_chunks_mut::<BLOCK_LEN>()
        else
        {
            return Err(ipc::fs_errors::IO_ERROR);
        };
        files.read(
            node,
            |nodes| self.open_line(node.app, line, nodes, opening),
            |file, nodes| {
                read(file, nodes, (&mut *block, &mut *scratch)).map_err(|fault| {
                    let code = self.refuse(node.app, &file.line.path, fault);
                    match fault
                    {
                        Fault::Store => Failed::Store(code),
                        Fault::Length | Fault::Hash | Fault::Tree | Fault::Memory =>
                        {
                            Failed::Refused(code)
                        }
                    }
                })
            },
        )
    }

    /// `FS_READ`: up to `driver::READ_MAX` bytes from the offset, every
    /// block they lie in checked before a byte of it is copied; the count in
    /// word 0 and the bytes after it. On an open cap as on a node cap: an
    /// open's node is the request's.
    pub(super) fn read(&self, request: &Request<'_, '_>, reader: &mut Reader, reply: &mut Reply)
    {
        let (offset, max) = driver::decode_read(request.admitted);
        let mut out = [0u8; driver::READ_MAX];
        let out_len = max.min(driver::READ_MAX);
        let read = app_node(request.node).and_then(|node| {
            self.read_range(
                (reader, request.bound),
                node,
                offset,
                out.get_mut(..out_len).unwrap_or_default(),
            )
        });
        match read
        {
            Ok(n) => reply.set(
                IpcMessage::builder(ipc::fs_errors::SUCCESS)
                    .word(0, n as u64)
                    .bytes(1, out.get(..n).unwrap_or_default())
                    .build(),
            ),
            Err(code) => reply.set_status(code),
        }
    }

    /// The bytes of the file at `node` from `offset` into `out`, each block
    /// read and checked by its path: how many.
    fn read_range(
        &self,
        (reader, bound): (&mut Reader, &Bound),
        node: AppNode,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, u64>
    {
        let served = self.served(reader, node, bound)?;
        let end = offset.saturating_add(out.len() as u64).min(served.length());
        if offset >= end
        {
            return Ok(0);
        }
        match served
        {
            Served::Seal(seal) => bound.run(
                |code| undone(*code),
                || self.read_seal(node.app, &seal, offset, out),
            ),
            Served::Line(line) => bound.run(
                |code| undone(*code),
                || {
                    self.read_line(reader, node, copy_of(&line)?, |file, nodes, buffers| {
                        file.copy_range(nodes, (offset, end), buffers, out)
                    })
                },
            ),
        }
    }

    /// `FS_READ_MEMORY` on `open`: the block that holds the offset, read
    /// and checked by its path, copied into a page charged
    /// through the open's session's handle, held on the open under the
    /// request's cookie until it is released; the bytes of the file it holds
    /// from the offset in word 0, the cookie in word 1, the offset's place in
    /// the page in word 2, and a map-only cap on the page. At or past the
    /// file's end, no cap and no byte. What to undo when the reply is not
    /// delivered.
    pub(super) fn read_memory(
        &self,
        request: &Request<'_, '_>,
        reader: &mut Reader,
        open: OpenRef,
        reply: &mut Reply,
    ) -> Option<Undo>
    {
        let (offset, cookie) = match driver::decode_read_memory(request.admitted)
        {
            Ok(read) => read,
            Err(code) =>
            {
                reply.set_status(code);
                return None;
            }
        };
        let file = app_node(request.node)
            .and_then(|node| Ok((node, self.served(reader, node, request.bound)?)));
        let file = match file
        {
            Ok(file) => file,
            Err(code) =>
            {
                reply.set_status(code);
                return None;
            }
        };
        if offset >= file.1.length()
        {
            reply.set(lent::reply(cookie, None));
            return None;
        }
        match self.lend((reader, request.bound), file, open, (offset, cookie))
        {
            Ok(page) =>
            {
                // A reply the client's `CSpace` cannot take leaves the child
                // here, and the send deletes it; the loop then gives the page
                // back.
                reply.set_or_delete_caps(lent::reply(cookie, page));
                page.map(|_| Undo::Page { open, cookie })
            }
            Err(code) =>
            {
                reply.set_status(code);
                None
            }
        }
    }

    /// [`Self::read_memory`]'s steps for the block of the file `served`, at
    /// `node`, that holds the offset: the page lent, held on `open` under the
    /// cookie; the code to answer otherwise, nothing kept. The block is read
    /// and checked before the page is taken.
    fn lend(
        &self,
        (reader, bound): (&mut Reader, &Bound),
        (node, served): (AppNode, Served),
        open: OpenRef,
        (offset, cookie): (u64, u64),
    ) -> Result<Option<Lent>, u64>
    {
        let index = offset / BLOCK;
        // The client's node refusing the page is no failure of the read, which
        // would put the file out of the cache and be made again.
        match served
        {
            Served::Seal(seal) => bound.run(
                |code| undone(*code),
                || {
                    let mut whole = Vec::new();
                    let checked = self.seal_bytes(node.app, &seal, &mut whole)?;
                    let from = usize::try_from(index.saturating_mul(BLOCK))
                        .map_err(|_| ipc::fs_errors::IO_ERROR)?;
                    let bytes = checked.bytes().get(from..).unwrap_or_default();
                    let block = bytes.get(..BLOCK_LEN).unwrap_or(bytes);
                    Ok(self.lend_block(open, (offset, cookie), block))
                },
            ),
            Served::Line(line) => bound.run(
                |code| undone(*code),
                || {
                    self.read_line(
                        reader,
                        node,
                        copy_of(&line)?,
                        |file, nodes, (block, scratch)| {
                            let checked = file.checked_block(nodes, index, block, scratch)?;
                            Ok(self.lend_block(open, (offset, cookie), checked.bytes()))
                        },
                    )
                },
            ),
        }?
    }

    /// Lend a page that holds `block`, the checked block the offset lies in,
    /// on `open` under the cookie; the code to answer otherwise, nothing kept.
    fn lend_block(
        &self,
        open: OpenRef,
        (offset, cookie): (u64, u64),
        block: &[u8],
    ) -> Result<Option<Lent>, u64>
    {
        let at = offset % PAGE_SIZE;
        let len = (block.len() as u64).saturating_sub(at);
        lend_page(open, APPS_TAG, cookie, &self.sessions, self, |page| {
            let (held, _) = page
                .bytes_mut()
                .split_at_mut_checked(block.len())
                .ok_or(ipc::fs_errors::IO_ERROR)?;
            held.copy_from_slice(block);
            Ok((len > 0).then_some(LentBytes { at, len }))
        })
    }
}
