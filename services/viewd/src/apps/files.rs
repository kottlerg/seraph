// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/src/apps/files.rs

//! The file labels of the app trees: `FS_SESSION` and `FS_OPEN` on a node
//! cap, `FS_READ` on a node cap or an open cap, and `FS_READ_MEMORY` on an
//! open cap, each block checked against the seal's line before a byte of it
//! is handed over (services/viewd/docs/apps.md § Block checks).
//!
//! `FS_OPEN` checks that the store's file is as long as its line and, for a
//! file over one block, that its tree file (`seal.tree/<root>` in the app's
//! directory) is as long as the line's tree and its top node hashes to the
//! line's root (`viewd_apps::FileCheck::open`); it reads no block. The open
//! takes one page for each level of the tree, charged through its session's
//! charge-only handle, in which the nodes of the last block's path are kept
//! once checked. A read reads its block into a buffer of viewd's, reads and
//! checks the nodes of its path not kept, each into a buffer of viewd's
//! before it is hashed, checks the block's leaf against its level-0 node
//! (`viewd_apps::FileCheck::block`), and hands over only the checked bytes:
//! `FS_READ` in its reply, `FS_READ_MEMORY` as a copy in a page viewd alone
//! held until the check, charged through the same handle and handed over
//! map-only. A file of one block is checked by its SHA-512 at each read. A
//! read on a node cap, which names no open, checks its blocks' paths in the
//! same way on the heap and keeps nothing.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

use fs_session::charged::{Grant, PageWindow, release_page, request_page};
use fs_session::page::PageStore;
use fs_session::pool::HeldPage;
use fs_session::request::{
    OpenRequest, Started, fund_held_page, record_open, request_session, start_session,
};
use fs_session::sweep::SweepSchedule;
use ipc::IpcMessage;
use ipc::serve::Reply;
use namespace_protocol::driver;
use namespace_protocol::{NodeId, OpenRef};
use objsig::app::store;
use objsig::app::tree::BLOCK_LEN;
use syscall_abi::{PAGE_SIZE, RIGHTS_MEM_MAP};
use viewd_apps::{
    AppNode, Checked, Digest, Fault, FileCheck, FileLine, HeapCache, Kind, NodeCache, Sha512Tree,
    Walk,
};

use super::{Apps, Request, State, Undo, reply_keeping_none};
use crate::tmpfs::pages::hold_headroom;

/// Opens of the view's app trees at once, in every session; an open past
/// it refused `TOO_MANY_OPEN` (docs/limits.md).
pub(super) const OPENS_MAX: usize = 256;

/// Pages one open hands over at once: a reader's window of pages mapped at
/// once, as the tmpfs backend's.
const HOLDS_PER_OPEN: usize = 16;

/// Words of one hash in a node.
const HASH_WORDS: usize = 8;

/// Bytes of a block, the unit a read checks.
const BLOCK: u64 = BLOCK_LEN as u64;

// A block is copied into one page, and a read's offset in its page is its
// offset in its block.
const _: () = assert!(BLOCK == PAGE_SIZE);

/// An open of a file of an app tree: the store's file and its tree file,
/// its line, its check, and the pages the check keeps its nodes in.
pub(super) struct OpenFile
{
    pub(super) open: OpenRef,
    /// The app's index in the view, for the log.
    app: usize,
    file: File,
    /// The file's tree file; `None` for a file of one block or none.
    tree: Option<File>,
    line: FileLine,
    check: FileCheck,
    /// The pages of the checked nodes, one a level of the tree, by number in
    /// the window.
    nodes: Vec<(Grant, u32)>,
}

impl OpenFile
{
    /// Give back the pages of the nodes.
    pub(super) fn release(self, window: &mut PageWindow)
    {
        release_pages(self.nodes, window);
    }

    /// Block `index` read from the store into the first block of
    /// `buffer` and checked against the line by its path, the nodes read
    /// into the second: its checked bytes, or `IO_ERROR`, logged.
    fn checked_block<'b>(
        &mut self,
        window: &mut PageWindow,
        index: u64,
        buffer: &'b mut [u8],
        apps: &Apps,
    ) -> Result<Checked<'b>, u64>
    {
        let Self {
            app,
            file,
            tree,
            line,
            check,
            nodes,
            ..
        } = self;
        let (block, scratch) = buffer.split_at_mut(BLOCK_LEN);
        let geometry = check.geometry().ok_or(ipc::fs_errors::IO_ERROR)?;
        let len = geometry.block_len(index).ok_or(ipc::fs_errors::IO_ERROR)?;
        let block = block.get_mut(..len).ok_or(ipc::fs_errors::IO_ERROR)?;
        if read_at(file, index.saturating_mul(BLOCK_LEN as u64), block).is_err()
        {
            apps.log_fault(*app, line, Fault::Length);
            return Err(ipc::fs_errors::IO_ERROR);
        }
        let block: &'b [u8] = block;
        let mut cache = PageCache {
            window,
            pages: nodes,
        };
        let mut walk = Walk {
            hash: &Sha512Tree,
            cache: &mut cache,
            read: tree_read(tree),
            scratch,
        };
        check.block(&mut walk, index, block).map_err(|fault| {
            apps.log_fault(*app, line, fault);
            ipc::fs_errors::IO_ERROR
        })
    }
}

/// The pages of an open's nodes as its check's cache: a node kept for a
/// level is written into that level's page, which only viewd maps.
struct PageCache<'a>
{
    window: &'a mut PageWindow,
    pages: &'a [(Grant, u32)],
}

impl NodeCache for PageCache<'_>
{
    fn keep(&mut self, level: u32, node: &[u8]) -> Result<(), Fault>
    {
        let (_, no) = usize::try_from(level)
            .ok()
            .and_then(|level| self.pages.get(level))
            .ok_or(Fault::Memory)?;
        let page = self.window.page_mut(*no).ok_or(Fault::Memory)?;
        page.0.fill(0);
        fill(page, node);
        Ok(())
    }

    fn hash(&self, level: u32, slot: usize) -> Option<Digest>
    {
        let (_, no) = self.pages.get(usize::try_from(level).ok()?)?;
        let at = slot.checked_mul(HASH_WORDS)?;
        let words = self
            .window
            .page(*no)?
            .0
            .get(at..at.checked_add(HASH_WORDS)?)?;
        let mut hash = [0u8; 64];
        for (bytes, word) in hash.as_chunks_mut::<8>().0.iter_mut().zip(words)
        {
            *bytes = word.to_le_bytes();
        }
        Some(hash)
    }
}

/// Read `file` from `offset` into the whole of `out`.
fn read_at(file: &mut File, offset: u64, out: &mut [u8]) -> std::io::Result<()>
{
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(out)
}

/// The read of a check's nodes from `tree`, the tree file: `Tree` when it
/// has none, or the bytes cannot be read.
fn tree_read(tree: &mut Option<File>) -> impl FnMut(u64, &mut [u8]) -> Result<(), Fault> + '_
{
    move |offset, out| {
        let file = tree.as_mut().ok_or(Fault::Tree)?;
        read_at(file, offset, out).map_err(|_| Fault::Tree)
    }
}

/// Unmap and give back the pages `pages`; a page that will not unmap stays
/// mapped, and charged, until viewd ends.
fn release_pages(pages: Vec<(Grant, u32)>, window: &mut PageWindow)
{
    for (grant, no) in pages
    {
        if window.unmap(no)
        {
            release_page(grant);
        }
        else
        {
            std::os::seraph::log!(warn: "apps: a node page could not be unmapped; it stays held");
        }
    }
}

/// Write `bytes` into `page`'s words from its start, little-endian.
fn fill(page: &mut fs_session::page::Page, bytes: &[u8])
{
    for (word, chunk) in page.0.iter_mut().zip(bytes.chunks(8))
    {
        let mut le = [0u8; 8];
        for (dst, src) in le.iter_mut().zip(chunk)
        {
            *dst = *src;
        }
        *word = u64::from_le_bytes(le);
    }
}

/// A buffer of two blocks: a block read, then a node of its path.
fn block_buffer() -> Result<Vec<u8>, u64>
{
    let len = BLOCK_LEN.saturating_mul(2);
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(len)
        .map_err(|_| ipc::fs_errors::OUT_OF_MEMORY)?;
    buffer.resize(len, 0);
    Ok(buffer)
}

impl Apps
{
    /// Log that the file of `line` of the view's app at `app` does not
    /// check against its line.
    fn log_fault(&self, app: usize, line: &FileLine, fault: Fault)
    {
        let ident = self.places.get(app).map_or_else(String::new, |place| {
            String::from_utf8_lossy(&place.identifier).into_owned()
        });
        let path = String::from_utf8_lossy(&line.path);
        let why = match fault
        {
            Fault::Length => "is not as long as its line",
            Fault::Hash => "does not hash to its line",
            Fault::Tree => "has a tree file that does not check against its line",
            Fault::Memory => "could not be checked for want of memory",
        };
        std::os::seraph::log!(warn: "apps: {ident}/{path} {why}: refused");
    }

    /// The kind of the node `node` of an app tree: `INVALID_BADGE` for a
    /// node of no app or no node, `IO_ERROR` for an app whose tree cannot be
    /// had.
    fn node_kind(&self, node: NodeId) -> Result<Kind, u64>
    {
        let node = AppNode::unpack(node.raw()).ok_or(ipc::fs_errors::INVALID_BADGE)?;
        let tree = self.tree(node.app).ok_or(ipc::fs_errors::IO_ERROR)?;
        tree.kind(node.node).ok_or(ipc::fs_errors::INVALID_BADGE)
    }

    /// The file and the line of the node `node`, a file of an app tree.
    /// `INVALID_BADGE` for a node of no app or no node, `IS_A_DIRECTORY` for
    /// a directory, `IO_ERROR` for an app whose tree cannot be had.
    fn file_line(&self, node: NodeId) -> Result<(usize, FileLine), u64>
    {
        let node = AppNode::unpack(node.raw()).ok_or(ipc::fs_errors::INVALID_BADGE)?;
        let tree = self.tree(node.app).ok_or(ipc::fs_errors::IO_ERROR)?;
        match tree.kind(node.node)
        {
            None => Err(ipc::fs_errors::INVALID_BADGE),
            Some(Kind::Dir) => Err(ipc::fs_errors::IS_A_DIRECTORY),
            Some(Kind::File) =>
            {
                let line = tree.line(node.node).ok_or(ipc::fs_errors::INVALID_BADGE)?;
                let mut path = Vec::new();
                path.try_reserve_exact(line.path.len())
                    .map_err(|_| ipc::fs_errors::OUT_OF_MEMORY)?;
                path.extend_from_slice(&line.path);
                Ok((
                    node.app,
                    FileLine {
                        path,
                        role: line.role,
                        length: line.length,
                        digest: line.digest,
                        tree: line.tree,
                    },
                ))
            }
        }
    }

    /// The store's file of `line` of the view's app at `app`, opened, as
    /// long as its line: `IO_ERROR`, logged, otherwise.
    fn store_file(&self, app: usize, line: &FileLine) -> Result<File, u64>
    {
        let place = self.places.get(app).ok_or(ipc::fs_errors::IO_ERROR)?;
        let path = [place.directory.as_slice(), b"/", &line.path].concat();
        let path = String::from_utf8(path).map_err(|_| ipc::fs_errors::IO_ERROR)?;
        let file = File::open(&path).map_err(|_| ipc::fs_errors::IO_ERROR)?;
        let size = file.metadata().map_err(|_| ipc::fs_errors::IO_ERROR)?.len();
        if size != line.length
        {
            self.log_fault(app, line, Fault::Length);
            return Err(ipc::fs_errors::IO_ERROR);
        }
        Ok(file)
    }

    /// The tree file of `line` of the view's app at `app`, opened, and its
    /// length: `None` for a line with no tree; `IO_ERROR`, logged, when the
    /// store holds none.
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
        opened.map(Some).map_err(|_| {
            self.log_fault(app, line, Fault::Tree);
            ipc::fs_errors::IO_ERROR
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
        if let Err(code) = self.node_kind(request.node)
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
        let started = start_session(handle, self.endpoint, 0, &self.sessions, sweeps, self);
        // A sweep may have ended sessions, and their opens with them.
        self.drop_ended_opens();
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

    /// `FS_OPEN` on a file's node cap: the file's length and its tree
    /// file's top node checked against its line, a page for each level of
    /// its tree charged through the session's handle, and an open in the
    /// session the request's session cap names, with the release SEND it
    /// carries; its open cap in the reply.
    pub(super) fn open(&self, request: &Request<'_, '_>, reply: &mut Reply) -> Option<Undo>
    {
        let (app, line) = match self.file_line(request.node)
        {
            Ok(file) => file,
            Err(code) =>
            {
                reply_keeping_none(request.admitted, code, reply);
                return None;
            }
        };
        let (session, release_send) = match request_session(request.msg, self.endpoint)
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
        match self.open_file(session, app, line, open)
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
    /// answer, nothing of the open kept and its release SEND deleted.
    fn open_file(
        &self,
        session: u64,
        app: usize,
        line: FileLine,
        open: OpenRequest,
    ) -> Result<(u64, u64), u64>
    {
        if self.state().opens.len() >= OPENS_MAX
        {
            self.drop_ended_opens();
        }
        if self.state().opens.len() >= OPENS_MAX
        {
            return Err(open.refuse(ipc::fs_errors::TOO_MANY_OPEN));
        }
        let Some(handle) = self.sessions().charge_handle(session)
        else
        {
            return Err(open.refuse(ipc::fs_errors::INVALID_BADGE));
        };
        let file = self
            .store_file(app, &line)
            .map_err(|code| open.refuse(code))?;
        let mut check = FileCheck::new(&line).map_err(|fault| {
            self.log_fault(app, &line, fault);
            open.refuse(ipc::fs_errors::IO_ERROR)
        })?;
        let (mut tree, tree_size) = match self.tree_file(app, &line)
        {
            Ok(Some((tree, size))) => (Some(tree), size),
            Ok(None) => (None, 0),
            Err(code) => return Err(open.refuse(code)),
        };
        let nodes = self
            .node_pages(handle, check.levels())
            .map_err(|code| open.refuse(code))?;
        let fail = |nodes, code| {
            release_pages(nodes, &mut self.state().window);
            code
        };
        let mut buffer = match block_buffer()
        {
            Ok(buffer) => buffer,
            Err(code) => return Err(fail(nodes, open.refuse(code))),
        };
        let mut state = self.state();
        let opened = {
            let mut cache = PageCache {
                window: &mut state.window,
                pages: &nodes,
            };
            let mut walk = Walk {
                hash: &Sha512Tree,
                cache: &mut cache,
                read: tree_read(&mut tree),
                scratch: &mut buffer,
            };
            check.open(&mut walk, tree_size)
        };
        drop(state);
        if let Err(fault) = opened
        {
            self.log_fault(app, &line, fault);
            return Err(fail(nodes, open.refuse(ipc::fs_errors::IO_ERROR)));
        }
        if self.state().opens.try_reserve(1).is_err()
        {
            return Err(fail(nodes, open.refuse(ipc::fs_errors::OUT_OF_MEMORY)));
        }
        let id = match record_open(session, open, &self.sessions, self)
        {
            Ok(id) => id,
            Err(code) => return Err(fail(nodes, code)),
        };
        self.state().opens.push(OpenFile {
            open: OpenRef(id),
            app,
            file,
            tree,
            line,
            check,
            nodes,
        });
        let Some(cap) = open.mint(id)
        else
        {
            // Closing the open deletes its release SEND.
            self.sessions().close(OpenRef(id), self);
            self.drop_ended_opens();
            return Err(ipc::fs_errors::IO_ERROR);
        };
        Ok((id, cap))
    }

    /// `levels` pages charged through `handle`, mapped in the window, for
    /// an open's check to keep its nodes in: the code a refused page answers
    /// otherwise, nothing kept.
    fn node_pages(&self, handle: u64, levels: u32) -> Result<Vec<(Grant, u32)>, u64>
    {
        let mut pages = Vec::new();
        let count = usize::try_from(levels).map_err(|_| ipc::fs_errors::IO_ERROR)?;
        if pages.try_reserve_exact(count).is_err()
        {
            return Err(ipc::fs_errors::OUT_OF_MEMORY);
        }
        let mut state = self.state();
        for _ in 0..count
        {
            match take_page(&mut state.window, handle)
            {
                Ok(page) => pages.push(page),
                Err(code) =>
                {
                    release_pages(pages, &mut state.window);
                    drop(state);
                    return Err(code);
                }
            }
        }
        drop(state);
        Ok(pages)
    }

    /// `FS_READ`: up to `driver::READ_MAX` bytes from the offset, every
    /// block they lie in checked before a byte of it is copied; the count in
    /// word 0 and the bytes after it.
    pub(super) fn read(&self, request: &Request<'_, '_>, open: Option<OpenRef>, reply: &mut Reply)
    {
        let (offset, max) = driver::decode_read(request.admitted);
        let mut out = [0u8; driver::READ_MAX];
        let out_len = max.min(driver::READ_MAX);
        let read = match open
        {
            Some(open) => self.read_open(open, offset, out.get_mut(..out_len).unwrap_or_default()),
            None => self.read_node(
                request.node,
                offset,
                out.get_mut(..out_len).unwrap_or_default(),
            ),
        };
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

    /// The bytes of `open`'s file from `offset` into `out`, each block
    /// read and checked by its path: how many.
    fn read_open(&self, open: OpenRef, offset: u64, out: &mut [u8]) -> Result<usize, u64>
    {
        let mut buffer = block_buffer()?;
        let mut state = self.state();
        let State { opens, window, .. } = &mut *state;
        let file = opens
            .iter_mut()
            .find(|file| file.open == open)
            .ok_or(ipc::fs_errors::INVALID_BADGE)?;
        let end = offset
            .saturating_add(out.len() as u64)
            .min(file.line.length);
        let mut done = 0usize;
        let mut at = offset;
        while at < end
        {
            let index = at / BLOCK;
            let checked = file.checked_block(window, index, &mut buffer, self)?;
            let from = usize::try_from(at % BLOCK).unwrap_or(0);
            let want = usize::try_from(end.saturating_sub(at)).unwrap_or(0);
            let bytes = checked.bytes().get(from..).unwrap_or_default();
            let take = bytes.len().min(want);
            if take == 0
            {
                break;
            }
            out.get_mut(done..done.saturating_add(take))
                .ok_or(ipc::fs_errors::IO_ERROR)?
                .copy_from_slice(bytes.get(..take).unwrap_or_default());
            done = done.saturating_add(take);
            at = at.saturating_add(take as u64);
        }
        drop(state);
        Ok(done)
    }

    /// The bytes of the file `node` names from `offset` into `out`, each
    /// block read and checked by its path as an open's is, the nodes kept on
    /// the heap until the reply: how many.
    fn read_node(&self, node: NodeId, offset: u64, out: &mut [u8]) -> Result<usize, u64>
    {
        let (app, line) = self.file_line(node)?;
        let end = offset.saturating_add(out.len() as u64).min(line.length);
        if offset >= end
        {
            return Ok(0);
        }
        let fault = |fault| {
            self.log_fault(app, &line, fault);
            ipc::fs_errors::IO_ERROR
        };
        let mut file = self.store_file(app, &line)?;
        let mut check = FileCheck::new(&line).map_err(fault)?;
        let (mut tree, tree_size) = match self.tree_file(app, &line)?
        {
            Some((tree, size)) => (Some(tree), size),
            None => (None, 0),
        };
        let mut buffer = block_buffer()?;
        let (block, scratch) = buffer.split_at_mut(BLOCK_LEN);
        let mut cache = HeapCache::default();
        let mut walk = Walk {
            hash: &Sha512Tree,
            cache: &mut cache,
            read: tree_read(&mut tree),
            scratch,
        };
        check.open(&mut walk, tree_size).map_err(fault)?;
        let geometry = check.geometry().ok_or(ipc::fs_errors::IO_ERROR)?;
        let mut done = 0usize;
        let mut at = offset;
        while at < end
        {
            let index = at / BLOCK;
            let len = geometry.block_len(index).ok_or(ipc::fs_errors::IO_ERROR)?;
            let bytes = block.get_mut(..len).ok_or(ipc::fs_errors::IO_ERROR)?;
            read_at(&mut file, index.saturating_mul(BLOCK), bytes)
                .map_err(|_| fault(Fault::Length))?;
            let checked = check.block(&mut walk, index, bytes).map_err(fault)?;
            let from = usize::try_from(at % BLOCK).unwrap_or(0);
            let want = usize::try_from(end.saturating_sub(at)).unwrap_or(0);
            let bytes = checked.bytes().get(from..).unwrap_or_default();
            let take = bytes.len().min(want);
            if take == 0
            {
                break;
            }
            out.get_mut(done..done.saturating_add(take))
                .ok_or(ipc::fs_errors::IO_ERROR)?
                .copy_from_slice(bytes.get(..take).unwrap_or_default());
            done = done.saturating_add(take);
            at = at.saturating_add(take as u64);
        }
        Ok(done)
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
        let length = self
            .state()
            .opens
            .iter()
            .find(|file| file.open == open)
            .map(|file| file.line.length);
        let Some(length) = length
        else
        {
            reply.set_status(ipc::fs_errors::INVALID_BADGE);
            return None;
        };
        if offset >= length
        {
            reply.set(
                IpcMessage::builder(ipc::fs_errors::SUCCESS)
                    .word(0, 0)
                    .word(1, cookie)
                    .build(),
            );
            return None;
        }
        match self.hand_over(open, offset, cookie)
        {
            Ok((valid, child)) =>
            {
                let answer = IpcMessage::builder(ipc::fs_errors::SUCCESS)
                    .word(0, valid)
                    .word(1, cookie)
                    .word(2, offset % PAGE_SIZE)
                    .cap(child)
                    .build();
                // A reply the client's `CSpace` cannot take leaves the child
                // here, and the send deletes it; the loop then gives the page
                // back.
                reply.set_or_delete_caps(answer);
                Some(Undo::Page { open, cookie })
            }
            Err(code) =>
            {
                reply.set_status(code);
                None
            }
        }
    }

    /// [`Self::read_memory`]'s steps for the block at `offset`: the bytes
    /// of the file the page holds from the offset and the client's cap on the
    /// page, held on `open` under `cookie`; the code to answer otherwise,
    /// nothing kept.
    fn hand_over(&self, open: OpenRef, offset: u64, cookie: u64) -> Result<(u64, u64), u64>
    {
        // The record of the held page takes a slot, and the session maybe a
        // page: both before the page is taken.
        if !hold_headroom()
        {
            return Err(ipc::fs_errors::TOO_MANY_OPEN);
        }
        fund_held_page(open, &self.sessions)?;
        let handle = {
            let sessions = self.sessions();
            sessions
                .session_of(open)
                .and_then(|id| sessions.charge_handle(id))
        }
        .ok_or(ipc::fs_errors::INVALID_BADGE)?;
        let index = offset / BLOCK;
        let mut buffer = block_buffer()?;
        let (grant, len) = {
            let mut state = self.state();
            let State { opens, window, .. } = &mut *state;
            let file = opens
                .iter_mut()
                .find(|file| file.open == open)
                .ok_or(ipc::fs_errors::INVALID_BADGE)?;
            let checked = file.checked_block(window, index, &mut buffer, self)?;
            let (grant, no) = take_page(window, handle)?;
            let filled = window.page_mut(no).map(|page| fill(page, checked.bytes()));
            let len = checked.bytes().len();
            let unmapped = window.unmap(no);
            drop(state);
            if !unmapped || filled.is_none()
            {
                std::os::seraph::log!(warn: "apps: a read's page could not be unmapped; it stays held");
                return Err(ipc::fs_errors::IO_ERROR);
            }
            (grant, len)
        };
        let caps = syscall::cap_derive(grant.cap, RIGHTS_MEM_MAP).and_then(|ancestor| {
            syscall::cap_derive(ancestor, RIGHTS_MEM_MAP)
                .map(|child| (ancestor, child))
                .inspect_err(|_| {
                    let _ = syscall::cap_delete(ancestor);
                })
        });
        let Ok((ancestor, child)) = caps
        else
        {
            release_page(grant);
            return Err(ipc::fs_errors::TOO_MANY_OPEN);
        };
        let backing = self.hand(grant);
        let tracked = backing.is_some_and(|backing| {
            let entry = HeldPage {
                cookie,
                backing,
                ancestor_cap: ancestor,
                eviction_queued: false,
            };
            let mut sessions = self.sessions();
            let state = sessions.state(open).unwrap_or_default();
            sessions.track(open, entry, HOLDS_PER_OPEN, state)
        });
        if !tracked
        {
            let _ = syscall::cap_delete(child);
            let _ = syscall::cap_delete(ancestor);
            match backing
            {
                Some(backing) => fs_session::Driver::release_backing(self, backing),
                None => release_page(grant),
            }
            return Err(ipc::fs_errors::TOO_MANY_OPEN);
        }
        let in_page = usize::try_from(offset % PAGE_SIZE).unwrap_or(0);
        Ok((len.saturating_sub(in_page) as u64, child))
    }

    /// Hold `grant` as a handed-over page: its backing word, or `None` when
    /// the table cannot grow.
    fn hand(&self, grant: Grant) -> Option<u64>
    {
        let mut handed = self.handed();
        if !handed.grants.iter().any(Option::is_none)
        {
            handed.grants.try_reserve(1).ok()?;
            handed.grants.push(None);
        }
        let slot = handed.grants.iter().position(Option::is_none)?;
        *handed.grants.get_mut(slot)? = Some(grant);
        drop(handed);
        u64::try_from(slot).ok()
    }
}

/// A page charged through `handle`, mapped in `window`: its grant and its
/// number; the code of the refusal otherwise, nothing kept.
fn take_page(window: &mut PageWindow, handle: u64) -> Result<(Grant, u32), u64>
{
    if !hold_headroom()
    {
        return Err(ipc::fs_errors::TOO_MANY_OPEN);
    }
    // SAFETY: the IPC buffer is the apps thread's registered one, the only
    // thread that takes these pages.
    let grant = unsafe { request_page(handle, std::os::seraph::current_ipc_buf()) }?;
    match window.map(grant.cap)
    {
        Ok(no) => Ok((grant, no)),
        Err(code) =>
        {
            release_page(grant);
            Err(code)
        }
    }
}
