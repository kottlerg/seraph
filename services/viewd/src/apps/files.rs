// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/src/apps/files.rs

//! The file labels of the app trees: `FS_SESSION` and `FS_OPEN` on a node
//! cap, `FS_READ` on a node cap or an open cap, and `FS_READ_MEMORY` on an
//! open cap, each block checked against the seal's line before a byte of it
//! is handed over (services/viewd/docs/apps.md § Block checks).
//!
//! `FS_OPEN` reads the store's file once, block by block, into a buffer of
//! viewd's: the file must be as long as its line, and its blocks' leaves,
//! salted with the line's SHA-512, must make the line's hash-tree root, or
//! for a line with no tree its bytes the line's SHA-512
//! (`viewd_apps::FileCheck`). The leaves are kept for the open's life in
//! pages charged through its session's charge-only handle, 64 to a page. A
//! read then reads its block again into a buffer of viewd's, checks its leaf
//! against the one kept (`viewd_apps::check_block`), and hands over only
//! the checked bytes: `FS_READ` in its reply, `FS_READ_MEMORY` as a copy
//! in a page viewd alone held until the check, charged through the same
//! handle and handed over map-only. A read on a node cap, which names no
//! open, checks the whole file as `FS_OPEN` does and keeps nothing.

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
use objsig::app::tree::{BLOCK_LEN, Geometry};
use syscall_abi::{PAGE_SIZE, RIGHTS_MEM_MAP};
use viewd_apps::{AppNode, Checked, Digest, Fault, FileCheck, FileLine, Kind};

use super::{Apps, Request, State, Undo, reply_keeping_none};
use crate::tmpfs::pages::hold_headroom;

/// Opens of the view's app trees at once, in every session; an open past
/// it refused `TOO_MANY_OPEN` (docs/limits.md).
pub(super) const OPENS_MAX: usize = 256;

/// The longest file of an app tree an open or a node cap's read takes: an
/// open's leaves fill 4096 pages, and a node cap's read checks the whole
/// file; a longer one refused `TOO_MANY_OPEN` (docs/limits.md).
pub(super) const APP_FILE_MAX: u64 = 1 << 30;

/// Pages one open hands over at once: a reader's window of pages mapped at
/// once, as the tmpfs backend's.
const HOLDS_PER_OPEN: usize = 16;

/// Leaves a page holds: a leaf is a SHA-512, eight words.
const LEAVES_PER_PAGE: u64 = 64;

/// Words of one leaf.
const LEAF_WORDS: usize = 8;

/// Bytes of a block, the unit a read checks.
const BLOCK: u64 = BLOCK_LEN as u64;

// A block is copied into one page, and a read's offset in its page is its
// offset in its block.
const _: () = assert!(BLOCK == PAGE_SIZE);

/// An open of a file of an app tree: the store's file, its line, and the
/// pages of its leaves.
pub(super) struct OpenFile
{
    pub(super) open: OpenRef,
    /// The app's index in the view, for the log.
    app: usize,
    file: File,
    line: FileLine,
    /// The file's blocks; `None` for an empty file.
    geometry: Option<Geometry>,
    /// The pages of the leaves, by number in the window.
    leaves: Vec<(Grant, u32)>,
}

impl OpenFile
{
    /// Give back the pages of the leaves.
    pub(super) fn release(self, window: &mut PageWindow)
    {
        release_leaves(self.leaves, window);
    }

    /// The leaf kept for block `index`.
    fn leaf(&self, window: &PageWindow, index: u64) -> Option<Digest>
    {
        let page = usize::try_from(index / LEAVES_PER_PAGE).ok()?;
        let at = usize::try_from(index % LEAVES_PER_PAGE)
            .ok()?
            .checked_mul(LEAF_WORDS)?;
        let (_, no) = self.leaves.get(page)?;
        let words = window.page(*no)?.0.get(at..at.checked_add(LEAF_WORDS)?)?;
        let mut leaf = [0u8; 64];
        for (bytes, word) in leaf.as_chunks_mut::<8>().0.iter_mut().zip(words)
        {
            *bytes = word.to_le_bytes();
        }
        Some(leaf)
    }

    /// Block `index` read again from the store into `buffer` and checked
    /// against the leaf kept for it: its checked bytes, or `IO_ERROR`,
    /// logged.
    fn checked_block<'b>(
        &mut self,
        window: &PageWindow,
        index: u64,
        buffer: &'b mut [u8],
        apps: &Apps,
    ) -> Result<Checked<'b>, u64>
    {
        let geometry = self.geometry.ok_or(ipc::fs_errors::IO_ERROR)?;
        let len = geometry.block_len(index).ok_or(ipc::fs_errors::IO_ERROR)?;
        let block = buffer.get_mut(..len).ok_or(ipc::fs_errors::IO_ERROR)?;
        let read = self
            .file
            .seek(SeekFrom::Start(index.saturating_mul(BLOCK_LEN as u64)))
            .and_then(|_| self.file.read_exact(block));
        if read.is_err()
        {
            apps.log_fault(self.app, &self.line, Fault::Length);
            return Err(ipc::fs_errors::IO_ERROR);
        }
        let kept = self.leaf(window, index).ok_or(ipc::fs_errors::IO_ERROR)?;
        let block: &'b [u8] = block;
        viewd_apps::leaf_check(&geometry, index, &kept, &self.line.digest, block).map_err(|fault| {
            apps.log_fault(self.app, &self.line, fault);
            ipc::fs_errors::IO_ERROR
        })
    }
}

/// Unmap and give back the pages `leaves`; a page that will not unmap
/// stays mapped, and charged, until viewd ends.
fn release_leaves(leaves: Vec<(Grant, u32)>, window: &mut PageWindow)
{
    for (grant, no) in leaves
    {
        if window.unmap(no)
        {
            release_page(grant);
        }
        else
        {
            std::os::seraph::log!(warn: "apps: a leaf page could not be unmapped; it stays held");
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

/// A buffer of one block.
fn block_buffer() -> Result<Vec<u8>, u64>
{
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(BLOCK_LEN)
        .map_err(|_| ipc::fs_errors::OUT_OF_MEMORY)?;
    buffer.resize(BLOCK_LEN, 0);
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

    /// Read `file` whole, block by block, and check it against `line`,
    /// giving each block's number, bytes and leaf to `each`: `IO_ERROR`,
    /// logged, when it does not check, or `each`'s refusal.
    fn check_whole(
        &self,
        app: usize,
        file: &mut File,
        line: &FileLine,
        mut each: impl FnMut(u64, &[u8], &Digest) -> Result<(), u64>,
    ) -> Result<(), u64>
    {
        let mut check = FileCheck::new(line);
        let mut buffer = block_buffer()?;
        let mut index = 0u64;
        let fault = |fault| {
            self.log_fault(app, line, fault);
            ipc::fs_errors::IO_ERROR
        };
        while let Some(len) = check.next_len()
        {
            let block = buffer.get_mut(..len).ok_or(ipc::fs_errors::IO_ERROR)?;
            file.read_exact(block).map_err(|_| fault(Fault::Length))?;
            let leaf = check.take(block).map_err(fault)?;
            each(index, block, &leaf)?;
            index = index.saturating_add(1);
        }
        // A file that grew past its line since its length was read.
        let mut past = [0u8; 1];
        if !matches!(file.read(&mut past), Ok(0))
        {
            return Err(fault(Fault::Length));
        }
        check.finish().map_err(fault)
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

    /// `FS_OPEN` on a file's node cap: the file checked whole against its
    /// line, its leaves kept in pages charged through the session's handle,
    /// and an open in the session the request's session cap names, with the
    /// release SEND it carries; its open cap in the reply.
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
        if self.state().opens.len() >= OPENS_MAX || line.length > APP_FILE_MAX
        {
            return Err(open.refuse(ipc::fs_errors::TOO_MANY_OPEN));
        }
        let Some(handle) = self.sessions().charge_handle(session)
        else
        {
            return Err(open.refuse(ipc::fs_errors::INVALID_BADGE));
        };
        let mut file = self
            .store_file(app, &line)
            .map_err(|code| open.refuse(code))?;
        let mut leaves = Vec::new();
        let checked = self.check_whole(app, &mut file, &line, |index, _, leaf| {
            self.keep_leaf(&mut leaves, handle, index, leaf)
        });
        let fail = |leaves, code| {
            release_leaves(leaves, &mut self.state().window);
            code
        };
        if let Err(code) = checked
        {
            return Err(fail(leaves, open.refuse(code)));
        }
        let geometry = Geometry::new(line.length);
        if self.state().opens.try_reserve(1).is_err()
        {
            return Err(fail(leaves, open.refuse(ipc::fs_errors::OUT_OF_MEMORY)));
        }
        let id = match record_open(session, open, &self.sessions, self)
        {
            Ok(id) => id,
            Err(code) => return Err(fail(leaves, code)),
        };
        self.state().opens.push(OpenFile {
            open: OpenRef(id),
            app,
            file,
            line,
            geometry,
            leaves,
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

    /// Keep `leaf`, block `index`'s, in `leaves`, taking a page charged
    /// through `handle` for each [`LEAVES_PER_PAGE`] leaves: the code a
    /// refused page answers otherwise.
    fn keep_leaf(
        &self,
        leaves: &mut Vec<(Grant, u32)>,
        handle: u64,
        index: u64,
        leaf: &Digest,
    ) -> Result<(), u64>
    {
        let mut words = [0u64; LEAF_WORDS];
        for (word, bytes) in words.iter_mut().zip(leaf.as_chunks::<8>().0)
        {
            *word = u64::from_le_bytes(*bytes);
        }
        if index.is_multiple_of(LEAVES_PER_PAGE)
        {
            leaves
                .try_reserve(1)
                .map_err(|_| ipc::fs_errors::OUT_OF_MEMORY)?;
            let page = take_page(&mut self.state().window, handle)?;
            leaves.push(page);
        }
        let (_, no) = leaves.last().ok_or(ipc::fs_errors::IO_ERROR)?;
        let at = usize::try_from(index % LEAVES_PER_PAGE)
            .unwrap_or(0)
            .saturating_mul(LEAF_WORDS);
        self.state()
            .window
            .page_mut(*no)
            .and_then(|page| page.0.get_mut(at..at.saturating_add(LEAF_WORDS)))
            .map(|kept| kept.copy_from_slice(&words))
            .ok_or(ipc::fs_errors::IO_ERROR)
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
    /// read again and checked against its leaf: how many.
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

    /// The bytes of the file `node` names from `offset` into `out`, the
    /// whole file checked as an open's is, nothing kept: how many.
    fn read_node(&self, node: NodeId, offset: u64, out: &mut [u8]) -> Result<usize, u64>
    {
        let (app, line) = self.file_line(node)?;
        if line.length > APP_FILE_MAX
        {
            return Err(ipc::fs_errors::TOO_MANY_OPEN);
        }
        let end = offset.saturating_add(out.len() as u64).min(line.length);
        if offset >= end
        {
            return Ok(0);
        }
        let (first, last) = (offset / BLOCK, end.saturating_sub(1) / BLOCK);
        let mut kept = Vec::new();
        kept.try_reserve_exact(2 * BLOCK_LEN)
            .map_err(|_| ipc::fs_errors::OUT_OF_MEMORY)?;
        let mut file = self.store_file(app, &line)?;
        self.check_whole(app, &mut file, &line, |index, bytes, _| {
            if (first..=last).contains(&index)
            {
                kept.try_reserve(bytes.len())
                    .map_err(|_| ipc::fs_errors::OUT_OF_MEMORY)?;
                kept.extend_from_slice(bytes);
            }
            Ok(())
        })?;
        let from = usize::try_from(offset.saturating_sub(first.saturating_mul(BLOCK))).unwrap_or(0);
        let n = usize::try_from(end.saturating_sub(offset)).unwrap_or(0);
        out.get_mut(..n)
            .ok_or(ipc::fs_errors::IO_ERROR)?
            .copy_from_slice(
                kept.get(from..from.saturating_add(n))
                    .ok_or(ipc::fs_errors::IO_ERROR)?,
            );
        Ok(n)
    }

    /// `FS_READ_MEMORY` on `open`: the block that holds the offset, read
    /// again and checked against its leaf, copied into a page charged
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
