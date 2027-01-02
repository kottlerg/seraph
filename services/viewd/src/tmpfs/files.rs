// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/src/tmpfs/files.rs

//! The file labels of the tmpfs backend: `FS_READ`, `FS_WRITE`,
//! `FS_WRITE_MEMORY` and `FS_TRUNCATE` on a node cap or an open cap, and
//! `FS_READ_MEMORY` on an open cap, which lends the client a page of its own
//! holding a copy of the file's (services/fs/docs/fs-driver-protocol.md).

use fs_session::lent::{self, Lent, LentBytes};
use fs_session::request::lend_page;
use ipc::IpcMessage;
use ipc::gate::Admitted;
use ipc::serve::Reply;
use namespace_protocol::OpenRef;
use namespace_protocol::driver::{self, DriverOp, WriteAt};
use syscall_abi::{PAGE_SIZE, RIGHTS_MEM_MAP};
use viewd_tmpfs::NodeRef;

use super::backend::node_ref;
use super::{Request, TMPFS_TAG, Tmpfs, Undo};

/// Reply `code` holding none of the request's caps: an `FS_WRITE_MEMORY`
/// source page goes back, as the protocol promises in every outcome, and
/// any other cap is deleted.
pub(super) fn reply_keeping_none(admitted: &Admitted<'_, DriverOp>, code: u64, reply: &mut Reply)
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

impl Tmpfs
{
    /// `FS_READ`: up to `driver::READ_MAX` bytes from the offset, the count
    /// in word 0 and the bytes after it. `INVALID_BADGE` on a directory.
    pub(super) fn read(&self, request: &Request<'_, '_>, reply: &mut Reply)
    {
        let (offset, max) = driver::decode_read(request.admitted);
        let mut out = [0u8; driver::READ_MAX];
        let Some(file) = node_ref(request.node)
        else
        {
            reply.set_status(ipc::fs_errors::INVALID_BADGE);
            return;
        };
        let read = self.trees().apply(file.tree, |tree, src| {
            tree.read(src, file, offset, out.get_mut(..max).unwrap_or_default())
        });
        match read
        {
            Ok(n) =>
            {
                let answer = IpcMessage::builder(ipc::fs_errors::SUCCESS)
                    .word(0, n as u64)
                    .bytes(1, out.get(..n).unwrap_or_default())
                    .build();
                reply.set(answer);
            }
            // A directory's cap names no file to read
            // (fs-driver-protocol.md § Label 2: `FS_READ`).
            Err(ipc::fs_errors::IS_A_DIRECTORY) =>
            {
                reply.set_status(ipc::fs_errors::INVALID_BADGE);
            }
            Err(code) => reply.set_status(code),
        }
    }

    /// `FS_WRITE`: the payload at the offset, or at the file's end for an
    /// append; the bytes written in word 0, and for an append the new end in
    /// word 1.
    pub(super) fn write(&self, request: &Request<'_, '_>, reply: &mut Reply)
    {
        let (at, bytes) = match driver::decode_write(request.admitted)
        {
            Ok(write) => write,
            Err(code) =>
            {
                reply.set_status(code);
                return;
            }
        };
        match self.write_bytes(request, at, bytes)
        {
            Ok(end) => reply.set(driver::written_reply(at, bytes.len(), end).build()),
            Err(code) => reply.set_status(code),
        }
    }

    /// Write `bytes` at `at` into the file `request` names: where they end, or
    /// the `fs_errors` code of a refusal. The trees' lock is held from the read
    /// of the file's size to the write, so an append leaves no gap and
    /// overwrites nothing.
    fn write_bytes(&self, request: &Request<'_, '_>, at: WriteAt, bytes: &[u8])
    -> Result<u64, u64>
    {
        let file = node_ref(request.node).ok_or(ipc::fs_errors::INVALID_BADGE)?;
        self.trees().apply(file.tree, |tree, src| {
            let offset = at.offset(tree.stat(src, file)?.size);
            tree.write(src, file, offset, bytes)?;
            Ok(offset.saturating_add(bytes.len() as u64))
        })
    }

    /// `FS_WRITE_MEMORY`: the run of the source page the request's cap names at
    /// the offset, or at the file's end for an append, read once into viewd's
    /// heap before any of it is written (docs/coding-standards.md §
    /// Peer-Writable Memory); answered as `FS_WRITE` is. The source page goes
    /// back in every reply.
    pub(super) fn write_memory(&self, request: &Request<'_, '_>, reply: &mut Reply)
    {
        let caps = request.admitted.caps();
        let source = caps.first().copied().unwrap_or(0);
        for &cap in caps.get(1..).unwrap_or_default()
        {
            let _ = syscall::cap_delete(cap);
        }
        let written = driver::decode_write_memory(request.admitted).and_then(|run| {
            if source == 0
            {
                return Err(ipc::fs_errors::IO_ERROR);
            }
            let bytes = self.copy_in(source, run.page_offset, run.count)?;
            let end = self.write_bytes(request, run.at, &bytes)?;
            Ok(driver::written_reply(run.at, run.count, end))
        });
        let mut builder = match written
        {
            Ok(answer) => answer,
            Err(code) => IpcMessage::builder(code),
        };
        if source != 0
        {
            builder = builder.cap(source);
        }
        reply.set_or_delete_caps(builder.build());
    }

    /// `count` bytes of the page `source` names from `at`, copied into a
    /// buffer of viewd's: the page mapped read-only at [`Tmpfs::copy_va`]
    /// through a map-only copy of the cap, read once, and unmapped. The
    /// `fs_errors` code otherwise.
    fn copy_in(&self, source: u64, at: usize, count: usize) -> Result<Vec<u8>, u64>
    {
        let tag_rights = syscall::cap_info(source, syscall::CAP_INFO_TAG_RIGHTS)
            .map_err(|_| ipc::fs_errors::IO_ERROR)?;
        // `CAP_INFO_TAG_RIGHTS` packs the tag byte above the 32 rights bits.
        if (tag_rights >> 32) & 0xFF != u64::from(syscall::CAP_TAG_MEMORY)
            || tag_rights & RIGHTS_MEM_MAP != RIGHTS_MEM_MAP
        {
            return Err(ipc::fs_errors::IO_ERROR);
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(count)
            .map_err(|_| ipc::fs_errors::OUT_OF_MEMORY)?;
        bytes.resize(count, 0);
        // A memmgr page carries write and execute rights, which a map from
        // the cap would take both of: a map-only copy maps it read-only.
        let restricted =
            syscall::cap_derive(source, RIGHTS_MEM_MAP).map_err(|_| ipc::fs_errors::IO_ERROR)?;
        let aspace = std::os::seraph::startup_info().self_aspace;
        // SAFETY: `copy_va` is the page `Tmpfs::start` reserved for this copy
        // alone, which only the tmpfs thread maps; no Rust object lies in it.
        let mapped = unsafe {
            std::os::seraph::mem_map_funded(
                restricted,
                aspace,
                self.copy_va,
                0,
                1,
                syscall_abi::MAP_FROM_CAP,
            )
        };
        if let Err(e) = mapped
        {
            let _ = syscall::cap_delete(restricted);
            return Err(
                if e == syscall_abi::SyscallError::OutOfMemory as i64
                {
                    ipc::fs_errors::OUT_OF_MEMORY
                }
                else
                {
                    ipc::fs_errors::IO_ERROR
                },
            );
        }
        // SAFETY: the page is mapped readable at `copy_va` until the unmap
        // below, which the value does not outlive; viewd writes it nowhere
        // and forms no reference over it, and the client may write it at any
        // time (docs/coding-standards.md § Peer-Writable Memory).
        let peer = unsafe {
            shmem::PeerMemory::new(
                self.copy_va as *const u8,
                usize::try_from(PAGE_SIZE).unwrap_or(0),
            )
        };
        // The decoder bounded `at + count` by the page, so the read is whole.
        let read = peer.read(at, &mut bytes);
        // SAFETY: the page mapped above, which no Rust reference reaches.
        let _ = unsafe { syscall::mem_unmap(aspace, self.copy_va, 1) };
        let _ = syscall::cap_delete(restricted);
        read.map_err(|_| ipc::fs_errors::INVALID_ARGUMENT)?;
        Ok(bytes)
    }

    /// `FS_TRUNCATE`: the file's size set to word 0.
    pub(super) fn truncate(&self, request: &Request<'_, '_>, reply: &mut Reply)
    {
        let len = request.admitted.word(0);
        let Some(file) = node_ref(request.node)
        else
        {
            reply.set_status(ipc::fs_errors::INVALID_BADGE);
            return;
        };
        let truncated = self
            .trees()
            .apply(file.tree, |tree, src| tree.truncate(src, file, len));
        reply.set_status(match truncated
        {
            Ok(()) => ipc::fs_errors::SUCCESS,
            Err(code) => code,
        });
    }

    /// `FS_READ_MEMORY` on `open`: a page charged through the open's
    /// session's handle, filled with a copy of the page of the file that holds
    /// the offset, held on the open under the request's cookie until it is
    /// released; the bytes of the file it holds from the offset in word 0,
    /// the cookie in word 1, the offset's place in the page in word 2, and a
    /// map-only cap on it. At or past the file's end, no cap and no byte.
    /// What to undo when the reply is not delivered.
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
        let Some(file) = node_ref(request.node)
        else
        {
            reply.set_status(ipc::fs_errors::INVALID_BADGE);
            return None;
        };
        match self.lend(open, file, offset, cookie)
        {
            Ok(page) =>
            {
                // A reply the client's `CSpace` cannot take leaves the
                // client's cap here, and the send deletes it; the loop then
                // gives the page back.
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

    /// [`Self::read_memory`]'s steps for the page of `file` at `offset`: the
    /// page lent, held on `open` under `cookie`, or `None` at or past the
    /// file's end; the code to answer otherwise, nothing kept.
    fn lend(
        &self,
        open: OpenRef,
        file: NodeRef,
        offset: u64,
        cookie: u64,
    ) -> Result<Option<Lent>, u64>
    {
        let size = self
            .trees()
            .apply(file.tree, |tree, src| tree.stat(src, file))?
            .size;
        if offset >= size
        {
            return Ok(None);
        }
        let at = offset % PAGE_SIZE;
        lend_page(open, TMPFS_TAG, cookie, &self.sessions, self, |page| {
            let held = self.trees().apply(file.tree, |tree, src| {
                tree.copy_page(src, file, offset, page)
            })?;
            let len = (held as u64).saturating_sub(at);
            Ok((len > 0).then_some(LentBytes { at, len }))
        })
    }
}
