// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/src/tmpfs/files.rs

//! The file labels of the tmpfs backend: `FS_READ`, `FS_WRITE`,
//! `FS_WRITE_MEMORY` and `FS_TRUNCATE` on a node cap or an open cap, and
//! `FS_READ_MEMORY` on an open cap, which hands the client a held copy of the
//! file's page (services/fs/docs/fs-driver-protocol.md).

use fs_session::charged::Grant;
use fs_session::pool::HeldPage;
use fs_session::request::fund_held_page;
use ipc::IpcMessage;
use ipc::gate::Admitted;
use ipc::serve::Reply;
use namespace_protocol::OpenRef;
use namespace_protocol::driver::{self, DriverOp};
use syscall_abi::{PAGE_SIZE, RIGHTS_MEM_MAP};

use super::backend::node_ref;
use super::{Request, Tmpfs, Undo};

/// Copies of file pages one open holds at most: a reader's window of pages
/// mapped at once.
const HOLDS_PER_OPEN: usize = 16;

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
    /// in word 0 and the bytes after it.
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
            Err(code) => reply.set_status(code),
        }
    }

    /// `FS_WRITE`: the payload at the offset; the bytes written in word 0.
    pub(super) fn write(&self, request: &Request<'_, '_>, reply: &mut Reply)
    {
        let (offset, bytes) = match driver::decode_write(request.admitted)
        {
            Ok(write) => write,
            Err(code) =>
            {
                reply.set_status(code);
                return;
            }
        };
        match self.write_bytes(request, offset, bytes)
        {
            Ok(()) => reply.set(
                IpcMessage::builder(ipc::fs_errors::SUCCESS)
                    .word(0, bytes.len() as u64)
                    .build(),
            ),
            Err(code) => reply.set_status(code),
        }
    }

    /// Write `bytes` at `offset` into the file `request` names: the
    /// `fs_errors` code of a refusal.
    fn write_bytes(&self, request: &Request<'_, '_>, offset: u64, bytes: &[u8]) -> Result<(), u64>
    {
        let file = node_ref(request.node).ok_or(ipc::fs_errors::INVALID_BADGE)?;
        self.trees()
            .apply(file.tree, |tree, src| tree.write(src, file, offset, bytes))
    }

    /// `FS_WRITE_MEMORY`: the run of the source page the request's cap names
    /// at the offset, read once into viewd's heap before any of it is written
    /// (docs/coding-standards.md § Peer-Writable Memory); the bytes
    /// written in word 0. The source page goes back in every reply.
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
            self.write_bytes(request, run.offset, &bytes)?;
            Ok(run.count)
        });
        let mut builder = match written
        {
            Ok(count) => IpcMessage::builder(ipc::fs_errors::SUCCESS).word(0, count as u64),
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

    /// `FS_READ_MEMORY` on `open`: a copy of the page of the file that holds
    /// the offset, held on the open under the request's cookie until it is
    /// released; the bytes of the file it holds from the offset in word 0,
    /// the cookie in word 1, the offset's place in the page in word 2, and a
    /// map-only cap on the copy. At or past the file's end, no cap and no
    /// byte. What to undo when the reply is not delivered.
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
        // The record of the held page takes a slot, and the session maybe a
        // page: both before the copy is made.
        if !super::pages::hold_headroom()
        {
            reply.set_status(ipc::fs_errors::TOO_MANY_OPEN);
            return None;
        }
        if let Err(code) = fund_held_page(open, &self.sessions)
        {
            reply.set_status(code);
            return None;
        }
        let Some(file) = node_ref(request.node)
        else
        {
            reply.set_status(ipc::fs_errors::INVALID_BADGE);
            return None;
        };
        // The sessions stay locked from the copy's make to its record, so
        // the end of a job's tree, which closes its opens with the sessions
        // locked, never finds a copy out that no open records.
        let mut sessions = self.sessions();
        let copied = self
            .trees()
            .apply(file.tree, |tree, src| tree.hold_copy(src, file, offset));
        let (hold, page, valid) = match copied
        {
            Ok(Some(held)) => held,
            Ok(None) =>
            {
                reply.set(
                    IpcMessage::builder(ipc::fs_errors::SUCCESS)
                        .word(0, 0)
                        .word(1, cookie)
                        .build(),
                );
                return None;
            }
            Err(code) =>
            {
                reply.set_status(code);
                return None;
            }
        };
        let in_page = offset % PAGE_SIZE;
        let bytes_valid = (valid as u64).saturating_sub(in_page);
        let grant = Grant::from_words(page.words);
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
            self.trees().release_hold(hold.pack());
            reply.set_status(ipc::fs_errors::TOO_MANY_OPEN);
            return None;
        };
        let entry = HeldPage {
            cookie,
            backing: hold.pack(),
            ancestor_cap: ancestor,
            eviction_queued: false,
        };
        let state = sessions.state(open).unwrap_or_default();
        if !sessions.track(open, entry, HOLDS_PER_OPEN, state)
        {
            let _ = syscall::cap_delete(child);
            let _ = syscall::cap_delete(ancestor);
            self.trees().release_hold(hold.pack());
            reply.set_status(ipc::fs_errors::TOO_MANY_OPEN);
            return None;
        }
        drop(sessions);
        let answer = IpcMessage::builder(ipc::fs_errors::SUCCESS)
            .word(0, bytes_valid)
            .word(1, cookie)
            .word(2, in_page)
            .cap(child)
            .build();
        // A reply the client's `CSpace` cannot take leaves the child here, and
        // the send deletes it; the loop then gives the copy back.
        reply.set_or_delete_caps(answer);
        Some(Undo::Page { open, cookie })
    }
}
