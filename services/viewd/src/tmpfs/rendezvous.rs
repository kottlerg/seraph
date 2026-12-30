// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/src/tmpfs/rendezvous.rs

//! The labels of the tmpfs backend that make and reach its rendezvous
//! nodes, sockets and FIFOs: `FS_BIND`, `FS_CONNECT`, `FS_MKFIFO`,
//! `FS_OPEN_FIFO_READ` and `FS_OPEN_FIFO_WRITE`
//! (services/fs/docs/fs-driver-protocol.md, services/viewd/docs/tmpfs.md
//! § Sockets and FIFOs).
//!
//! A socket is an endpoint viewd retypes from a page charged to the tree's
//! node: its binder holds the only receive cap, so its callers get
//! `NoReceiver` once the binder is gone, and each connect hands out a send
//! cap badged with a connection number the socket never repeats. A FIFO is
//! one pipe, shmem's SPSC ring on a page charged to the tree's node and two
//! notifications, data and space, retyped from a second page: each open hands
//! out the ring page and the notification its end waits on and the one it
//! rings. A pipe an end has closed is spent, and the next open
//! makes the FIFO a new pipe first. Removing either node revokes every cap
//! handed out on its objects, with one call in the request and the rest by the
//! process's reaper (`fs_session::ends`), so a removed name reaches nobody new
//! and an old cap goes as its turn comes. The objects
//! are created beneath viewd's copy of the tmpfs endpoint
//! ([`super::pages::Pages`]), so the session's end, which revokes sessiond's
//! original of that endpoint, ends them and those caps too.
//!
//! Every cap handed out on an object is derived with the trees locked, in the
//! step that reads the object from its record: the end of a job's tree, on
//! another thread, then either revokes that cap or has ended the object
//! before.

use fs_session::charged::Grant;
use ipc::IpcMessage;
use ipc::serve::Reply;
use namespace_protocol::driver::{self, DriverOp};
use shmem::SpscHeader;
use viewd_tmpfs::{Error, Kind, OBJECT_WORDS, Object};

use super::backend::{node_kind, node_ref};
use super::entries::entry_rights;
use super::files::reply_keeping_none;
use super::{Request, Tmpfs, Undo};

/// The bytes of a FIFO's ring: the largest power of two its page holds
/// after the ring's header.
pub(crate) const RING_CAPACITY: u32 = 2048;

const _: () = assert!(
    SpscHeader::SIZE + RING_CAPACITY as usize <= 4096
        && SpscHeader::SIZE + 2 * (RING_CAPACITY as usize) > 4096
);

/// A socket's object, as its record keeps it.
#[derive(Clone, Copy)]
pub(crate) struct SocketObject
{
    /// The region id of the page the endpoint is retyped from.
    pub(crate) region: u64,
    /// The socket's own cap on the tmpfs endpoint: every cap on the socket's
    /// endpoint is beneath it, the binder's included, so its revoke ends them.
    pub(crate) anchor: u64,
    /// viewd's cap on the endpoint, `SEND` and `GRANT`: the root of every
    /// connection's.
    pub(crate) send: u64,
    /// The badge of the last connection handed out; `0` before the first.
    pub(crate) connections: u64,
    /// The one cap on the endpoint with the Receive right, until the bind that
    /// made the socket takes it for the binder; `0` from then on.
    pub(crate) receive: u64,
}

impl SocketObject
{
    /// The record's words of the socket.
    pub(crate) const fn object(self) -> Object
    {
        let mut words = [0; OBJECT_WORDS];
        words[0] = self.region;
        words[1] = self.anchor;
        words[2] = self.send;
        words[3] = self.connections;
        words[4] = self.receive;
        Object { words }
    }

    /// The socket a record's words keep.
    pub(crate) const fn of(object: Object) -> Self
    {
        let w = object.words;
        Self {
            region: w[0],
            anchor: w[1],
            send: w[2],
            connections: w[3],
            receive: w[4],
        }
    }
}

/// A FIFO's object, as its record keeps it.
#[derive(Clone, Copy)]
pub(crate) struct FifoObject
{
    /// The region id of the page the notifications are retyped from.
    pub(crate) region: u64,
    /// The FIFO's own cap on the tmpfs endpoint: both notifications and every
    /// cap handed out on them are beneath it, so its revoke ends them.
    pub(crate) anchor: u64,
    /// The notification a reader waits on and a writer rings: bytes came.
    pub(crate) data: u64,
    /// The notification a writer waits on and a reader rings: room came.
    pub(crate) space: u64,
    /// The ring page: the ring's header, then [`RING_CAPACITY`] bytes.
    pub(crate) ring: Grant,
    /// The page of viewd's tree window the ring page is mapped at.
    pub(crate) ring_no: u32,
}

impl FifoObject
{
    /// The record's words of the FIFO.
    pub(crate) const fn object(self) -> Object
    {
        let [ring_cap, ring_region] = self.ring.words();
        Object {
            words: [
                self.region,
                self.anchor,
                self.data,
                self.space,
                ring_cap,
                ring_region,
                self.ring_no as u64,
            ],
        }
    }

    /// The FIFO a record's words keep.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "word 6 holds a window page number, which object() wrote from a u32"
    )]
    pub(crate) const fn of(object: Object) -> Self
    {
        let w = object.words;
        Self {
            region: w[0],
            anchor: w[1],
            data: w[2],
            space: w[3],
            ring: Grant::from_words([w[4], w[5]]),
            ring_no: w[6] as u32,
        }
    }

    /// The caps an open of `end` hands out: the ring page, the notification
    /// the end waits on and the one it rings; `None`, none made, when one
    /// cannot be.
    fn end_caps(&self, end: FifoEnd) -> Option<[u64; 3]>
    {
        let (waits, rings) = match end
        {
            FifoEnd::Read => (self.data, self.space),
            FifoEnd::Write => (self.space, self.data),
        };
        let ring = syscall::cap_derive(self.ring.cap, syscall_abi::RIGHTS_MEM_MAP_RW).ok();
        let wait = syscall::cap_derive(waits, syscall_abi::RIGHTS_NTF_WAIT).ok();
        let notify = syscall::cap_derive(rings, syscall_abi::RIGHTS_NTF_NOTIFY).ok();
        if let (Some(ring), Some(wait), Some(notify)) = (ring, wait, notify)
        {
            return Some([ring, wait, notify]);
        }
        delete_made(&[ring, wait, notify]);
        None
    }
}

/// The end of a FIFO an open asks for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FifoEnd
{
    Read,
    Write,
}

/// Delete each cap of `caps` that was made.
fn delete_made(caps: &[Option<u64>])
{
    for cap in caps.iter().flatten()
    {
        let _ = syscall::cap_delete(*cap);
    }
}

impl Tmpfs
{
    /// Answer a request of the rendezvous labels by its operation: what to
    /// undo when the reply is not delivered.
    pub(super) fn rendezvous(&self, request: &Request<'_, '_>, reply: &mut Reply) -> Option<Undo>
    {
        match request.admitted.op()
        {
            DriverOp::Bind => return self.bind(request, reply),
            DriverOp::Connect => self.connect(request, reply),
            DriverOp::Mkfifo => self.mkfifo(request, reply),
            DriverOp::OpenFifoRead => self.open_fifo(request, FifoEnd::Read, reply),
            DriverOp::OpenFifoWrite => self.open_fifo(request, FifoEnd::Write, reply),
            // `Tmpfs::dispatch` sends no other operation here.
            DriverOp::Node(_)
            | DriverOp::Session
            | DriverOp::Open
            | DriverOp::Create
            | DriverOp::Mkdir
            | DriverOp::Remove
            | DriverOp::Rename
            | DriverOp::Read
            | DriverOp::Write
            | DriverOp::WriteMemory
            | DriverOp::Truncate
            | DriverOp::ReadMemory
            | DriverOp::ReleaseMemory
            | DriverOp::Close
            | DriverOp::Mount
            | DriverOp::Unmount
            | DriverOp::Endpoint(_) =>
            {
                reply_keeping_none(request.admitted, ipc::fs_errors::UNKNOWN_OPCODE, reply);
            }
        }
        None
    }

    /// `FS_BIND`: a new socket in the directory, its node cap and the one
    /// receive cap on its endpoint in the reply. A node cap that cannot be
    /// made removes the socket again and answers `IO_ERROR`; so is the socket
    /// removed when the reply is not delivered, since no other receive cap can
    /// be made.
    fn bind(&self, request: &Request<'_, '_>, reply: &mut Reply) -> Option<Undo>
    {
        let name = match driver::decode_named(request.admitted)
        {
            Ok((name, _)) => name,
            Err(code) =>
            {
                reply.set_status(code);
                return None;
            }
        };
        let Some(dir) = node_ref(request.node)
        else
        {
            reply.set_status(ipc::fs_errors::INVALID_BADGE);
            return None;
        };
        let made = entry_rights(request, Kind::Socket).and_then(|rights| {
            self.trees().apply(dir.tree, |tree, src| {
                let node = tree.create(src, dir, name, Kind::Socket)?;
                let (_, object) = tree.object(src, node)?;
                let mut socket = SocketObject::of(object);
                let receive = std::mem::take(&mut socket.receive);
                tree.set_object(src, node, socket.object())?;
                if let Some(cap) = self.mint(node, rights)
                {
                    return Ok(Some((node, cap, receive)));
                }
                // Removing the socket revokes its receive cap too.
                tree.remove(src, dir, name).map(|_| None)
            })
        });
        match made
        {
            Ok(Some((node, cap, receive))) =>
            {
                reply.set_or_delete_caps(
                    IpcMessage::builder(ipc::fs_errors::SUCCESS)
                        .word(0, node_kind(Kind::Socket) as u64)
                        .cap(cap)
                        .cap(receive)
                        .build(),
                );
                Some(Undo::Socket { dir, node })
            }
            Ok(None) =>
            {
                reply.set_status(ipc::fs_errors::IO_ERROR);
                None
            }
            Err(code) =>
            {
                reply.set_status(code);
                None
            }
        }
    }

    /// `FS_CONNECT` on a socket's node cap: a send cap on its endpoint,
    /// badged with the socket's next connection number, in the reply.
    fn connect(&self, request: &Request<'_, '_>, reply: &mut Reply)
    {
        let Some(node) = node_ref(request.node)
        else
        {
            reply_keeping_none(request.admitted, ipc::fs_errors::INVALID_BADGE, reply);
            return;
        };
        let derived = self.trees().apply(node.tree, |tree, src| {
            let (kind, object) = tree.object(src, node)?;
            if kind != Kind::Socket
            {
                return Err(Error::WrongKind);
            }
            let mut socket = SocketObject::of(object);
            // A number is used once, whether or not its cap is made.
            socket.connections = socket.connections.checked_add(1).ok_or(Error::NoSpace)?;
            tree.set_object(src, node, socket.object())?;
            Ok(syscall::cap_derive_badge(
                socket.send,
                syscall_abi::RIGHTS_EP_SEND_GRANT,
                socket.connections,
            ))
        });
        match derived
        {
            Ok(Ok(send)) => reply.set_or_delete_caps(
                IpcMessage::builder(ipc::fs_errors::SUCCESS)
                    .cap(send)
                    .build(),
            ),
            Ok(Err(_)) => reply.set_status(ipc::fs_errors::IO_ERROR),
            Err(code) => reply_keeping_none(request.admitted, code, reply),
        }
    }

    /// `FS_MKFIFO`: a new FIFO in the directory, its node cap in the reply.
    fn mkfifo(&self, request: &Request<'_, '_>, reply: &mut Reply)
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
        self.make_entry(request, name, Kind::Fifo, reply);
    }

    /// `FS_OPEN_FIFO_READ` (`end` [`FifoEnd::Read`]) or `FS_OPEN_FIFO_WRITE` on a
    /// FIFO's node cap: the ring's capacity in word 0, and the ring page, the
    /// notification the end waits on and the one it rings in the reply. A
    /// spent pipe, which an end has closed, is renewed first.
    fn open_fifo(&self, request: &Request<'_, '_>, end: FifoEnd, reply: &mut Reply)
    {
        let Some(node) = node_ref(request.node)
        else
        {
            reply_keeping_none(request.admitted, ipc::fs_errors::INVALID_BADGE, reply);
            return;
        };
        let opened = self.trees().apply(node.tree, |tree, src| {
            let (kind, object) = tree.object(src, node)?;
            if kind != Kind::Fifo
            {
                return Err(Error::WrongKind);
            }
            let mut fifo = FifoObject::of(object);
            if src.ring_closed(&fifo)
            {
                fifo = tree.renew(src, node).map(FifoObject::of)?;
            }
            Ok(fifo.end_caps(end))
        });
        match opened
        {
            Ok(Some([ring, wait, notify])) => reply.set_or_delete_caps(
                IpcMessage::builder(ipc::fs_errors::SUCCESS)
                    .word(0, u64::from(RING_CAPACITY))
                    .cap(ring)
                    .cap(wait)
                    .cap(notify)
                    .build(),
            ),
            Ok(None) => reply.set_status(ipc::fs_errors::IO_ERROR),
            Err(code) => reply_keeping_none(request.admitted, code, reply),
        }
    }
}
