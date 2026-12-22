// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/src/app_read.rs

//! `READ_APP_FILE`: the read of a file an app's seal names, for a sender
//! whose signature policy holds the app role
//! (services/procmgr/docs/ipc-interface.md § `READ_APP_FILE`).
//!
//! The request names the app by the pin of the root its seal chains to and
//! its seal hash, and passes the app's directory. procmgr finds the seal's
//! root in its seal cache under that pair and the usage the sender's anchors
//! give the pin's root, or reads the directory's `seal` once into frames on
//! the sender's account and verifies it there in the app role, against the
//! boot store and the sender's set, under each identifier its records name
//! (`process_table::app_read::seal_identifiers`); finds the file's line in
//! the root, or in the sub-listing that holds it, read once and checked
//! against its reference; and reads the file once into one run of frames on
//! the sender's account, checked against the line's length and SHA-512,
//! before it hands the run over read-only as `READ_VERIFIED` does.
//!
//! Every server the read calls is one the sender chose: the directory's and
//! each the walk reaches. Each call is bounded by what remains of the
//! request's deadline (`process_table::app_read::APP_REQUEST_DEADLINE_MS`),
//! and the read is admitted under procmgr's bound on the requests waiting on
//! servers their senders chose (`crate::client_wait`), so app reads never
//! hold every request worker.

use crate::client_wait::ClientWait;
use crate::process::CapGuard;
use crate::{ProcmgrCtx, image, release_caps};
use ipc::serve::Reply;
use ipc::{IpcMessage, procmgr_errors, procmgr_labels};
use namespace_protocol::client::PathWalk;
use namespace_protocol::{NodeKind, rights};
use objsig::app::listing::Location;
use objsig::app::{Digest, Listing, Seal, store};
use objsig::enrol::Pin;
use objsig::{AnchorSet, Scoped, Usage};
use process_table::app_read::{
    APP_REQUEST_DEADLINE_MS, Deadline, SEAL_OBJECT_MAX, is_line_file, is_seal_body,
    line_is_readable, listing_name, lookup_refusal, reads_apps, seal_hash_of, seal_identifiers,
    walk_step_refusal,
};
use std::sync::PoisonError;

/// The rights procmgr asks for on each node its walks reach: lookup on a
/// directory, read on a file. A server composes them with its own
/// (docs/namespace-model.md § Rights composition), so no walk takes more.
const WALK_RIGHTS: u64 = (rights::LOOKUP | rights::READ) as u64;

/// The file a line of a seal names: its length and SHA-512, copied out of
/// the root or the sub-listing that holds the line, and whether it is a
/// program, as an entry's executable must be.
pub struct FileLine
{
    pub length: u64,
    pub digest: Digest,
    pub program: bool,
}

/// Handle `READ_APP_FILE` (wire layout: [`procmgr_labels::READ_APP_FILE`]),
/// once procmgr's request gate admitted it: one cap, the app's directory,
/// which is deleted on every path but a `BUSY` refusal, which carries every
/// cap the request delivered back ([`ClientWait::admit`]).
pub fn handle_read_app_file(
    req: &IpcMessage,
    ipc_buf: *mut u64,
    ctx: &ProcmgrCtx,
    reply: &mut Reply,
)
{
    let caps = req.caps();
    let request = procmgr_labels::ReadAppFileRequest::decode(req)
        .filter(|request| objsig::app::ident::is_path(request.path));
    let Some(request) = request
    else
    {
        release_caps(caps);
        reply.set_status(procmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let (memmgr, reserve) = match crate::sender_account(req.badge, ctx, reads_apps)
    {
        Ok(account) => account,
        Err(code) =>
        {
            release_caps(caps);
            reply.set_status(code);
            return;
        }
    };
    // Admitted under the bound, or refused `BUSY` with every cap it
    // delivered, before procmgr releases any of them.
    let Some(wait) = ClientWait::admit(req, ctx, ipc_buf, reply)
    else
    {
        return;
    };
    let directory = CapGuard::new(caps.first().copied().unwrap_or(0));
    release_caps(caps.get(1..).unwrap_or(&[]));
    // The sender's anchor set, held for the read, beside the store.
    let hold = crate::trust::SetHold::of_process(ctx, req.badge, ipc_buf);
    let result = hold
        .as_ref()
        .map(crate::trust::SetHold::set)
        .transpose()
        .and_then(|scope| {
            let read = AppRead {
                ctx,
                directory: directory.cap(),
                account: image::Account {
                    memmgr: memmgr.cap(),
                    reserve,
                },
                ipc_buf,
                deadline: Deadline::after(crate::now_ns(), APP_REQUEST_DEADLINE_MS),
                scope,
            };
            read.read(&request.pin, &request.seal_hash, request.path)
        });
    drop(hold);
    // The servers the sender chose are done with: the reply waits on none.
    drop(wait);
    drop(directory);
    match result
    {
        Ok((length, digest, run)) =>
        {
            let answer = procmgr_labels::ReadVerifiedReply {
                body_len: length,
                region: run.region,
                pages: run.pages,
                digest,
                pin: request.pin,
            };
            crate::reply_verified_run(&answer, &run, memmgr.cap(), ctx, ipc_buf, reply);
        }
        Err(code) => reply.set_status(code),
    }
}

/// One app read: the app's directory, the account its copies are granted
/// on, the deadline of every call it makes, and the anchor set its seals
/// verify against beside procmgr's trust store.
pub struct AppRead<'c>
{
    pub ctx: &'c ProcmgrCtx,
    /// The app's directory, the sender's cap, which the read keeps.
    pub directory: u64,
    pub account: image::Account,
    pub ipc_buf: *mut u64,
    pub deadline: Deadline,
    /// The set of the process tree the read is made for
    /// (`crate::trust::SetHold`), its roots trusted for the app role beside
    /// the store (`objsig::Scoped`); `None` for the store alone.
    pub scope: Option<AnchorSet<'c>>,
}

impl AppRead<'_>
{
    /// Read the file at `path` of the app whose seal chains to the root
    /// `pin` names and has the hash `seal_hash`: its length, its SHA-512 and
    /// its run, read-only.
    fn read(
        &self,
        pin: &Pin,
        seal_hash: &Digest,
        path: &[u8],
    ) -> Result<(u64, Digest, image::ReadOnlyRun), u64>
    {
        let root = self.seal_root(pin, seal_hash)?;
        // The root verified, here or when it was cached.
        let seal = Seal::parse(&root).map_err(|_| procmgr_errors::SIGNATURE_REFUSED)?;
        let line = self.line(&seal, path)?;
        drop(root);
        // A line of no bytes has no frame to hand over, and one past the
        // bound is not read: both are refused before the file is walked.
        if !line_is_readable(line.length, procmgr_labels::READ_VERIFIED_IMAGE_MAX)
        {
            return Err(procmgr_errors::INVALID_ARGUMENT);
        }
        let buffer = self.read_named(path, line.length, image::Shape::Contiguous)?;
        if !is_line_file(buffer.bytes(), line.length, &line.digest)
        {
            return Err(procmgr_errors::FILE_MISMATCH);
        }
        let run = buffer.into_read_only()?;
        Ok((line.length, line.digest, run))
    }

    /// The verified root of the seal (`pin`, `seal_hash`) names: the seal
    /// cache's copy, or the directory's `seal` read, checked against the
    /// hash, verified under each identifier its records name, and kept in
    /// the cache.
    fn seal_root(&self, pin: &Pin, seal_hash: &Digest) -> Result<Vec<u8>, u64>
    {
        if let Some(root) = self.cached(pin, seal_hash, None)?
        {
            return Ok(root);
        }
        let buffer = self.read_seal()?;
        let object = buffer.bytes();
        let signed = objsig::split(object).map_err(|_| procmgr_errors::SIGNATURE_REFUSED)?;
        // The hash is checked before a record is: it reads no byte as a seal.
        if !is_seal_body(signed.body(), seal_hash)
        {
            return Err(procmgr_errors::SEAL_MISMATCH);
        }
        let root = seal_identifiers(&signed, seal_hash)
            .iter()
            .find_map(|identifier| self.verify(object, pin, identifier))
            .ok_or(procmgr_errors::SIGNATURE_REFUSED)?;
        self.keep(pin, seal_hash, root)
    }

    /// The verified root of the seal of `identifier` that (`pin`,
    /// `seal_hash`) names: the seal cache's copy when its root names
    /// `identifier`, or the directory's `seal` read, checked against the
    /// hash, verified under `identifier` alone, and kept in the cache.
    ///
    /// # Errors
    ///
    /// `SEAL_MISMATCH` when the seal's body is not the hash's;
    /// `SIGNATURE_REFUSED` when it does not verify under `identifier` and
    /// `pin`, or the cached root names another identifier; the read's codes.
    pub fn named_seal(
        &self,
        pin: &Pin,
        seal_hash: &Digest,
        identifier: &[u8],
    ) -> Result<Vec<u8>, u64>
    {
        if let Some(root) = self.cached(pin, seal_hash, Some(identifier))?
        {
            return Ok(root);
        }
        let buffer = self.read_seal()?;
        let object = buffer.bytes();
        let signed = objsig::split(object).map_err(|_| procmgr_errors::SIGNATURE_REFUSED)?;
        if !is_seal_body(signed.body(), seal_hash)
        {
            return Err(procmgr_errors::SEAL_MISMATCH);
        }
        let root = self
            .verify(object, pin, identifier)
            .ok_or(procmgr_errors::SIGNATURE_REFUSED)?;
        self.keep(pin, seal_hash, root)
    }

    /// The verified root of the directory's seal of `identifier` under the
    /// root `pin` names, and its seal hash, which the caller does not know
    /// beforehand: the seal is read, its hash taken, and the root is the seal
    /// cache's copy under that hash when it names `identifier`, or the seal
    /// verified under `identifier` alone and kept in the cache.
    ///
    /// # Errors
    ///
    /// `SIGNATURE_REFUSED` when the seal does not verify under
    /// `identifier` and `pin`; the read's codes.
    pub fn found_seal(&self, pin: &Pin, identifier: &[u8]) -> Result<(Vec<u8>, Digest), u64>
    {
        let buffer = self.read_seal()?;
        let object = buffer.bytes();
        let signed = objsig::split(object).map_err(|_| procmgr_errors::SIGNATURE_REFUSED)?;
        let seal_hash = seal_hash_of(signed.body());
        if let Some(root) = self.cached(pin, &seal_hash, Some(identifier))?
        {
            return Ok((root, seal_hash));
        }
        let root = self
            .verify(object, pin, identifier)
            .ok_or(procmgr_errors::SIGNATURE_REFUSED)?;
        Ok((self.keep(pin, &seal_hash, root)?, seal_hash))
    }

    /// A copy of the root the seal cache holds under (`seal_hash`, `pin`)
    /// and the usage the read's anchors give the root `pin` pins
    /// (`objsig::root_usage`), or `None` when it holds none or the anchors
    /// hold no such root. With `identifier`, a cached root that names
    /// another identifier is refused: it verified under that one.
    ///
    /// # Errors
    ///
    /// `OUT_OF_MEMORY` when the heap cannot hold the copy;
    /// `SIGNATURE_REFUSED` for a cached root of another identifier.
    fn cached(
        &self,
        pin: &Pin,
        seal_hash: &Digest,
        identifier: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>, u64>
    {
        let usage = match self.scope
        {
            Some(set) => objsig::root_usage(
                &Scoped {
                    store: self.ctx.trust_store,
                    set,
                },
                pin,
            ),
            None => objsig::root_usage(&self.ctx.trust_store, pin),
        };
        let Some(usage) = usage
        else
        {
            return Ok(None);
        };
        let root = {
            let mut cache = self
                .ctx
                .seal_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            cache.get(seal_hash, pin, usage).map(owned).transpose()?
        };
        match (root, identifier)
        {
            (Some(root), Some(identifier)) =>
            {
                // The root verified when it was cached.
                let names = Seal::parse(&root).is_ok_and(|seal| seal.identifier == identifier);
                if names
                {
                    Ok(Some(root))
                }
                else
                {
                    Err(procmgr_errors::SIGNATURE_REFUSED)
                }
            }
            (root, _) => Ok(root),
        }
    }

    /// Keep the `root` verified under the root `pin` pins of usage `usage`
    /// in the seal cache under (`seal_hash`, `pin`, `usage`), and return a
    /// copy of it.
    ///
    /// # Errors
    ///
    /// `OUT_OF_MEMORY` when the heap cannot hold the copy.
    fn keep(
        &self,
        pin: &Pin,
        seal_hash: &Digest,
        (root, usage): (&[u8], Usage),
    ) -> Result<Vec<u8>, u64>
    {
        self.ctx
            .seal_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(seal_hash, pin, usage, root);
        owned(root)
    }

    /// Read the directory's `seal` once, bounded by
    /// `SEAL_OBJECT_MAX`.
    ///
    /// # Errors
    ///
    /// `SIGNATURE_REFUSED` for a seal of no bytes or past the bound; the
    /// lookup's and the read's codes.
    fn read_seal(&self) -> Result<image::ImageBuffer, u64>
    {
        let (node, size) = self.lookup(store::SEAL.as_bytes())?;
        if size == 0 || size > SEAL_OBJECT_MAX
        {
            let _ = syscall::cap_delete(node);
            return Err(procmgr_errors::SIGNATURE_REFUSED);
        }
        self.read_node(node, size, image::Shape::BestEffort)
    }

    /// The root of the seal `object` when it verifies in the app role
    /// under `identifier` and the root `pin` names
    /// (`objsig::app::verify_seal`), against the store and the read's set
    /// ([`Self::scope`]), with the usage the root had. The certificate cache
    /// is copied out and back as [`image::verify`] does. A refusal is logged.
    fn verify<'o>(
        &self,
        object: &'o [u8],
        pin: &Pin,
        identifier: &[u8],
    ) -> Option<(&'o [u8], Usage)>
    {
        let mut cache = *self
            .ctx
            .cert_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let arch = crate::arch::current::SIGNED_ARCH;
        let admitted = match self.scope
        {
            Some(set) =>
            {
                let scoped = Scoped {
                    store: self.ctx.trust_store,
                    set,
                };
                objsig::app::verify_seal(object, &scoped, pin, identifier, arch, &mut cache)
                    .map(|admitted| (admitted.verified.body, admitted.verified.anchor.usage))
            }
            None => objsig::app::verify_seal(
                object,
                &self.ctx.trust_store,
                pin,
                identifier,
                arch,
                &mut cache,
            )
            .map(|admitted| (admitted.verified.body, admitted.verified.anchor.usage)),
        };
        *self
            .ctx
            .cert_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = cache;
        match admitted
        {
            Ok(admitted) => Some(admitted),
            Err(refusal) =>
            {
                std::os::seraph::log!(
                    warn: "seal verification refused: {}: {:?}",
                    identifier.escape_ascii(),
                    refusal
                );
                None
            }
        }
    }

    /// The line of `seal` for `path`: in its root, or in the sub-listing
    /// whose range holds it, read from the directory and checked against
    /// the root's reference.
    pub fn line(&self, seal: &Seal<'_>, path: &[u8]) -> Result<FileLine, u64>
    {
        let (index, reference) = match seal.locate(path)
        {
            Location::Item(line) => return Ok(file_line(line)),
            Location::Listing { index, reference } => (index, reference),
            Location::Absent => return Err(procmgr_errors::NOT_IN_SEAL),
        };
        let name = listing_name(index).ok_or(procmgr_errors::FILE_MISMATCH)?;
        let buffer = self.read_named(
            name.as_bytes(),
            u64::from(reference.len),
            image::Shape::BestEffort,
        )?;
        let listing = Listing::open(buffer.bytes(), &seal.contents, index)
            .map_err(|_| procmgr_errors::FILE_MISMATCH)?;
        listing
            .get(path)
            .map(file_line)
            .ok_or(procmgr_errors::NOT_IN_SEAL)
    }

    /// Read the file at `path` of the directory, whatever its size, up to
    /// `max` bytes, by the size its lookup reports.
    ///
    /// # Errors
    ///
    /// `INVALID_ARGUMENT` for a file of no bytes or past `max`; else
    /// [`Self::lookup`]'s or [`Self::read_node`]'s.
    pub fn read_sized(
        &self,
        path: &[u8],
        max: u64,
        shape: image::Shape,
    ) -> Result<image::ImageBuffer, u64>
    {
        let (node, size) = self.lookup(path)?;
        if size == 0 || size > max
        {
            let _ = syscall::cap_delete(node);
            return Err(procmgr_errors::INVALID_ARGUMENT);
        }
        self.read_node(node, size, shape)
    }

    /// Read the file at `path` of the directory, which must be `length`
    /// bytes long by the size its lookup reports.
    ///
    /// # Errors
    ///
    /// `FILE_MISMATCH` when the directory holds no file at `path` or its
    /// size is not `length`; else [`Self::lookup`]'s or [`Self::read_node`]'s.
    pub fn read_named(
        &self,
        path: &[u8],
        length: u64,
        shape: image::Shape,
    ) -> Result<image::ImageBuffer, u64>
    {
        let node = self.sized_node(path, length)?;
        self.read_node(node.disarm(), length, shape)
    }

    /// The node cap of the file at `path` of the directory, which must be
    /// `length` bytes long by the size its lookup reports. The file is
    /// neither opened nor read.
    ///
    /// # Errors
    ///
    /// `FILE_MISMATCH` when the directory holds no file at `path` or its
    /// size is not `length`; else [`Self::lookup`]'s.
    pub fn sized_node(&self, path: &[u8], length: u64) -> Result<CapGuard, u64>
    {
        let (node, size) = self.lookup(path)?;
        let node = CapGuard::new(node);
        if size != length
        {
            return Err(procmgr_errors::FILE_MISMATCH);
        }
        Ok(node)
    }

    /// Read the `len`-byte file `node` names, as [`Self::sized_node`] gave
    /// it, into frames on the sender's account.
    ///
    /// # Errors
    ///
    /// [`Self::read_node`]'s.
    pub fn read_sized_node(
        &self,
        node: CapGuard,
        len: u64,
        shape: image::Shape,
    ) -> Result<image::ImageBuffer, u64>
    {
        self.read_node(node.disarm(), len, shape)
    }

    /// Read the `len`-byte file the node cap `node` names, which the read
    /// takes, into frames on the sender's account (`image::read_file`).
    fn read_node(&self, node: u64, len: u64, shape: image::Shape)
    -> Result<image::ImageBuffer, u64>
    {
        image::read_file(
            self.ctx.self_aspace,
            node,
            len,
            self.account,
            self.ipc_buf,
            shape,
            self.deadline,
        )
    }

    /// Walk `path` from the app's directory (`NS_LOOKUP`, as many
    /// components a request as fit): the node cap of the file it names and
    /// the size its last reply reports. Every cap a reply carries past the
    /// node's is deleted, and each node cap once the walk is past it.
    ///
    /// # Errors
    ///
    /// `FILE_MISMATCH` when a server answers that a component is absent,
    /// a component with others after it is not a directory, or the path
    /// names no file; `IO_ERROR` when a call fails, goes
    /// unanswered within the deadline, or is refused otherwise, or a reply
    /// is malformed.
    fn lookup(&self, path: &[u8]) -> Result<(u64, u64), u64>
    {
        let mut walk = PathWalk::new(path);
        let mut current = CapGuard::new(0);
        let mut kind = NodeKind::Dir as u64;
        let mut size = 0;
        while let Some(request) = walk.request()
        {
            let msg = IpcMessage::builder(request.label())
                .word(0, WALK_RIGHTS)
                .bytes(1, request.path())
                .build();
            let target = if current.cap() == 0
            {
                self.directory
            }
            else
            {
                current.cap()
            };
            // SAFETY: `ipc_buf` is this worker's registered IPC buffer.
            let reply = unsafe { image::client_call(target, &msg, self.ipc_buf, self.deadline) }
                .map_err(|_| procmgr_errors::IO_ERROR)?;
            // The server is the sender's choice: every cap past the node's
            // is deleted, and every cap of a refusal.
            if reply.label != 0
            {
                release_caps(reply.caps());
                return Err(lookup_refusal(reply.label));
            }
            let (&node, surplus) = reply.caps().split_first().ok_or(procmgr_errors::IO_ERROR)?;
            release_caps(surplus);
            // The node the walk is past is deleted as its guard drops.
            current = CapGuard::new(node);
            kind = reply.word(0);
            size = reply.word(1);
            walk.advance(&request, reply.word(2), kind)
                .map_err(walk_step_refusal)?;
        }
        if current.cap() == 0 || kind != NodeKind::File as u64
        {
            return Err(procmgr_errors::FILE_MISMATCH);
        }
        Ok((current.disarm(), size))
    }
}

/// The length and SHA-512 of `line`.
fn file_line(line: objsig::app::Line<'_>) -> FileLine
{
    FileLine {
        length: line.length,
        digest: *line.digest,
        program: line.executable().is_ok(),
    }
}

/// A copy of `root` on procmgr's heap.
///
/// # Errors
///
/// `OUT_OF_MEMORY` when the heap cannot hold it.
fn owned(root: &[u8]) -> Result<Vec<u8>, u64>
{
    let mut copy = Vec::new();
    copy.try_reserve_exact(root.len())
        .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
    copy.extend_from_slice(root);
    Ok(copy)
}
