// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/src/fallthrough.rs

//! The requests on vfsd's tree that the root filesystem answers.
//!
//! A walk whose first name no visible child of its node may have, and a
//! listing past the node's visible children, go on in the root filesystem's
//! directory at the node's path. [`serve`] decides which requests those are;
//! what their answer is, given the calls, is the host-tested
//! `root_backend::fallthrough`, and [`Reach`] makes the calls.
//!
//! The tree's lock is held only to decide, and let go before any call: the
//! node's path is copied out in that hold. An install, an unmount or the
//! node's own eviction during the calls so changes neither what they name nor
//! how long the lock is held, and the request is answered as it stood when it
//! was decided. The one cap taken along is the root mount's, which is never
//! removed.

use ipc::IpcMessage;
use ipc::fs_labels::END_OF_DIR;
use ipc::serve::Reply;
use ipc::vfsd_labels::SessionId;
use namespace_protocol::{NodeId, NodeOp, NodeRequest, NsError, validate_name};
use root_backend::Fallthrough;
use root_backend::fallthrough::{self, RootFs};

use crate::VfsdRuntime;
use crate::deadline::Deadline;

/// Answer `request`, on a node of the tree, from the root filesystem when it
/// falls through, all its calls by `deadline`; `true` when `reply` is set.
/// `false` leaves it to the tree, which then answers with what it holds: no
/// name that falls through reaches it.
///
/// A walk is relayed whole: every component of its path lies under the first,
/// in the root filesystem, which walks as many of them as it owns in the one
/// call (`shared/namespace-protocol/README.md` § `NS_LOOKUP`), and the
/// consumed count or the failing component's index of its reply counts the
/// components of that same path. The tree's own walk does not go past a node
/// from which names fall through (`VfsdRootBackend::continues_walk`), so a path
/// whose later component falls through comes here in a request of its own.
///
/// A walk on a session's endpoint (`session`) goes on the session's own
/// endpoint to the root filesystem's driver, so the cap it is answered with is
/// the session's and dies at its end. A listing carries no cap, so vfsd's root
/// cap serves it for every caller.
///
/// A listing assumes that the root filesystem hides no entry by rights
/// (`docs/namespace-model.md` § Per-Entry Visibility): it is read at vfsd's
/// rights, and the caller's `READDIR` right was checked by the request gate. A
/// root filesystem that did hide entries would need the listing bounded by the
/// caller's rights, as a walk is.
pub(crate) fn serve(
    rt: &'static VfsdRuntime,
    session: Option<SessionId>,
    request: &NodeRequest<'_>,
    deadline: &Deadline<'_>,
    ipc_buf: *mut u64,
    reply: &mut Reply,
) -> bool
{
    let reach = |session, root| Reach {
        rt,
        session,
        node: request.node(),
        root,
        deadline,
        ipc_buf,
    };
    match request.op()
    {
        NodeOp::Lookup | NodeOp::Forward => walk(rt, request, |root| reach(session, root), reply),
        NodeOp::Readdir => listing(rt, request, |root| reach(None, root), reply),
        NodeOp::Stat => false,
    }
}

/// [`serve`] the walk `request` asks for, when its first name falls through.
///
/// It is relayed as an `NS_FORWARD` bounded by the caller's rights
/// ([`NodeRequest::relay`]), so the root filesystem walks as the caller's own
/// cap would: vfsd's rights would widen the rights it mints and reveal the
/// entries the caller's hide (`shared/namespace-protocol/README.md`
/// § `NS_FORWARD`).
fn walk<'a>(
    rt: &VfsdRuntime,
    request: &NodeRequest<'_>,
    reach: impl FnOnce(u64) -> Reach<'a>,
    reply: &mut Reply,
) -> bool
{
    // What the dispatcher refuses, it refuses itself: a request that walks no
    // path, a first name the protocol does not allow, and a rights word with a
    // reserved bit.
    let Some(path) = request.walk()
    else
    {
        return false;
    };
    let first = path.split(|&b| b == b'/').next().unwrap_or(path);
    let relay = request.relay();
    let (Ok(()), Some(relay)) = (validate_name(first), &relay)
    else
    {
        return false;
    };

    let through = {
        let backend = rt.root_backend.lock();
        if backend.shadows(request.node(), first)
        {
            return false;
        }
        backend.falls_through(request.node())
    };
    let answer = match &through
    {
        Ok(Some(through)) => fallthrough::lookup(&mut reach(through.root), through, relay),
        Ok(None) => return false,
        Err(e) => Err(*e),
    };
    match answer
    {
        // The cap it carries, which the root filesystem minted for the caller,
        // leaves with the reply; a reply the caller cannot take deletes it.
        Ok(answer) => reply.set_or_delete_caps(answer),
        Err(e) => reply.set(fallthrough::failed_walk(e)),
    }
    true
}

/// [`serve`] an `NS_READDIR` past the visible children of its node, when the
/// node's names fall through. The children take the first indices, which the
/// tree answers.
fn listing<'a>(
    rt: &VfsdRuntime,
    request: &NodeRequest<'_>,
    reach: impl FnOnce(u64) -> Reach<'a>,
    reply: &mut Reply,
) -> bool
{
    let (past, through) = {
        let backend = rt.root_backend.lock();
        let Some(children) = backend.local_child_count(request.node())
        else
        {
            reply.set_status(NsError::IoError.as_label());
            return true;
        };
        // No directory has an entry past `u32`, as the dispatcher answers it.
        let Ok(index) = u32::try_from(request.first_word())
        else
        {
            reply.set_status(END_OF_DIR);
            return true;
        };
        let Some(past) = index.checked_sub(children)
        else
        {
            return false;
        };
        (past, backend.falls_through(request.node()))
    };
    let answer = match &through
    {
        Ok(Some(through)) => fallthrough::readdir(&mut reach(through.root), through, past),
        Ok(None) => return false,
        Err(e) => Err(*e),
    };
    match answer
    {
        Ok(answer) => reply.set(answer),
        Err(e) => reply.set_status(e.as_label()),
    }
    true
}

/// The calls of one request to the root filesystem, for a session's walk on
/// the session's own endpoint to its driver.
struct Reach<'a>
{
    rt: &'static VfsdRuntime,
    session: Option<SessionId>,
    /// The node the request is on.
    node: NodeId,
    /// The root mount's cap, which this never deletes.
    root: u64,
    deadline: &'a Deadline<'a>,
    ipc_buf: *mut u64,
}

impl RootFs for Reach<'_>
{
    fn enter(&mut self, through: &Fallthrough) -> Result<u64, NsError>
    {
        let start = match self.session
        {
            None => through.root,
            Some(id) => crate::sessions::root_cap(self.rt, id, self.deadline, self.ipc_buf)?,
        };
        if through.path.is_empty()
        {
            return Ok(start);
        }
        let dir = crate::walk_root_mount_path(start, &through.path, self.deadline, self.ipc_buf);
        self.leave(start);
        dir
    }

    fn call(&mut self, dir: u64, msg: &IpcMessage) -> Result<IpcMessage, NsError>
    {
        self.deadline.call(dir, msg, self.ipc_buf).map_err(|code| {
            // A request refused for a phase is no fault of the driver, and its
            // client asks again for as long as the phase lasts.
            if !self.deadline.refused()
            {
                std::os::seraph::log!(
                    warn: "root fs did not answer a request that falls through, err={code}"
                );
            }
            self.deadline.error()
        })
    }

    fn leave(&mut self, dir: u64)
    {
        if dir != self.root
        {
            let _ = syscall::cap_delete(dir);
        }
    }

    fn discard(&mut self, reply: &IpcMessage)
    {
        crate::delete_caps(reply.caps());
    }

    fn shadows(&mut self, name: &[u8]) -> bool
    {
        self.rt.root_backend.lock().shadows(self.node, name)
    }
}
