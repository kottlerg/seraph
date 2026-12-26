// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/src/walk.rs

//! Walks to the directories the view forwards to: a lookup of a path, and
//! the path made when absent. Each walk ends within [`CALL_TIMEOUT_MS`] as a
//! whole ([`within`]), and by the calling thread's call deadline when that is
//! nearer, however many calls it makes and however late each is answered.

use std::time::{Duration, Instant};

use ipc::{IpcMessage, fs_errors, fs_labels, ns_labels};
use namespace_protocol::client::PathWalk;
use namespace_protocol::{NamespaceRights, NodeKind, NsError};

/// The bound on a walk, on a namespace request with the walk and the forwards
/// it makes, on the read of a seal file, and on each other call a launch
/// makes: a server that does not answer in it answers with an error.
pub(crate) const CALL_TIMEOUT_MS: u32 = 10_000;

/// Run `f` with every call it makes on this thread bounded by one deadline,
/// `ms` from now, or by the thread's own when that is nearer
/// (`std::os::seraph::with_call_deadline`): a server holds the thread no
/// longer, whatever the number of calls made to it.
pub(crate) fn within<R>(ms: u32, f: impl FnOnce() -> R) -> R
{
    let now = Instant::now();
    let deadline = now.checked_add(Duration::from_millis(u64::from(ms)));
    std::os::seraph::with_call_deadline(deadline.unwrap_or(now), f)
}

/// The time one call of a walk or a launch is given: [`CALL_TIMEOUT_MS`],
/// or what remains of the calling thread's call deadline when that is less
/// ([`within`]), zero once it has passed, when no call is made.
pub(crate) fn call_left() -> Duration
{
    let bound = Duration::from_millis(u64::from(CALL_TIMEOUT_MS));
    std::os::seraph::call_time_left().map_or(bound, |left| left.min(bound))
}

/// Why a walk reached no directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unreached
{
    /// A component is absent, or not a directory.
    Absent,
    /// The view service did not admit a call of the walk
    /// ([`NsError::Busy`]), which may be made again: a walk of a launch view
    /// alone.
    Busy,
    /// A call failed, did not answer in time, or answered something else.
    Failed,
}

impl Unreached
{
    /// Why the walk whose lookup was answered the error `label` reached
    /// nothing.
    fn of(label: u64) -> Self
    {
        match NsError::from_label(label)
        {
            Some(NsError::NotFound | NsError::NotADirectory) => Self::Absent,
            Some(NsError::Busy) => Self::Busy,
            _ => Self::Failed,
        }
    }

    /// The namespace error a walk of the view answers with.
    pub(crate) const fn ns_error(self) -> NsError
    {
        match self
        {
            Self::Absent => NsError::NotFound,
            Self::Busy => NsError::Busy,
            Self::Failed => NsError::IoError,
        }
    }
}

/// The caps of `reply` past the first, which no walk keeps, deleted; the
/// first, when there is one.
fn first_cap(reply: &IpcMessage) -> Option<u64>
{
    for &cap in reply.caps().get(1..).unwrap_or_default()
    {
        let _ = syscall::cap_delete(cap);
    }
    reply.caps().first().copied()
}

/// The directory at `path` below the directory `from` addresses, at most
/// `rights`: a new cap, which `from` stays apart from. An empty path is
/// refused as absent. The whole walk ends within [`CALL_TIMEOUT_MS`].
pub(crate) fn directory(
    from: u64,
    path: &[u8],
    rights: NamespaceRights,
    ipc_buf: *mut u64,
) -> Result<u64, Unreached>
{
    within(CALL_TIMEOUT_MS, || walk_to(from, path, rights, ipc_buf))
}

/// The body of [`directory`], its calls under the walk's deadline.
fn walk_to(
    from: u64,
    path: &[u8],
    rights: NamespaceRights,
    ipc_buf: *mut u64,
) -> Result<u64, Unreached>
{
    let mut walk = PathWalk::new(path);
    let mut held: Option<u64> = None;
    let outcome = loop
    {
        let Some(request) = walk.request()
        else
        {
            break if walk.is_finished()
            {
                held.ok_or(Unreached::Absent)
            }
            else
            {
                Err(Unreached::Absent)
            };
        };
        let msg = IpcMessage::builder(request.label())
            .word(0, u64::from(rights.raw()))
            .bytes(1, request.path())
            .build();
        let at = held.unwrap_or(from);
        // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
        let Ok(reply) = (unsafe { ipc::ipc_call_within(at, &msg, ipc_buf, Some(call_left())) })
        else
        {
            break Err(Unreached::Failed);
        };
        if reply.label != 0
        {
            for &cap in reply.caps()
            {
                let _ = syscall::cap_delete(cap);
            }
            break Err(Unreached::of(reply.label));
        }
        let Some(cap) = first_cap(&reply)
        else
        {
            break Err(Unreached::Failed);
        };
        if let Some(previous) = held.replace(cap)
        {
            let _ = syscall::cap_delete(previous);
        }
        if walk
            .advance(&request, reply.word(2), reply.word(0))
            .is_err()
        {
            break Err(Unreached::Absent);
        }
        if walk.is_finished() && reply.word(0) != NodeKind::Dir as u64
        {
            break Err(Unreached::Absent);
        }
    };
    if outcome.is_err()
        && let Some(cap) = held
    {
        let _ = syscall::cap_delete(cap);
    }
    outcome
}

/// The directory `name` in the directory `parent` addresses, made when
/// absent: a cap at the rights `parent` gives it. A lookup, then a creation
/// when it finds nothing, then a lookup again when a creation raced it.
fn directory_in(parent: u64, name: &[u8], ipc_buf: *mut u64) -> Result<u64, Unreached>
{
    let name_len = u64::try_from(name.len()).map_err(|_| Unreached::Failed)?;
    let lookup = IpcMessage::builder(ns_labels::NS_LOOKUP | (name_len << 16))
        .word(0, 0xFFFF)
        .bytes(1, name)
        .build();
    let mkdir = IpcMessage::builder(fs_labels::FS_MKDIR | (name_len << 16))
        .bytes(0, name)
        .build();
    for (step, is_lookup) in [(&lookup, true), (&mkdir, false), (&lookup, true)]
    {
        // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
        let Ok(reply) = (unsafe { ipc::ipc_call_within(parent, step, ipc_buf, Some(call_left())) })
        else
        {
            return Err(Unreached::Failed);
        };
        let found = if is_lookup
        {
            reply.label == 0
        }
        else
        {
            reply.label == fs_errors::SUCCESS
        };
        if found && reply.word(0) == NodeKind::Dir as u64
        {
            return first_cap(&reply).ok_or(Unreached::Failed);
        }
        for &cap in reply.caps()
        {
            let _ = syscall::cap_delete(cap);
        }
        let absent = if is_lookup
        {
            reply.label == NsError::NotFound.as_label()
        }
        else
        {
            reply.label == fs_errors::EXISTS
        };
        if !absent
        {
            return Err(Unreached::Failed);
        }
    }
    Err(Unreached::Failed)
}

/// The directory at `path` below the directory `from` addresses, each
/// component made when absent: a new cap at the rights `from` gives it. The
/// whole walk ends within [`CALL_TIMEOUT_MS`].
pub(crate) fn made_directory(from: u64, path: &[u8], ipc_buf: *mut u64) -> Result<u64, Unreached>
{
    within(CALL_TIMEOUT_MS, || make_to(from, path, ipc_buf))
}

/// The body of [`made_directory`], its calls under the walk's deadline.
fn make_to(from: u64, path: &[u8], ipc_buf: *mut u64) -> Result<u64, Unreached>
{
    let mut held: Option<u64> = None;
    for name in path.split(|&b| b == b'/').filter(|name| !name.is_empty())
    {
        let next = directory_in(held.unwrap_or(from), name, ipc_buf);
        if let Some(previous) = held.take()
        {
            let _ = syscall::cap_delete(previous);
        }
        held = Some(next?);
    }
    held.ok_or(Unreached::Absent)
}
