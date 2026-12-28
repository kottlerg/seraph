// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ns-client/src/lib.rs

//! No-std namespace walk helpers.
//!
//! Any service holding a badged SEND on a vfsd namespace endpoint (the
//! seed cap obtained via `vfsd_labels::GET_SYSTEM_ROOT_CAP` for init, or
//! a subtree cap delivered to a child service) can use these helpers to
//!
//!   * resolve binary paths into per-file caps before issuing
//!     `procmgr_labels::CREATE_FROM_FILE` ([`walk_to_file`]);
//!   * derive attenuated subtree / cwd caps to install on children via
//!     `procmgr_labels::CONFIGURE_NAMESPACE` ([`walk_to_dir`]), or walk
//!     under one deadline for the whole walk ([`walk_to_dir_within`]).
//!
//! The helpers walk as std does in `runtime/ruststd/src/sys/fs/seraph.rs`,
//! through the same [`namespace_protocol::client::PathWalk`]: each
//! `NS_LOOKUP` carries as many of the remaining components as fit one
//! request, the server walks as many of them as it owns, and the walk
//! continues from the returned cap with the rest.
//! `requested_rights` is the rights word sent on every request; the
//! server composes each component's rights from its parent's, the entry,
//! and the request (`shared/namespace-protocol/README.md` § `NS_LOOKUP`), so
//! the returned cap carries at most `requested_rights` on every bit.
//! `0xFFFF` requests everything the caller is allowed. The server is trusted
//! with neither the caller's thread nor its capability slots: each request
//! waits at most `timeout_ms`, or for what is left of the walk's deadline, and
//! each reply is decoded whole ([`PathWalk::take_reply`]) before the walk uses
//! any of it, every cap of one that does not continue the walk deleted.

#![no_std]

use core::time::Duration;

use ipc::IpcMessage;
use namespace_protocol::client::{PathWalk, Reached};
use namespace_protocol::{NodeKind, NsError, validate_name};

/// Result of [`walk_to_file`].
pub struct WalkedFile
{
    /// Badged SEND addressing the resolved file node. Caller owns and
    /// must `cap_delete` when no longer needed.
    pub file_cap: u64,
    /// Size hint reported by the resolving `NS_LOOKUP`.
    pub size: u64,
}

/// Walk `path` from `root_cap` requesting `requested_rights` at every
/// component and return the resolved file cap.
///
/// - `root_cap`: badged SEND addressing the directory the walk starts from.
/// - `path`: `/`-separated components, resolved by as few `NS_LOOKUP`s as
///   the servers that own them allow.
/// - `requested_rights`: the rights word sent on every request (`0xFFFF` asks
///   for everything the server allows).
/// - `timeout_ms`: how long each request waits for its reply, `0` without
///   end. Each reply consumes a component, so a walk makes at most as many
///   requests as `path` has components.
/// - `ipc_buf`: the calling thread's registered IPC buffer.
///
/// On an error every cap the walk took is deleted.
///
/// # Errors
/// [`NsError::InvalidName`] for an empty path or a component that fails
/// [`validate_name`], before any request; the server's error when it refuses
/// a request, which is [`NsError::PermissionDenied`] for a cap without `LOOKUP`
/// ([`PathWalk::take_reply`]); [`NsError::NotADirectory`] for an entry with
/// components after it that is not a directory; [`NsError::IoError`] when a
/// request is not answered in time or at all, or its reply is not one the
/// protocol allows; [`NsError::IsADirectory`] when `path` ends at a directory,
/// and [`NsError::NotSupported`] at a socket or a FIFO.
///
/// # Safety
/// `ipc_buf` must point to the calling thread's 4 KiB-aligned IPC buffer page
/// as given to `syscall::cap_create_thread` (the contract of
/// `ipc::ipc_call_within`, which each request is issued through).
pub unsafe fn walk_to_file(
    root_cap: u64,
    path: &[u8],
    requested_rights: u64,
    timeout_ms: u32,
    ipc_buf: *mut u64,
) -> Result<WalkedFile, NsError>
{
    // SAFETY: the caller's contract makes `ipc_buf` the registered IPC page.
    let end = unsafe {
        walk(
            root_cap,
            path,
            requested_rights,
            || bound(timeout_ms),
            ipc_buf,
        )
    }?;
    let error = match end.kind
    {
        NodeKind::File =>
        {
            return Ok(WalkedFile {
                file_cap: end.cap,
                size: end.size,
            });
        }
        NodeKind::Dir => NsError::IsADirectory,
        NodeKind::Socket | NodeKind::Fifo => NsError::NotSupported,
    };
    let _ = syscall::cap_delete(end.cap);
    Err(error)
}

/// Walk `path` from `root_cap` requesting `requested_rights` at every
/// component and return the resolved directory cap. Used to derive attenuated
/// subtree / cwd caps for `CONFIGURE_NAMESPACE`.
///
/// - `root_cap`: badged SEND addressing the directory the walk starts from.
/// - `path`: `/`-separated components, resolved by as few `NS_LOOKUP`s as
///   the servers that own them allow.
/// - `requested_rights`: the rights word sent on every request (`0xFFFF` asks
///   for everything the server allows).
/// - `timeout_ms`: how long each request waits for its reply, `0` without
///   end. Each reply consumes a component, so a walk makes at most as many
///   requests as `path` has components.
/// - `ipc_buf`: the calling thread's registered IPC buffer.
///
/// On an error every cap the walk took is deleted.
///
/// # Errors
/// [`NsError::InvalidName`] for an empty path or a component that fails
/// [`validate_name`], before any request; the server's error when it refuses
/// a request, which is [`NsError::PermissionDenied`] for a cap without `LOOKUP`
/// ([`PathWalk::take_reply`]); [`NsError::NotADirectory`] for an entry with
/// components after it that is not a directory; [`NsError::IoError`] when a
/// request is not answered in time or at all, or its reply is not one the
/// protocol allows; [`NsError::NotADirectory`] when `path` ends at another
/// entry than a directory too.
///
/// # Safety
/// `ipc_buf` must point to the calling thread's 4 KiB-aligned IPC buffer page
/// as given to `syscall::cap_create_thread` (the contract of
/// `ipc::ipc_call_within`, which each request is issued through).
pub unsafe fn walk_to_dir(
    root_cap: u64,
    path: &[u8],
    requested_rights: u64,
    timeout_ms: u32,
    ipc_buf: *mut u64,
) -> Result<u64, NsError>
{
    // SAFETY: the caller's contract makes `ipc_buf` the registered IPC page.
    unsafe {
        walk_to_dir_within(
            root_cap,
            path,
            requested_rights,
            || bound(timeout_ms),
            ipc_buf,
        )
    }
}

/// [`walk_to_dir`] with each request waiting for what `left` returns as it is
/// sent (`ipc::ipc_call_within`: `None` without end, zero for a deadline that
/// has passed, which sends nothing). A `left` that counts down to one deadline
/// bounds the whole walk, where `timeout_ms` bounds each of its requests.
///
/// # Errors
/// Those of [`walk_to_dir`]; [`NsError::IoError`] once nothing is left.
///
/// # Safety
/// `ipc_buf` must point to the calling thread's 4 KiB-aligned IPC buffer page
/// as given to `syscall::cap_create_thread` (the contract of
/// `ipc::ipc_call_within`, which each request is issued through).
pub unsafe fn walk_to_dir_within(
    root_cap: u64,
    path: &[u8],
    requested_rights: u64,
    left: impl FnMut() -> Option<Duration>,
    ipc_buf: *mut u64,
) -> Result<u64, NsError>
{
    // SAFETY: the caller's contract makes `ipc_buf` the registered IPC page.
    let end = unsafe { walk(root_cap, path, requested_rights, left, ipc_buf) }?;
    if end.kind != NodeKind::Dir
    {
        let _ = syscall::cap_delete(end.cap);
        return Err(NsError::NotADirectory);
    }
    Ok(end.cap)
}

/// The wait `timeout_ms` asks for: `0` waits without end.
fn bound(timeout_ms: u32) -> Option<Duration>
{
    (timeout_ms != 0).then(|| Duration::from_millis(u64::from(timeout_ms)))
}

/// Shared walk used by [`walk_to_file`] and [`walk_to_dir_within`]: the entry
/// the final reply reports, whose cap the caller owns. Each request waits for
/// what `left` returns as it is sent. Refuses an empty path (an
/// empty walk would hand back the caller's own input cap, which the helper
/// does not own) and a component that fails [`validate_name`], before any
/// request.
///
/// # Errors
/// Those of [`walk_to_file`], but for the kind of the last entry.
///
/// # Safety
/// The contract of [`walk_to_file`] for `ipc_buf`.
#[expect(
    clippy::large_stack_frames,
    reason = "the request and reply `IpcMessage`s (568 B each), the builder's copy, and the \
              `LookupRequest` (520 B); on its caller's stack, 16 KiB at the smallest (init's)"
)]
unsafe fn walk(
    root_cap: u64,
    path: &[u8],
    requested_rights: u64,
    mut left: impl FnMut() -> Option<Duration>,
    ipc_buf: *mut u64,
) -> Result<Reached, NsError>
{
    let mut walk = PathWalk::new(path);
    if walk.components().any(|name| validate_name(name).is_err())
    {
        return Err(NsError::InvalidName);
    }
    // The entry the last reply reached, whose cap this walk owns; `None`
    // while the walk still stands at the caller's `root_cap`.
    let mut reached: Option<Reached> = None;
    while let Some(request) = walk.request()
    {
        let msg = IpcMessage::builder(request.label())
            .word(0, requested_rights)
            .bytes(1, request.path())
            .build();
        let from = reached.map_or(root_cap, |entry| entry.cap);
        // SAFETY: the caller's contract makes ipc_buf this thread's
        // registered IPC buffer page.
        let called = unsafe { ipc::ipc_call_within(from, &msg, ipc_buf, left()) };
        if let Some(passed) = reached.take()
        {
            let _ = syscall::cap_delete(passed.cap);
        }
        // An expired call takes no reply: one sent later fails at the server,
        // which keeps its caps.
        let reply = called.map_err(|_| NsError::IoError)?;
        match walk.take_reply(&request, reply.label, reply.words(), reply.caps())
        {
            Ok(entry) => reached = Some(entry),
            Err(error) =>
            {
                for &cap in reply.caps()
                {
                    let _ = syscall::cap_delete(cap);
                }
                return Err(error);
            }
        }
    }
    // Every component passed `validate_name`, so each fits a request: the
    // loop ends without a reply only for a path of no component.
    reached.ok_or(NsError::InvalidName)
}
