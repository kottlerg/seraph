// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/src/view_install.rs

//! The view installer: its mint over a session's root
//! (`procmgr_labels::MINT_VIEW_INSTALLER`) and the rounds that install the
//! view of a process an app's entry made below that root
//! (`procmgr_labels::INSTALL_VIEW`;
//! services/procmgr/docs/ipc-interface.md § Label 49 and § Label 50). The
//! rounds' state and checks are `process_table::view`'s; this module reads
//! the handles the requests carry and moves their caps.

use crate::ProcmgrCtx;
use crate::process::CapGuard;
use ipc::badge::{Badge, Rights};
use ipc::procmgr_labels::{
    InstallRound, JOB_CONTROL_HANDLE, LAUNCHER_HANDLE, LAUNCHER_RIGHT_DESTROY, PROCESS_HANDLE,
    VIEW_INSTALLER,
};
use ipc::serve::Reply;
use ipc::{IpcMessage, procmgr_errors};
use process_table::view::Round;

/// The badge of `cap`, a capability on procmgr's endpoint: the handle a
/// request carries. `None` for a cap on another endpoint or of another type.
pub(crate) fn handle_badge(ctx: &ProcmgrCtx, cap: u64) -> Option<Badge>
{
    syscall::endpoint_badge(ctx.self_endpoint, cap)
        .ok()
        .map(Badge::from_raw)
}

/// Serve `MINT_VIEW_INSTALLER`, admitted by `procmgr_labels::HANDLE_TABLE`:
/// a session creator with `SESSION_RIGHT_VIEW_INSTALLER`, one cap, no word.
/// cap[0] names the installer's root and carries the authority to destroy it:
/// a process handle, or a launcher handle with `LAUNCHER_RIGHT_DESTROY`. The
/// reply's cap is a SEND of kind `VIEW_INSTALLER` whose identity is the
/// root. cap[0] is deleted whatever the outcome.
///
/// Refusals: `INVALID_ARGUMENT` for a cap that is no handle on procmgr's
/// endpoint; `UNAUTHORIZED` for a handle of another kind, or a launcher
/// without `LAUNCHER_RIGHT_DESTROY`; `INVALID_BADGE` for a root that has
/// ended or that a destroy has begun on; `OUT_OF_MEMORY` when the derive
/// fails.
pub fn handle_mint_view_installer(req: &IpcMessage, ctx: &ProcmgrCtx, reply: &mut Reply)
{
    let handle = CapGuard::new(req.caps().first().copied().unwrap_or(0));
    let minted = mint(ctx, handle.cap());
    drop(handle);
    match minted
    {
        Ok(installer) => reply.set_or_delete_caps(
            IpcMessage::builder(procmgr_errors::SUCCESS)
                .cap(installer)
                .build(),
        ),
        Err(code) => reply.set_status(code),
    }
}

/// The view installer over the root `handle` names ([`handle_mint_view_installer`]).
fn mint(ctx: &ProcmgrCtx, handle: u64) -> Result<u64, u64>
{
    let badge = handle_badge(ctx, handle).ok_or(procmgr_errors::INVALID_ARGUMENT)?;
    let destroys = badge.kind() == PROCESS_HANDLE
        || (badge.kind() == LAUNCHER_HANDLE && badge.rights().contains(LAUNCHER_RIGHT_DESTROY));
    if !destroys
    {
        return Err(procmgr_errors::UNAUTHORIZED);
    }
    let root = badge.identity();
    let live = ctx
        .tables
        .lock()
        .table
        .find_by_badge(root)
        .is_some_and(|entry| !entry.doomed);
    if !live
    {
        return Err(procmgr_errors::INVALID_BADGE);
    }
    let installer =
        Badge::new(VIEW_INSTALLER, Rights::NONE, root).ok_or(procmgr_errors::INVALID_BADGE)?;
    syscall::cap_derive_badge(
        ctx.self_endpoint,
        syscall::RIGHTS_EP_SEND_GRANT,
        installer.raw(),
    )
    .map_err(|_| procmgr_errors::OUT_OF_MEMORY)
}

/// Serve `INSTALL_VIEW`, admitted by `procmgr_labels::HANDLE_TABLE` on a
/// view installer, whose root is `req.badge` (`process_table::request_badge`).
/// cap[0] names the child: a process, launcher or job-control handle on it,
/// with any rights; it is deleted whatever the outcome. The round's caps
/// after it become the view's when the round succeeds, and are deleted when
/// it is refused, as are the caps a round drops (an `ABORT`'s, or an install
/// whose opener has ended, which an `OPEN` replaces).
///
/// Refusals: `INVALID_ARGUMENT` for a round its layout does not hold, or a
/// cap[0] that is no handle on procmgr's endpoint; then the table's checks,
/// in their order (`ProcessTable::install_round`).
pub fn handle_install_view(req: &IpcMessage, ctx: &ProcmgrCtx, reply: &mut Reply)
{
    let caps = req.caps();
    let (child_cap, round_caps) = caps.split_first().map_or((0, &[][..]), |(&c, r)| (c, r));
    let child_handle = CapGuard::new(child_cap);
    let code = match install(req, ctx, child_handle.cap(), round_caps)
    {
        Ok(()) => procmgr_errors::SUCCESS,
        Err(code) =>
        {
            crate::release_caps(round_caps);
            code
        }
    };
    drop(child_handle);
    reply.set_status(code);
}

/// Apply the round `req` carries to the view of the child `child_cap`
/// names ([`handle_install_view`]). On success the round's caps are the
/// view's; on an error they are still the caller's.
fn install(
    req: &IpcMessage,
    ctx: &ProcmgrCtx,
    child_cap: u64,
    round_caps: &[u64],
) -> Result<(), u64>
{
    let decoded = InstallRound::decode(req).ok_or(procmgr_errors::INVALID_ARGUMENT)?;
    let child = handle_badge(ctx, child_cap)
        .filter(|badge| {
            let kind = badge.kind();
            kind == PROCESS_HANDLE || kind == LAUNCHER_HANDLE || kind == JOB_CONTROL_HANDLE
        })
        .ok_or(procmgr_errors::INVALID_ARGUMENT)?
        .identity();
    let round = match &decoded
    {
        &InstallRound::Open { root, cwd, bundle } =>
        {
            let mut caps = round_caps.iter().copied();
            let mut next = |set: bool| if set { caps.next().unwrap_or(0) } else { 0 };
            Round::Open {
                root: next(root),
                cwd: next(cwd),
                bundle: next(bundle),
            }
        }
        InstallRound::Grants(window) => Round::Grants(window),
        InstallRound::Commit => Round::Commit,
        InstallRound::Abort => Round::Abort,
    };
    let dropped = ctx
        .tables
        .lock()
        .table
        .install_round(req.badge, child, &round)?;
    crate::release_caps(dropped.caps());
    Ok(())
}
