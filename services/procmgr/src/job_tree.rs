// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/src/job_tree.rs

//! The tree configuration that marks a job root, and the jobs below one
//! (`procmgr_labels::CONFIGURE_TREE`, `LIST_JOBS`, `DESTROY_JOB`;
//! services/procmgr/docs/ipc-interface.md § Label 51, § Label 52 and
//! § Label 53). The jobs' state, the rounds' checks and the listing keys are
//! `process_table::jobs`'s; this module reads the handles the requests carry,
//! mints the job root and asks memmgr for a job's pages.

use crate::ProcmgrCtx;
use crate::process::CapGuard;
use ipc::badge::Badge;
use ipc::procmgr_labels::{
    JOB_CONTROL_HANDLE, JOB_ROOT, JOB_ROOT_RIGHTS, LAUNCHER_HANDLE, LogSource, PROCESS_HANDLE,
    TreeRound,
};
use ipc::serve::Reply;
use ipc::{IpcMessage, procmgr_errors, procmgr_labels};

/// Serve `CONFIGURE_TREE`, admitted by `procmgr_labels::HANDLE_TABLE`: a
/// session creator with `SESSION_RIGHT_CONFIGURE_TREE`, whose holder is
/// `req.badge` (`process_table::request_badge`), one or two words and one
/// or two caps. cap[0] names the process: a process, launcher or job-control
/// handle on it, with any rights; it is deleted whatever the outcome. cap[1],
/// a `TREE_LOG_SOURCE` round's session endpoint, is the entry's log source
/// once the round is staged, and deleted on every other outcome. A commit that applies
/// the job-root mark replies the job root: a SEND of kind `JOB_ROOT` with
/// every right of `JOB_ROOT_RIGHTS` whose identity is the process's badge,
/// minted under the table lock before the commit, so a failed mint leaves the
/// configuration uncommitted.
///
/// Refusals: `INVALID_ARGUMENT` for a round the decoder refuses or a cap[0]
/// that is no such handle; then the table's checks, in their order
/// (`process_table::ProcessTable::configure_tree`); `OUT_OF_MEMORY` when the
/// mint fails.
#[inline(never)]
pub fn handle_configure_tree(req: &IpcMessage, ctx: &ProcmgrCtx, reply: &mut Reply)
{
    let handle = CapGuard::new(req.caps().first().copied().unwrap_or(0));
    let endpoint = CapGuard::new(req.caps().get(1).copied().unwrap_or(0));
    let configured = configure(req, ctx, handle.cap());
    drop(handle);
    if configured.is_ok()
        && matches!(
            TreeRound::decode(req),
            Some(TreeRound::LogSource(LogSource::Session { .. }))
        )
    {
        // The entry keeps the staged endpoint (`ProcessEntry::log_source`).
        let _ = endpoint.disarm();
    }
    match configured
    {
        Ok(Some(root)) => reply.set_or_delete_caps(
            IpcMessage::builder(procmgr_errors::SUCCESS)
                .cap(root)
                .build(),
        ),
        Ok(None) => reply.set_status(procmgr_errors::SUCCESS),
        Err(code) => reply.set_status(code),
    }
}

/// Apply the round `req` carries to the process `handle` names
/// ([`handle_configure_tree`]); `Some` the job root a commit minted.
fn configure(req: &IpcMessage, ctx: &ProcmgrCtx, handle: u64) -> Result<Option<u64>, u64>
{
    let round = TreeRound::decode(req).ok_or(procmgr_errors::INVALID_ARGUMENT)?;
    let target = crate::view_install::handle_badge(ctx, handle)
        .filter(|badge| {
            let kind = badge.kind();
            kind == PROCESS_HANDLE || kind == LAUNCHER_HANDLE || kind == JOB_CONTROL_HANDLE
        })
        .ok_or(procmgr_errors::INVALID_ARGUMENT)?
        .identity();
    let root =
        Badge::new(JOB_ROOT, JOB_ROOT_RIGHTS, target).ok_or(procmgr_errors::INVALID_BADGE)?;
    let mut minted = 0;
    let marked = ctx
        .tables
        .lock()
        .table
        .configure_tree(req.badge, target, round, || {
            minted = syscall::cap_derive_badge(
                ctx.self_endpoint,
                syscall::RIGHTS_EP_SEND_GRANT,
                root.raw(),
            )
            .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
            Ok(())
        })?;
    Ok(marked.then_some(minted))
}

/// Serve `LIST_JOBS`, admitted by `procmgr_labels::HANDLE_TABLE`: a job root
/// with `JOB_ROOT_RIGHT_LIST`, whose root is `req.badge`, one or two words,
/// no cap. Replies one page of the root's jobs, each with its key, its first
/// process's name and its pages.
///
/// The page is read under the table lock (`ProcessTable::list_jobs`, a first
/// page drawing every key of the root's jobs from `syscall::random_u64`, the
/// source of procmgr's other unguessable values). A job's pages are the
/// subtree pages of its top members, which every member is in one of
/// (`ProcessTable::job_top_members`): each is read as `LIST_CHILDREN` reads
/// a child's, one member at a time, a copy of procmgr's memmgr SEND for it
/// derived under the lock and called after it, so the call to memmgr waits on
/// no lock. A member that ends meanwhile counts `0`. `INVALID_ARGUMENT` for
/// a layout `procmgr_labels::list_jobs_after` refuses; `INVALID_BADGE` when
/// the root no longer lives; `OUT_OF_MEMORY` when the key draw or the heap
/// fails, the list of a job's members among them, so no live job is listed
/// with `0` pages for want of procmgr's memory.
#[inline(never)]
pub fn handle_list_jobs(req: &IpcMessage, ipc_buf: *mut u64, ctx: &ProcmgrCtx, reply: &mut Reply)
{
    let Some(after) = procmgr_labels::list_jobs_after(req)
    else
    {
        reply.set_status(procmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let mut page =
        [(0u64, 0u64, process_table::ProcessName::EMPTY); procmgr_labels::LIST_JOBS_PAGE];
    let listed = ctx.tables.lock().table.list_jobs(
        req.badge,
        after,
        || syscall::random_u64().ok(),
        &mut page,
    );
    let count = match listed
    {
        Ok(count) => count,
        Err(code) =>
        {
            reply.set_status(code);
            return;
        }
    };
    let mut words = [0u64; syscall_abi::MSG_DATA_WORDS_MAX];
    for (index, (key, id, name)) in page.iter().take(count).enumerate()
    {
        let pages = match job_pages(*id, ipc_buf, ctx)
        {
            Ok(pages) => pages,
            Err(code) =>
            {
                reply.set_status(code);
                return;
            }
        };
        // `LIST_JOBS_PAGE` entries fit the data words after the count.
        let _ = procmgr_labels::pack_job_entry(&mut words, index, *key, name.as_bytes(), pages);
    }
    words[0] = count as u64;
    let used = count
        .saturating_mul(procmgr_labels::LIST_JOBS_WORDS_PER_ENTRY)
        .saturating_add(1);
    let mut msg = IpcMessage::builder(procmgr_errors::SUCCESS);
    for (i, &w) in words.get(..used).unwrap_or_default().iter().enumerate()
    {
        msg = msg.word(i, w);
    }
    reply.set(msg.build());
}

/// The pages of the job `id`: the sum of its top members' subtree pages
/// ([`handle_list_jobs`]).
///
/// # Errors
/// `OUT_OF_MEMORY` when the heap cannot list the members.
fn job_pages(id: u64, ipc_buf: *mut u64, ctx: &ProcmgrCtx) -> Result<u64, u64>
{
    let tops = ctx.tables.lock().table.job_top_members(id)?;
    Ok(tops.into_iter().fold(0u64, |sum, member| {
        let usage = {
            let state = ctx.tables.lock();
            state
                .table
                .find_by_badge(member)
                .filter(|entry| entry.memmgr_send_cap != 0)
                .and_then(|entry| {
                    syscall::cap_derive(entry.memmgr_send_cap, syscall::RIGHTS_EP_SEND).ok()
                })
                .unwrap_or(0)
        };
        let pages = crate::subtree_pages(usage, ipc_buf);
        if usage != 0
        {
            let _ = syscall::cap_delete(usage);
        }
        sum.saturating_add(pages)
    }))
}

/// Serve `DESTROY_JOB`, admitted by `procmgr_labels::HANDLE_TABLE`: a job
/// root with `JOB_ROOT_RIGHT_DESTROY`, whose root is `req.badge`, one word,
/// no cap. The job the key `data[0]` names (`ProcessTable::job_of_key`)
/// is destroyed as `process::destroy_job` destroys it, and the reply follows
/// every teardown it began. `INVALID_ARGUMENT` for a key that names no live
/// job of the root; `INVALID_BADGE` when the root no longer lives.
#[inline(never)]
pub fn handle_destroy_job(req: &IpcMessage, ipc_buf: *mut u64, ctx: &ProcmgrCtx, reply: &mut Reply)
{
    let job = ctx.tables.lock().table.job_of_key(req.badge, req.word(0));
    match job
    {
        Ok(id) =>
        {
            let _ = crate::process::destroy_job(id, ctx.memmgr_ep, ipc_buf, &ctx.tables);
            crate::reply_status_now(reply, procmgr_errors::SUCCESS, ctx.self_endpoint, ipc_buf);
            crate::reap_checks(ctx);
        }
        Err(code) => reply.set_status(code),
    }
}
