// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/src/unsealed.rs

//! `CREATE_UNSEALED` (services/procmgr/docs/ipc-interface.md § Label 62:
//! `CREATE_UNSEALED`; docs/signing.md § Code with no signer).
//!
//! An agent is created from a file its creator walked, which procmgr reads
//! once into frames on the child's account and loads with no signature
//! check: the one create whose body no signature names. procmgr admits it
//! only from a creator the rule of
//! `process_table::ProcessTable::agent_identity` admits, and records the
//! creator's app record on the child, marked an agent. Every other step is a
//! create's: the body is checked as every body is
//! (`process::ServedBody::check`) and loaded private, with the app role
//! alone as its signature policy.
//!
//! The file's server is one the sender chose: the read is bounded by the
//! request's deadline, and the create is counted as the sender's one request
//! in flight that waits on such a server (`crate::client_wait`).

use crate::client_wait::ClientWait;
use crate::process::CapGuard;
use crate::request::Request;
use crate::{CreateRequest, Loader, Object, ProcmgrCtx, image, process, release_caps};
use ipc::serve::Reply;
use ipc::{procmgr_errors, procmgr_labels};
use process_table::app_create::AppIdentity;
use process_table::app_read::{Deadline, line_is_readable, reads_apps};
use process_table::image_share::ImageKey;

// The child's `ProcessInfo` names the path its creator walked
// (`process_abi::ProcessInfo::agent_exec`) at every length the request
// carries.
const _: () = assert!(procmgr_labels::CREATE_UNSEALED_PATH_MAX == process_abi::EXEC_PATH_MAX);

/// What a create of an agent loads: the file its creator walked, deleted
/// when the guard drops, the file's size the request gives, the path the
/// child's `ProcessInfo` names, the identity its entry records, and the
/// deadline of the file's read.
pub struct UnsealedObject<'a>
{
    pub cap: CapGuard,
    pub len: u64,
    pub path: &'a [u8],
    pub identity: AppIdentity,
    pub deadline: Deadline,
}

/// Handle `CREATE_UNSEALED` (wire layout:
/// [`procmgr_labels::CREATE_UNSEALED`]), once procmgr's request gate
/// admitted it on the creator's own procmgr cap. procmgr owns every transferred cap: the file is opened, read
/// and closed and its cap deleted as `CREATE_FROM_FILE`'s, and the rest as
/// for that create (`crate::handle_create`); every cap of a refused request
/// is deleted here, but those of a `BUSY` refusal, which carries them back
/// ([`ClientWait::admit`]).
#[inline(never)]
pub fn handle_create_unsealed(
    req: &Request<'_>,
    ipc_buf: *mut u64,
    ctx: &ProcmgrCtx,
    reply: &mut Reply,
)
{
    let label = req.label();
    let all_caps = req.caps();
    let split = if process_table::app_create::unsealed_label_refused(label)
    {
        None
    }
    else
    {
        process::split_create_caps(all_caps, process::CreateTailCaps::of_create(label))
    };
    let Some(caps) = split
    else
    {
        release_caps(all_caps);
        reply.set_status(procmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let checked = match check(req, caps.argv_env, ctx)
    {
        Ok(checked) => checked,
        Err(code) =>
        {
            release_caps(all_caps);
            reply.set_status(code);
            return;
        }
    };
    // Admitted under the bound on the requests waiting on servers their
    // senders chose before the file is opened, or refused `BUSY` with every
    // cap it delivered, before procmgr releases any of them.
    let Some(wait) = ClientWait::admit(req, ctx, ipc_buf, reply)
    else
    {
        return;
    };
    release_caps(caps.extra);
    let mut sched = checked.sched;
    sched.budget.charge = caps.charge;
    sched.sign_roles = process_table::sign_policy::create_roles(sched.sign_roles, sched.on);
    let request = CreateRequest {
        label,
        object: Object::Unsealed(UnsealedObject {
            cap: CapGuard::new(caps.source),
            len: req.word(0),
            path: checked.path,
            identity: checked.identity,
            deadline: wait.file_deadline(req.word(0)),
        }),
        creator_ep: caps.creator,
        argv_env: checked.argv_env,
        argv_env_cap: caps.argv_env,
        snapshot: 0,
        relay: caps.relay,
    };
    let result = crate::create_child(ctx, request, &mut sched, ipc_buf);
    // The file's server is done with: the reply waits on none.
    drop(wait);
    crate::answer_create(label, result, &caps, sched, ipc_buf, ctx, reply);
}

/// A `CREATE_UNSEALED` request that passed [`check`].
struct CheckedUnsealed<'a>
{
    /// The child's placement, with its creator's signature policy.
    sched: process::ChildSched,
    /// The checked argv/env request; `None` without `CREATE_ARGV_ENV`.
    argv_env: Option<process::ArgvEnvRequest>,
    /// The path the creator walked to the file.
    path: &'a [u8],
    /// The identity the child's entry records.
    identity: AppIdentity,
}

/// The checks a `CREATE_UNSEALED` request passes before procmgr acquires
/// anything for the child: its path ([`procmgr_labels::unsealed_path`]); a
/// file's size of 1 to `procmgr_labels::READ_VERIFIED_IMAGE_MAX` bytes; its
/// creator, scheduling fields and memory max as a create's
/// (`crate::resolve_create_sched`), the label's refused flags among its
/// reserved bits; a creator policy that holds the app role; the creator's
/// right to create an agent, and the agent's identity, read under the table
/// lock once (`process_table::ProcessTable::agent_identity`); and the
/// argv/env header against the cap that holds it.
///
/// # Errors
///
/// `INVALID_ARGUMENT` for a request that does not decode or a check above
/// other than the next two; `UNAUTHORIZED` for a creator whose policy lacks
/// the app role or that the rule does not admit; `OUT_OF_MEMORY` when the
/// heap cannot hold the agent's identity.
fn check<'a>(
    req: &Request<'a>,
    argv_env_cap: u64,
    ctx: &ProcmgrCtx,
) -> Result<CheckedUnsealed<'a>, u64>
{
    let path =
        procmgr_labels::unsealed_path(req.message()).ok_or(procmgr_errors::INVALID_ARGUMENT)?;
    if !line_is_readable(req.word(0), procmgr_labels::READ_VERIFIED_IMAGE_MAX)
    {
        return Err(procmgr_errors::INVALID_ARGUMENT);
    }
    let (sched, identity) = {
        let tables = ctx.tables.lock();
        let table = &tables.table;
        let sched = crate::resolve_create_sched(
            req,
            table,
            procmgr_labels::CREATE_UNSEALED_RESERVED_MASK | procmgr_labels::CREATE_APP_REFUSED,
            procmgr_labels::CREATE_FIRST_WORD,
        )
        .ok_or(procmgr_errors::INVALID_ARGUMENT)?;
        if !reads_apps(sched.sign_roles)
        {
            return Err(procmgr_errors::UNAUTHORIZED);
        }
        let identity = table.agent_identity(req.badge())?;
        drop(tables);
        (sched, identity)
    };
    let argv_env = if req.label() & procmgr_labels::CREATE_ARGV_ENV == 0
    {
        None
    }
    else
    {
        let checked = process::check_argv_env(
            req.message(),
            procmgr_labels::CREATE_FIRST_WORD,
            argv_env_cap,
        );
        Some(checked.map_err(|refusal| {
            std::os::seraph::log!(warn: "agent create argv/env refused: {refusal:?}");
            procmgr_errors::INVALID_ARGUMENT
        })?)
    };
    Ok(CheckedUnsealed {
        sched,
        argv_env,
        path,
        identity,
    })
}

/// Create an agent: read the file `object` names once into a buffer on the
/// child's `account` (`image::read_file`, within the read's deadline), give
/// the child the app role alone as its policy
/// (`process_table::sign_policy::app_child_roles`), check that the body is
/// an executable this image serves (`process::ServedBody::check`), load it
/// private, naming the path its creator walked in its `ProcessInfo`, and
/// record the agent's identity on its entry
/// (`process_table::ProcessTable::record_app`). No signature is checked:
/// this is the unsealed exception, which no other create reaches. The
/// buffer goes back to memmgr on return.
///
/// # Errors
/// The read's code; `INVALID_ELF` or `RELEASE_NOT_SERVED` when the body is
/// refused by its check; the load's code.
pub fn create(
    object: UnsealedObject<'_>,
    account: image::Account,
    sched: &mut process::ChildSched,
    mut loader: Loader<'_>,
) -> Result<process::CreateResult, u64>
{
    let (ctx, ipc_buf) = (loader.ctx, loader.ipc_buf);
    let buffer = image::read_file(
        ctx.self_aspace,
        object.cap.disarm(),
        object.len,
        account,
        ipc_buf,
        image::Shape::BestEffort,
        object.deadline,
    )?;
    sched.sign_roles = process_table::sign_policy::app_child_roles(sched.sign_roles);
    let body = process::ServedBody::check(buffer.bytes(), object.path)?;
    // An image no signature names shares no frame with another process.
    loader.sharing = process::Sharing::Private;
    let key = ImageKey::of_body(buffer.bytes());
    let exec = process::ExecName {
        identifier: &[],
        path: object.path,
    };
    let created = loader.load(body, &key, exec, *sched)?;
    // The child is suspended and its handle is only in the reply the create
    // has not made, so no request reads its identity before it is recorded.
    ctx.tables
        .lock()
        .table
        .record_app(created.badge, object.identity);
    Ok(created)
}
