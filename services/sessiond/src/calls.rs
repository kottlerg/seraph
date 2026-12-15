// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/calls.rs

//! sessiond's calls to procmgr and memmgr, which never call sessiond, so a
//! thread of sessiond's waits in them on nothing of sessiond's own. Each call
//! uses the calling thread's own IPC buffer ([`call`]), and none takes a lock.

use ipc::procmgr_labels::{InterruptDefault, TreeRound};
use ipc::{IpcMessage, memmgr_errors, memmgr_labels, procmgr_errors, procmgr_labels};
use sessiond_config::launch::{LeaderCreate, NO_MAX};
use syscall_abi::SyscallError;

/// Priority level, and the band ceiling, of every leader: the least-trusted
/// processes of the system, below the interface that serves them.
pub const LEADER_PRIORITY: u8 = 5;

/// Call `ep` with `msg` on the calling thread's IPC buffer.
pub fn call(ep: u64, msg: &IpcMessage) -> Result<IpcMessage, i64>
{
    // SAFETY: current_ipc_buf is the calling thread's registered IPC buffer
    // page: ruststd registers one for the main thread and each spawned thread
    // before it runs any of sessiond's code.
    unsafe { ipc::ipc_call(ep, msg, std::os::seraph::current_ipc_buf()) }
}

/// `CREATE_SUB_NODE` under sessiond's own node, of max `max` pages
/// (`launch::NO_MAX` for none): the handle of a session's node, or the code
/// `CREATE_FAILED` carries.
#[inline(never)]
pub fn create_node(max: u64) -> Result<u64, u64>
{
    sub_node(
        std::os::seraph::startup_info().memmgr_endpoint,
        memmgr_labels::CREATE_SUB_NODE,
        max,
    )
}

/// `NODE_CREATE` under the node `parent` names, of max `max` pages
/// (`launch::NO_MAX` for none): the handle of the sub-node, or the code
/// `CREATE_FAILED` carries.
#[inline(never)]
pub fn create_child_node(parent: u64, max: u64) -> Result<u64, u64>
{
    sub_node(parent, memmgr_labels::NODE_CREATE, max)
}

/// Send `label`, a sub-node create, to `ep` with the max `max` and no
/// flag: the reply's node handle, or its code (0 when the call failed).
fn sub_node(ep: u64, label: u64, max: u64) -> Result<u64, u64>
{
    let req = IpcMessage::builder(label)
        .word(0, if max == NO_MAX { u64::MAX } else { max })
        .word(1, 0)
        .build();
    let reply = call(ep, &req).map_err(|_| 0u64)?;
    let node = reply.caps().first().copied().unwrap_or(0);
    if reply.label != memmgr_errors::SUCCESS || node == 0
    {
        for &cap in reply.caps()
        {
            let _ = syscall::cap_delete(cap);
        }
        return Err(reply.label);
    }
    Ok(node)
}

/// Release the node `node` names and delete its handle.
#[inline(never)]
pub fn release_node(node: u64)
{
    let _ = call(node, &IpcMessage::new(memmgr_labels::NODE_RELEASE));
    let _ = syscall::cap_delete(node);
}

/// Create the leader `leader` names on the session creator `creator`
/// (`procmgr_labels::SESSION_CREATOR`), suspended, contained and charged to
/// `node`, with the options `options` (`LeaderCreate::label`) and, when
/// they ask for one, the death relay `relay` (moved to procmgr, or
/// deleted): its process handle and main-thread cap, or the code
/// `CREATE_FAILED` carries.
#[inline(never)]
#[expect(
    clippy::large_stack_frames,
    reason = "clippy adds up each 576-byte message of the builder chains and calls without \
              overlap; this is the open path, on a service thread, which runs only while memory \
              is not critical"
)]
pub fn create_process(
    creator: u64,
    leader: &str,
    node: u64,
    relay: u64,
    options: LeaderCreate,
) -> Result<(u64, u64), u64>
{
    let unmade = |code: u64| {
        if relay != 0
        {
            let _ = syscall::cap_delete(relay);
        }
        code
    };
    let mut blob = leader.as_bytes().to_vec();
    blob.push(0);
    let Ok(Some(argv)) = std::os::seraph::process::ArgvEnvCap::new(&blob, 1, b"", 0)
    else
    {
        return Err(unmade(0));
    };
    let (file, size) =
        std::os::seraph::namespace_lookup_file(std::os::seraph::root_dir_cap(), leader)
            .map_err(|_| unmade(0))?;
    let Ok(charge) = syscall::cap_derive(node, syscall::RIGHTS_ALL)
    else
    {
        let _ = syscall::cap_delete(file);
        return Err(unmade(0));
    };
    let label = options.label();
    let builder = IpcMessage::builder(label)
        .word(0, size)
        .words(procmgr_labels::CREATE_FIRST_WORD, &argv.header_words());
    let Some(builder) = procmgr_labels::with_create_name(builder, label, leader.as_bytes())
    else
    {
        for cap in [file, charge]
        {
            let _ = syscall::cap_delete(cap);
        }
        return Err(unmade(0));
    };
    // The tail caps in the order procmgr reads them: the file, the charge
    // node's handle, the argv/env cap, the relay last when there is one.
    let builder = builder.cap(file).cap(charge).cap(argv.cap());
    let mut req = if options.relay
    {
        builder.cap(relay)
    }
    else
    {
        builder
    }
    .build();
    // procmgr may refuse the create BUSY while requests of other senders
    // wait on their own servers; the thread asks again after a pause until
    // it is admitted, in no arrival order (ipc::procmgr_busy).
    // SAFETY: current_ipc_buf is the calling thread's registered IPC buffer
    // page (`call`).
    let reply = unsafe {
        ipc::procmgr_busy::call(
            creator,
            &mut req,
            std::os::seraph::current_ipc_buf(),
            || None,
        )
    };
    argv.settle(reply.as_ref().map_or(0, |r| r.label));
    // The caps of the last attempt: those procmgr received have stale
    // handles, whose delete the kernel refuses; a call that failed before
    // delivery left them here.
    for &cap in req.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    let Ok(reply) = reply
    else
    {
        return Err(0);
    };
    match (reply.label, reply.caps())
    {
        (procmgr_errors::SUCCESS, &[handle, thread, ..]) => Ok((handle, thread)),
        (code, caps) =>
        {
            // procmgr deletes the caps of a refused create, the relay
            // unposted.
            for &cap in caps
            {
                let _ = syscall::cap_delete(cap);
            }
            Err(code)
        }
    }
}

/// `OBSERVE` on the leader `handle` names: procmgr posts each stop,
/// continue and the end of the leader to the queue `queue`, an
/// `ObserverEvent` each, tagged `key`. A refusal is `InvalidArgument`,
/// which `death_set::DeathSet::bind_with` returns as it is: procmgr's
/// observer takes no node of the queue, so no other queue would take it.
pub fn observe(handle: u64, queue: u64, key: u64) -> Result<(), i64>
{
    let post = syscall::cap_derive(queue, syscall::RIGHTS_EQ_POST)?;
    let req = IpcMessage::builder(procmgr_labels::OBSERVE)
        .word(0, key)
        .cap(post)
        .build();
    match call(handle, &req)
    {
        // procmgr deletes the cap of a refused request, and keeps an
        // admitted one.
        Ok(reply) if reply.label == procmgr_errors::SUCCESS => Ok(()),
        Ok(_) => Err(SyscallError::InvalidArgument as i64),
        Err(e) =>
        {
            // The call did not transfer the copy.
            let _ = syscall::cap_delete(post);
            Err(e)
        }
    }
}

/// `INTERRUPT` the leader `handle` names with `code`, destroying it when
/// it cannot take the upcall; whether procmgr took the request.
#[inline(never)]
pub fn interrupt(handle: u64, code: u64) -> bool
{
    let req = IpcMessage::builder(procmgr_labels::INTERRUPT)
        .word(0, code)
        .word(1, InterruptDefault::Destroy.code())
        .build();
    call(handle, &req).is_ok_and(|reply| reply.label == procmgr_errors::SUCCESS)
}

/// `CONFIGURE_PIPE` on the leader `handle` names: `direction` and
/// `capacity` with the ring's caps, which the call moves when procmgr
/// accepts them; procmgr's error, or 0 when the call failed.
#[inline(never)]
pub fn configure_pipe(handle: u64, direction: u64, capacity: u64, ring: [u64; 3])
-> Result<(), u64>
{
    let [memory, data, space] = ring;
    let req = IpcMessage::builder(procmgr_labels::CONFIGURE_PIPE)
        .word(0, direction)
        .word(1, capacity)
        .cap(memory)
        .cap(data)
        .cap(space)
        .build();
    match call(handle, &req)
    {
        Ok(reply) if reply.label == procmgr_errors::SUCCESS => Ok(()),
        Ok(reply) => Err(reply.label),
        Err(_) => Err(0),
    }
}

/// `CONFIGURE_CREATOR` on the leader `handle` names: `endpoint`, a SEND the
/// call moves, as its creator endpoint, serving the rounds protocol
/// `rounds`; procmgr's error, or 0 when the call failed.
#[inline(never)]
pub fn configure_creator(handle: u64, endpoint: u64, rounds: u32) -> Result<(), u64>
{
    let req = IpcMessage::builder(procmgr_labels::CONFIGURE_CREATOR)
        .word(0, u64::from(rounds))
        .cap(endpoint)
        .build();
    match call(handle, &req)
    {
        // procmgr deletes its copy on every reply.
        Ok(reply) if reply.label == procmgr_errors::SUCCESS => Ok(()),
        Ok(reply) => Err(reply.label),
        Err(_) =>
        {
            // The call did not transfer the copy.
            let _ = syscall::cap_delete(endpoint);
            Err(0)
        }
    }
}

/// `CONFIGURE_NAMESPACE` with a copy of sessiond's root and no cwd, then
/// `START_PROCESS`; the code `CREATE_FAILED` carries on a failure.
#[inline(never)]
#[expect(
    clippy::large_stack_frames,
    reason = "clippy adds up each 576-byte message of the builder chains and calls without \
              overlap; this is the open path, on a service thread"
)]
pub fn configure_and_start(handle: u64) -> Result<(), u64>
{
    let info = std::os::seraph::startup_info();
    let root = syscall::cap_copy(
        std::os::seraph::root_dir_cap(),
        info.self_cspace,
        syscall::RIGHTS_EP_SEND,
    )
    .map_err(|_| 0u64)?;
    let configure = IpcMessage::builder(procmgr_labels::CONFIGURE_NAMESPACE)
        .cap(root)
        .build();
    // procmgr consumes the cap whatever it replies.
    let reply = call(handle, &configure).map_err(|_| {
        let _ = syscall::cap_delete(root);
        0u64
    })?;
    if reply.label != procmgr_errors::SUCCESS
    {
        return Err(reply.label);
    }
    let reply = call(handle, &IpcMessage::new(procmgr_labels::START_PROCESS)).map_err(|_| 0u64)?;
    if reply.label != procmgr_errors::SUCCESS
    {
        return Err(reply.label);
    }
    Ok(())
}

/// `QUERY_PROCESS` on `handle`: the state and the exit reason procmgr gives
/// the process, or `None` when it does not answer.
pub fn query_process(handle: u64) -> Option<(u64, u64)>
{
    call(handle, &IpcMessage::new(procmgr_labels::QUERY_PROCESS))
        .ok()
        .filter(|reply| reply.label == procmgr_errors::SUCCESS)
        .map(|reply| (reply.word(0), reply.word(1)))
}

/// Send `DESTROY_PROCESS` on `handle`, retrying a call a stop of this thread
/// interrupted.
#[inline(never)]
pub fn destroy_process(handle: u64)
{
    let req = IpcMessage::new(procmgr_labels::DESTROY_PROCESS);
    loop
    {
        match call(handle, &req)
        {
            Err(e) if e == SyscallError::Interrupted as i64 =>
            {}
            Ok(_) | Err(_) => return,
        }
    }
}

/// The pages the subtree of the node `node` names holds; `None` when memmgr
/// does not answer.
#[inline(never)]
pub fn node_pages(node: u64) -> Option<u64>
{
    let reply = call(node, &IpcMessage::new(memmgr_labels::NODE_QUERY_USAGE)).ok()?;
    (reply.label == memmgr_errors::SUCCESS).then(|| reply.word(2))
}

/// Configure the tree of the leader `handle` names on the session creator
/// `creator`, which created it: a `CONFIGURE_TREE` round staging the
/// job-root mark, one staging the no-opt-out mark when `opt_out` is
/// [`OptOut::Denied`], then the commit, each carrying a copy of the handle,
/// which procmgr deletes. The job-root capability the commit replies, or
/// procmgr's code (0 when a call failed or the reply carried no capability).
#[inline(never)]
pub fn mark_job_root(creator: u64, handle: u64, opt_out: OptOut) -> Result<u64, u64>
{
    let rounds = match opt_out
    {
        OptOut::Allowed => &[TreeRound::JobRoot, TreeRound::Commit][..],
        OptOut::Denied => &[TreeRound::JobRoot, TreeRound::NoOptOut, TreeRound::Commit][..],
    };
    for &round in rounds
    {
        let copy = syscall::cap_derive(handle, syscall::RIGHTS_EP_SEND).map_err(|_| 0u64)?;
        let Ok(reply) = call(creator, &procmgr_labels::tree_round(copy, round))
        else
        {
            // The call did not transfer the copy.
            let _ = syscall::cap_delete(copy);
            return Err(0);
        };
        match (reply.label, reply.caps(), round)
        {
            (procmgr_errors::SUCCESS, &[], TreeRound::JobRoot | TreeRound::NoOptOut) =>
            {}
            (procmgr_errors::SUCCESS, &[root], TreeRound::Commit) => return Ok(root),
            (label, caps, _) =>
            {
                for &cap in caps
                {
                    let _ = syscall::cap_delete(cap);
                }
                return Err(
                    if label == procmgr_errors::SUCCESS
                    {
                        0
                    }
                    else
                    {
                        label
                    },
                );
            }
        }
    }
    Err(0)
}

/// Whether a session's processes may declare themselves undebuggable or
/// core-less: the profile's `debug_opt_out`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OptOut
{
    /// They may (`debug_opt_out = yes`).
    Allowed,
    /// They may not: the leader's tree carries the no-opt-out attribute.
    Denied,
}

/// One `LIST_JOBS` page of the job root `root`: the listing's first, which
/// draws every job's key afresh, for `after` `None`, else the page after
/// the key `after`; an empty page for a root procmgr no longer knows, whose
/// leader's death the queue holds; `None` when procmgr does not answer.
#[inline(never)]
#[expect(
    clippy::large_stack_frames,
    reason = "clippy adds up each 576-byte message of the builder chain and the call without \
              overlap; the list path's depth is what STACK_TOUCH_BYTES touches at start"
)]
pub fn jobs(root: u64, after: Option<u64>) -> Option<IpcMessage>
{
    let req = match after
    {
        None => IpcMessage::builder(procmgr_labels::LIST_JOBS).word(0, 0),
        Some(key) => IpcMessage::builder(procmgr_labels::LIST_JOBS)
            .word(0, 1)
            .word(1, key),
    }
    .build();
    let reply = call(root, &req).ok()?;
    match reply.label
    {
        procmgr_errors::SUCCESS => Some(reply),
        procmgr_errors::INVALID_BADGE => Some(
            IpcMessage::builder(procmgr_errors::SUCCESS)
                .word(0, 0)
                .build(),
        ),
        _ => None,
    }
}

/// `DESTROY_JOB` of the job `key` names on the job root `root`: procmgr's
/// reply label, or `None` when the call failed.
#[inline(never)]
pub fn destroy_job(root: u64, key: u64) -> Option<u64>
{
    let req = IpcMessage::builder(procmgr_labels::DESTROY_JOB)
        .word(0, key)
        .build();
    call(root, &req).ok().map(|r| r.label)
}

/// Whether `cap` is a capability of type `tag` holding every right in
/// `rights`; `false` for slot 0. sessiond checks each cap an interface hands
/// it this way before keeping or forwarding it: the operator SEND carries
/// `GRANT`, so its holder can pass any cap, and one of another type or with
/// fewer rights would otherwise fail only where sessiond, or procmgr after
/// it, first uses it.
pub fn cap_is(cap: u64, tag: u8, rights: u64) -> bool
{
    cap != 0
        && syscall::cap_info(cap, syscall::CAP_INFO_TAG_RIGHTS)
            .is_ok_and(|packed| packed >> 32 == u64::from(tag) && packed & rights == rights)
}
