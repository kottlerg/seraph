// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/calls.rs

//! sessiond's calls to procmgr and memmgr, which never call sessiond, so a
//! thread of sessiond's waits in them on nothing of sessiond's own. Each call
//! uses the calling thread's own IPC buffer ([`call`]), and none takes a lock.

use ipc::procmgr_labels::{InterruptDefault, LogSource, TreeRound};
use ipc::viewd_labels::ResolveAnswer;
use ipc::{IpcMessage, memmgr_errors, memmgr_labels, procmgr_errors, procmgr_labels};
use sessiond_config::launch::{LeaderCreate, NO_MAX};
use syscall_abi::SyscallError;

/// Priority level, and the band ceiling, of every leader: the least-trusted
/// processes of the system, below the interface that serves them.
pub const LEADER_PRIORITY: u8 = 5;

/// How long a request procmgr refuses `BUSY` is sent again before it is
/// given up, in milliseconds (docs/limits.md): as long as procmgr waits on a
/// server for one request it admitted (its `FILE_REQUEST_DEADLINE_MS`), so
/// a request that is refused throughout met more than one such request.
const PROCMGR_BUSY_WAIT_MS: u64 = 30_000;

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

/// Create the service at `path`, a session's view service, on `creator`,
/// the session creator (`procmgr_labels::SESSION_CREATOR`) or the session's
/// tree creator (`procmgr_labels::TREE_CREATOR`), suspended, contained and
/// charged to `node`, with the options `options` (`LeaderCreate::label`)
/// and, when they ask for one, the death relay `relay` (moved to procmgr, or
/// deleted): its process handle and main-thread cap, or the code
/// `CREATE_FAILED` carries.
pub fn create_process(
    creator: u64,
    path: &str,
    node: u64,
    relay: u64,
    options: LeaderCreate,
) -> Result<(u64, u64), u64>
{
    create_file(creator, (path, &[]), node, relay, options)
}

/// Slots [`create_file`] holds at once during the create call: the argv cap,
/// its map-only transfer copy, the file's cap and the charge copy of the node.
/// The thread cap the create replies is the caller's to count.
pub const CREATE_FILE_SLOTS: u64 = 4;

/// Create the executable at `path` as [`create_process`] creates the view
/// service, its argv `path` then `args`: the configuration reader, or under the services
/// layer's hold the crash fixture in its place (`crate::statement`).
#[inline(never)]
#[expect(
    clippy::large_stack_frames,
    reason = "clippy adds up each 576-byte message of the builder chains and calls without \
              overlap; this is the open path, on a service thread, or the statement read, which \
              run only while memory is not critical"
)]
pub fn create_file(
    creator: u64,
    (leader, extra): (&str, &[&str]),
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
    for arg in extra
    {
        blob.extend_from_slice(arg.as_bytes());
        blob.push(0);
    }
    let words = u64::try_from(extra.len())
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let Ok(Some(argv)) = std::os::seraph::process::ArgvEnvCap::new(&blob, words, b"", 0)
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
    let req = if options.relay
    {
        builder.cap(relay)
    }
    else
    {
        builder
    }
    .build();
    let reply = admitted_call(creator, req);
    argv.settle(reply.as_ref().map_or_else(|&code| code, |r| r.label));
    let reply = reply?;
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

/// Slots [`create_from_app`] takes beyond the caps it is given: the charge
/// node's handle the create moves.
pub const CREATE_FROM_APP_SLOTS: u64 = 1;

/// Create the app leader `answer` names, from its app's store directory
/// `directory` and, for an interpreted entry, its interpreter's
/// `interpreter`, on `creator`, the session creator or the session's tree
/// creator (`CREATE_FROM_APP`),
/// suspended, contained and charged to `node`, with no argv, with the
/// options `options` (`LeaderCreate::app_label`) and, when they ask for
/// one, the death relay `relay`. Every cap given is moved to procmgr or
/// deleted. Its launcher handle, or the code `CREATE_FAILED` carries.
#[inline(never)]
#[expect(
    clippy::large_stack_frames,
    reason = "clippy adds up each 576-byte message of the builder chains and calls without \
              overlap; this is the open path, on a service thread, which runs only while memory \
              is not critical"
)]
pub fn create_from_app(
    creator: u64,
    answer: &ResolveAnswer<'_>,
    (directory, interpreter): (u64, Option<u64>),
    node: u64,
    relay: u64,
    options: LeaderCreate,
) -> Result<u64, u64>
{
    let given = [Some(directory), interpreter, (relay != 0).then_some(relay)];
    let unmade = |code: u64| {
        for cap in given.into_iter().flatten()
        {
            let _ = syscall::cap_delete(cap);
        }
        code
    };
    let Ok(charge) = syscall::cap_derive(node, syscall::RIGHTS_ALL)
    else
    {
        return Err(unmade(0));
    };
    let label = if answer.interpreted
    {
        options.interpreted_app_label()
    }
    else
    {
        options.app_label()
    };
    let Some(builder) =
        procmgr_labels::with_app_target(IpcMessage::builder(label), label, &answer.target())
    else
    {
        let _ = syscall::cap_delete(charge);
        return Err(unmade(0));
    };
    // The tail caps in the order procmgr reads them: the directory, the
    // interpreter's when the entry is interpreted, the charge node's handle,
    // the relay last when there is one; at most four, which a message
    // carries (`LeaderCreate::app_label`).
    let builder = builder.cap(directory);
    let builder = match interpreter
    {
        Some(cap) => builder.cap(cap),
        None => builder,
    };
    let builder = builder.cap(charge);
    let req = if options.relay
    {
        builder.cap(relay)
    }
    else
    {
        builder
    }
    .build();
    let reply = admitted_call(creator, req)?;
    match (reply.label, reply.caps())
    {
        (procmgr_errors::SUCCESS, &[handle]) => Ok(handle),
        (code, caps) =>
        {
            for &cap in caps
            {
                let _ = syscall::cap_delete(cap);
            }
            Err(
                if code == procmgr_errors::SUCCESS
                {
                    0
                }
                else
                {
                    code
                },
            )
        }
    }
}

/// Slots [`install_view`] takes beyond its bundle: the handle's copy the
/// installer's mint moves, the installer, the open round's copies of the
/// handle and the root, a grants round's copies, up to
/// `procmgr_labels::INSTALL_GRANTS_MAX`, and its copy of the handle, and the
/// commit's copy of the handle.
pub const INSTALL_VIEW_SLOTS: u64 = 6 + procmgr_labels::INSTALL_GRANTS_MAX as u64;

/// Install the view of the app leader `handle` names, before its start,
/// through a view installer minted over it on the session creator
/// `creator` (`MINT_VIEW_INSTALLER`, `INSTALL_VIEW`): its root a copy of
/// `root`, its bundle `bundle`, which the install moves, and its granted
/// table `grants`, each name with a copy of its capability; then commit it.
/// The installer is deleted after, and `bundle` is gone whatever the
/// outcome. procmgr's code of the first step it refused, or 0 for a step of
/// sessiond's own; the caller destroys the leader on an error, which deletes
/// what the install staged.
#[inline(never)]
pub fn install_view(
    creator: u64,
    handle: u64,
    (root, bundle): (u64, u64),
    grants: &[(&str, u64)],
) -> Result<(), u64>
{
    let installer = match mint_view_installer(creator, handle)
    {
        Ok(installer) => installer,
        Err(code) =>
        {
            let _ = syscall::cap_delete(bundle);
            return Err(code);
        }
    };
    let outcome = install_rounds(installer, handle, (root, bundle), grants);
    let _ = syscall::cap_delete(installer);
    outcome
}

/// A view installer over the process `handle` names, minted on the session
/// creator `creator` (`MINT_VIEW_INSTALLER`): it installs the view of
/// every child `CREATE_FROM_APP` makes under that process. procmgr's code
/// when it refused, or 0 for a step of sessiond's own.
#[inline(never)]
pub fn mint_view_installer(creator: u64, handle: u64) -> Result<u64, u64>
{
    copy(handle).and_then(|child| {
        let reply = call_moving(
            creator,
            &IpcMessage::builder(procmgr_labels::MINT_VIEW_INSTALLER)
                .cap(child)
                .build(),
        )?;
        match (reply.label, reply.caps())
        {
            (procmgr_errors::SUCCESS, &[installer]) => Ok(installer),
            (code, caps) => Err(refused(code, caps)),
        }
    })
}

/// A launcher handle carrying `LAUNCHER_RIGHT_QUERY` alone over the process
/// the launcher handle `handle` names (`NARROW`): with it the view service
/// asks procmgr which app the leader is, and nothing else. procmgr's code
/// when it refused, or 0 for a call that failed or a reply of the wrong
/// shape.
pub fn query_handle(handle: u64) -> Result<u64, u64>
{
    let request = procmgr_labels::NarrowRequest {
        kind: procmgr_labels::LAUNCHER_HANDLE,
        rights: procmgr_labels::LAUNCHER_RIGHT_QUERY,
    };
    let msg = IpcMessage::builder(procmgr_labels::NARROW)
        .words(0, &request.words())
        .build();
    let reply = call(handle, &msg).map_err(|_| 0u64)?;
    match (reply.label, reply.caps())
    {
        (procmgr_errors::SUCCESS, &[narrowed]) => Ok(narrowed),
        (code, caps) => Err(refused(code, caps)),
    }
}

/// [`install_view`]'s rounds on the installer `installer`: the open, the
/// grants in windows of `INSTALL_GRANTS_MAX`, and the commit.
fn install_rounds(
    installer: u64,
    handle: u64,
    (root, bundle): (u64, u64),
    grants: &[(&str, u64)],
) -> Result<(), u64>
{
    let opened = match (copy(handle), copy(root))
    {
        (Ok(child), Ok(root)) =>
        {
            procmgr_labels::install_open(child, Some(root), None, Some(bundle))
        }
        (child, root) =>
        {
            for cap in [child.ok(), root.ok(), Some(bundle)].into_iter().flatten()
            {
                let _ = syscall::cap_delete(cap);
            }
            return Err(0);
        }
    };
    install_round(installer, &opened)?;
    for window in grants.chunks(procmgr_labels::INSTALL_GRANTS_MAX)
    {
        let mut names: [&[u8]; procmgr_labels::INSTALL_GRANTS_MAX] =
            [&[]; procmgr_labels::INSTALL_GRANTS_MAX];
        let mut caps = [0u64; procmgr_labels::INSTALL_GRANTS_MAX];
        let mut made = 0usize;
        for ((name, original), (name_slot, cap_slot)) in
            window.iter().zip(names.iter_mut().zip(caps.iter_mut()))
        {
            let Ok(copied) = syscall::cap_derive(*original, syscall::RIGHTS_ALL)
            else
            {
                break;
            };
            *name_slot = name.as_bytes();
            *cap_slot = copied;
            made = made.saturating_add(1);
        }
        let caps = caps.get(..made).unwrap_or_default();
        let msg = (made == window.len())
            .then(|| copy(handle).ok())
            .flatten()
            .and_then(|child| {
                let msg = procmgr_labels::install_grants(
                    child,
                    names.get(..made).unwrap_or_default(),
                    caps,
                );
                if msg.is_none()
                {
                    let _ = syscall::cap_delete(child);
                }
                msg
            });
        let Some(msg) = msg
        else
        {
            for &cap in caps
            {
                let _ = syscall::cap_delete(cap);
            }
            return Err(0);
        };
        install_round(installer, &msg)?;
    }
    let child = copy(handle)?;
    install_round(
        installer,
        &procmgr_labels::install_step(child, procmgr_labels::INSTALL_COMMIT),
    )
}

/// Send the `INSTALL_VIEW` round `msg` on `installer`, whose caps it moves;
/// procmgr's code when it refused the round, or 0 when the call failed.
fn install_round(installer: u64, msg: &IpcMessage) -> Result<(), u64>
{
    let reply = call_moving(installer, msg)?;
    match (reply.label, reply.caps())
    {
        (procmgr_errors::SUCCESS, &[]) => Ok(()),
        (code, caps) => Err(refused(code, caps)),
    }
}

/// Call `ep` with `msg`, whose caps the call moves: those a call that failed
/// left here are deleted, a moved cap's handle being stale, whose delete the
/// kernel refuses, and none the reply carries. The reply, or 0 when the call
/// failed.
fn call_moving(ep: u64, msg: &IpcMessage) -> Result<IpcMessage, u64>
{
    let reply = call(ep, msg);
    let kept = reply.as_ref().map_or(&[][..], IpcMessage::caps);
    for &cap in msg.caps()
    {
        if !kept.contains(&cap)
        {
            let _ = syscall::cap_delete(cap);
        }
    }
    reply.map_err(|_| 0)
}

/// Call procmgr's `ep` with `msg`, a request its bound on requests that wait
/// on a server can refuse `BUSY` (`ipc::procmgr_busy`), sent again after a
/// pause for up to [`PROCMGR_BUSY_WAIT_MS`], a device phase of a system sleep not
/// counted (`crate::sleeps`): the reply, `BUSY` when procmgr
/// admitted it in none of that time, or 0 when the call failed. Only the
/// resends are bounded, never an attempt, which procmgr may have admitted: a
/// create cut short would leave a process that no one holds a handle on.
/// Every cap `msg` carries is moved to procmgr or deleted.
pub fn admitted_call(ep: u64, mut msg: IpcMessage) -> Result<IpcMessage, u64>
{
    let wait = crate::sleeps::wait(PROCMGR_BUSY_WAIT_MS);
    let reply = ipc::procmgr_busy::retry(
        &mut msg,
        |msg, _| call(ep, msg),
        |ms| {
            let _ = syscall::thread_sleep(ms);
        },
        delete_all,
        // The requests that procmgr admitted wait a sleep's device phase out, so
        // the refusals of one that fills it are waited out too.
        || {
            let left = wait.left();
            let again = left.is_zero() && wait.goes_on();
            Some(if again { wait.left() } else { left })
        },
    );
    // The caps of the last attempt, or those the last refusal carried back:
    // the ones procmgr received have stale handles, whose delete the kernel
    // refuses.
    delete_all(msg.caps());
    reply.map_err(|e| {
        if e == SyscallError::WouldBlock as i64
        {
            procmgr_errors::BUSY
        }
        else
        {
            0
        }
    })
}

/// Delete each of `caps`.
fn delete_all(caps: &[u64])
{
    for &cap in caps
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// The code of a reply labelled `code` that did not carry what its request
/// asks, its caps `caps` deleted: `code`, or 0 for a `SUCCESS` of the wrong
/// shape.
fn refused(code: u64, caps: &[u64]) -> u64
{
    delete_all(caps);
    if code == procmgr_errors::SUCCESS
    {
        0
    }
    else
    {
        code
    }
}

/// A copy of the handle or node capability `cap` for one request, which the
/// request moves; 0, the code of a step of sessiond's own, when it cannot be
/// made.
fn copy(cap: u64) -> Result<u64, u64>
{
    syscall::cap_derive(cap, syscall::RIGHTS_EP_SEND).map_err(|_| 0u64)
}

/// Slots one bind of [`observe`] through sessiond's death set takes: the
/// queue's POST copy, and the growth the bind may make of the set
/// (`death_set::DeathSet::bind_with`), a new queue and a replacement wait
/// set with its grant cap.
pub const OBSERVE_SLOTS: u64 = 4;

/// `OBSERVE` on the leader `handle` names: procmgr posts the end of the
/// leader to the queue `queue`, one `ObserverEvent` tagged `key`, and no
/// stop or continue, since the request carries no flags word. A refusal is
/// `InvalidArgument`, which `death_set::DeathSet::bind_with` returns as it
/// is: procmgr's observer takes no node of the queue, so no other queue would
/// take it.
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

/// `CONFIGURE_CREATOR` on the process `handle` names, a view service or the
/// configuration reader: `endpoint`, a SEND the call moves, as its creator
/// endpoint, serving the rounds protocol `rounds`; procmgr's error, or 0 when
/// the call failed.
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

/// `CONFIGURE_NAMESPACE` on the process `handle` names with a copy derived
/// from `root`, so its revoke ends the copy, and no cwd, then
/// `START_PROCESS`; the code `CREATE_FAILED` carries on a failure.
#[inline(never)]
pub fn configure_and_start(handle: u64, root: u64) -> Result<(), u64>
{
    let root = syscall::cap_derive(root, syscall::RIGHTS_EP_SEND).map_err(|_| 0u64)?;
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
    start(handle)
}

/// `START_PROCESS` on the leader `handle` names; the code `CREATE_FAILED`
/// carries on a failure.
#[inline(never)]
pub fn start(handle: u64) -> Result<(), u64>
{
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
/// interrupted: whether procmgr answered it, upon which the process is gone.
#[inline(never)]
pub fn destroy_process(handle: u64) -> bool
{
    let req = IpcMessage::new(procmgr_labels::DESTROY_PROCESS);
    loop
    {
        match call(handle, &req)
        {
            Err(e) if e == SyscallError::Interrupted as i64 =>
            {}
            answer => return answer.is_ok(),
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

/// Slots [`mark_job_root`] and [`state_log_source`] take beyond what they
/// reply: the log source's endpoint, made by the caller and moved by its
/// round, and a round's copy of the handle, which procmgr deletes.
pub const CONFIGURE_TREE_SLOTS: u64 = 2;

/// Configure the tree of the leader `handle` names on the session creator
/// `creator`, which created it: a `CONFIGURE_TREE` round staging the
/// job-root mark, one staging the no-opt-out mark when `opt_out` is
/// [`OptOut::Denied`], one staging the unsealed mark when `unsealed` is
/// [`Unsealed::Allowed`], one stating the log source `log`, then the
/// commit ([`configure_tree`]). The job-root capability the commit replies,
/// or procmgr's code (0 when a call failed or the reply carried no
/// capability).
#[inline(never)]
pub fn mark_job_root(
    creator: u64,
    handle: u64,
    (opt_out, unsealed): (OptOut, Unsealed),
    log: LogSource,
) -> Result<u64, u64>
{
    let staged = [
        Some(TreeRound::JobRoot),
        (opt_out == OptOut::Denied).then_some(TreeRound::NoOptOut),
        (unsealed == Unsealed::Allowed).then_some(TreeRound::Unsealed),
        Some(TreeRound::LogSource(log)),
        Some(TreeRound::Commit),
    ];
    let mut rounds = [TreeRound::Commit; 5];
    let mut count: usize = 0;
    for round in staged.into_iter().flatten()
    {
        if let Some(slot) = rounds.get_mut(count)
        {
            *slot = round;
            count = count.saturating_add(1);
        }
    }
    match configure_tree(creator, handle, rounds.get(..count).unwrap_or_default())
    {
        Ok(0) => Err(0),
        outcome => outcome,
    }
}

/// State the log source `log` of the process `handle` names, which the
/// session creator `creator` created, and commit its tree configuration
/// ([`configure_tree`]): procmgr starts no process created on a session
/// creator or a tree creator before that (`procmgr_labels::TREE_LOG_SOURCE`).
/// procmgr's code, or 0 when a call failed.
#[inline(never)]
pub fn state_log_source(creator: u64, handle: u64, log: LogSource) -> Result<(), u64>
{
    configure_tree(
        creator,
        handle,
        &[TreeRound::LogSource(log), TreeRound::Commit],
    )
    .map(drop)
}

/// Send the `CONFIGURE_TREE` rounds `rounds` for the process `handle`
/// names on the session creator `creator`, each carrying a copy of the
/// handle, which procmgr deletes; a log source's session endpoint is moved
/// to procmgr, or deleted when its round is not sent. The job-root
/// capability a commit that applied the mark replies, or 0 for a commit
/// that applied none; procmgr's code, or 0 when a call failed or a reply was
/// of the wrong shape.
fn configure_tree(creator: u64, handle: u64, rounds: &[TreeRound]) -> Result<u64, u64>
{
    let endpoint = |round: &TreeRound| match *round
    {
        TreeRound::LogSource(LogSource::Session { endpoint, .. }) => Some(endpoint),
        TreeRound::LogSource(LogSource::System)
        | TreeRound::JobRoot
        | TreeRound::Commit
        | TreeRound::NoOptOut
        | TreeRound::Unsealed => None,
    };
    let unsent = |rest: &[TreeRound]| {
        for cap in rest.iter().filter_map(endpoint)
        {
            let _ = syscall::cap_delete(cap);
        }
    };
    for (at, &round) in rounds.iter().enumerate()
    {
        let Ok(copy) = syscall::cap_derive(handle, syscall::RIGHTS_EP_SEND)
        else
        {
            unsent(rounds.get(at..).unwrap_or_default());
            return Err(0);
        };
        let reply = call_moving(creator, &procmgr_labels::tree_round(copy, round));
        let reply = match reply
        {
            Ok(reply) => reply,
            Err(code) =>
            {
                unsent(rounds.get(at.saturating_add(1)..).unwrap_or_default());
                return Err(code);
            }
        };
        match (reply.label, reply.caps(), round)
        {
            (procmgr_errors::SUCCESS, &[], TreeRound::Commit) => return Ok(0),
            (procmgr_errors::SUCCESS, &[root], TreeRound::Commit) => return Ok(root),
            (procmgr_errors::SUCCESS, &[], _) =>
            {}
            (label, caps, _) =>
            {
                unsent(rounds.get(at.saturating_add(1)..).unwrap_or_default());
                return Err(refused(label, caps));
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

/// Whether a session's processes of an app entry whose seal carries
/// `runs-unsealed` may create agents (`procmgr_labels::CREATE_UNSEALED`):
/// the profile's `unsealed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unsealed
{
    /// They may not (`unsealed = no`, the default).
    Denied,
    /// They may: the leader's tree carries the unsealed mark, which no job
    /// root uses.
    Allowed,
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
