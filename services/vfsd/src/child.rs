// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/src/child.rs

//! Starting a process of vfsd's own, and ending it: a filesystem driver
//! ([`crate::driver`]) or the block layer ([`crate::blockd`]).
//!
//! A child starts over one of two paths (`services/vfsd/README.md`
//! § Responsibilities): from the boot module init handed vfsd, while the root
//! filesystem is not mounted ([`Image::Module`]), and from its installed file
//! after it ([`Image::Installed`]), which vfsd walks to and procmgr reads through
//! `CREATE_FROM_FILE`. That read re-enters the root's filesystem driver, and the
//! worker pool absorbs the call, so no thread that serves a request waits in
//! procmgr.
//!
//! Both paths deliver the child's caps through the bootstrap worker, so the
//! starting thread's `reply_tcb` is never clobbered while it serves a caller.

use std::os::seraph::process::ArgvEnvCap;

use ipc::{IpcMessage, procmgr_labels};
use namespace_protocol::NsError;
use ns_client::WalkedFile;

use crate::deadline::{Deadline, FALLTHROUGH_TIMEOUT_MS};
use crate::worker_pool::{BootstrapCaps, BootstrapOrder, CreateFromFileOrder, WorkerPool};
use crate::{VfsdCaps, VfsdRuntime};

/// A program vfsd starts.
#[derive(Clone, Copy, Debug)]
pub struct Program
{
    /// What the log lines call it.
    pub name: &'static str,
    /// Where it is installed: the path vfsd walks to start it from the root
    /// filesystem, and the name its signed object is verified under, whether vfsd
    /// starts it from that file or from the boot module init hands it, a byte copy
    /// of the same file.
    pub path: &'static str,
}

impl Program
{
    /// The program `name`, installed at `path`, which fits a create request's name
    /// block, so a request built with it carries its name. Evaluated in a constant,
    /// a path that does not fit fails the build.
    pub const fn new(name: &'static str, path: &'static str) -> Self
    {
        assert!(path.len() <= procmgr_labels::CREATE_NAME_MAX);
        Self { name, path }
    }
}

/// A boot module init handed vfsd: a program's signed object.
#[derive(Clone, Copy, Debug)]
pub struct BootModule
{
    /// Its Memory cap.
    pub cap: u64,
    /// Its size in bytes, which its cap, covering whole pages, does not give: the
    /// length of the signed object procmgr verifies.
    pub len: u64,
}

/// What a child is started from.
pub enum Image<'a>
{
    /// Its boot module, whose cap stays the caller's.
    Module(BootModule),
    /// Its installed file, read through the mounted root filesystem.
    Installed(&'a VfsdRuntime),
}

/// The child to start.
pub struct Child<'a>
{
    /// What it runs.
    pub program: Program,
    /// Its argv, one string with its terminating NUL. procmgr lists the process
    /// under it, truncated to `svcmgr_labels::NAME_MAX` bytes
    /// (`procmgr_labels::LIST_PROCESSES`).
    pub argv: &'a [u8],
    /// Whether procmgr creates it in the system reserve.
    pub membership: Membership,
    /// `RECV` on its death queue ([`new_death_queue`]); stays the caller's.
    pub death_queue: u64,
}

/// Whether procmgr creates a child in the system reserve.
#[derive(Clone, Copy)]
pub enum Membership
{
    /// A reserve node, created with `CREATE_RESERVE`: the root mount's driver, and the
    /// block layer.
    Reserve,
    /// Outside the reserve: every other mount's driver.
    Outside,
}

impl Membership
{
    /// The create flag the membership asks procmgr for.
    pub const fn create_flag(self) -> u64
    {
        match self
        {
            Self::Reserve => procmgr_labels::CREATE_RESERVE,
            Self::Outside => 0,
        }
    }
}

/// Start `child` from `image` and hand it `give` in its bootstrap round. The wait
/// for the round ends at the child's death or its bound.
///
/// Returns procmgr's process handle for the child once it holds its caps. `give`
/// is spent either way: on `None`, after a warning, none of its caps and no cap
/// derived here is left in vfsd's `CSpace`, and no child runs.
pub fn spawn(
    caps: &VfsdCaps,
    pool: &WorkerPool,
    image: &Image<'_>,
    child: &Child<'_>,
    give: BootstrapCaps,
    ipc_buf: *mut u64,
) -> Option<u64>
{
    let name = child.program.name;
    let Some((badge, badged_creator)) = draw_creator(pool)
    else
    {
        std::os::seraph::log!(warn: "{name} spawn: no creator endpoint for it");
        give.delete();
        return None;
    };
    let order = BootstrapOrder { badge, caps: give };
    // Both paths release the order's caps and `badged_creator` on failure.
    let process = match image
    {
        Image::Module(module) =>
        {
            spawn_via_module(caps, pool, order, *module, badged_creator, child, ipc_buf)
        }
        Image::Installed(rt) => spawn_via_vfs(rt, order, badged_creator, child),
    };
    if process.is_none()
    {
        std::os::seraph::log!(warn: "{name} spawn failed");
    }
    process
}

/// A SEND on the worker-owned bootstrap endpoint with a fresh badge, and the badge.
/// The child receives it as its `creator_endpoint` and fetches its caps through it
/// by the bootstrap protocol; the bootstrap worker finds the order by the badge
/// value. `None` on a derivation or entropy failure.
fn draw_creator(pool: &WorkerPool) -> Option<(u64, u64)>
{
    let badge = ipc::bootstrap::draw_child_badge()?;
    syscall::cap_derive_badge(pool.bootstrap_ep(), syscall::RIGHTS_EP_SEND, badge)
        .ok()
        .map(|cap| (badge, cap))
}

/// Entries a child's death queue holds: procmgr posts the child's end to
/// the relay once, at its reap or destroy, and nothing else posts to it. No
/// thread of the child is bound to the queue: a thread's own end is the
/// process's only when it is the first (`docs/process-lifecycle.md` § Exit
/// reason), so a binding could post a reason procmgr does not give the
/// child, ahead of the relay's.
const DEATH_QUEUE_CAPACITY: u32 = 1;

/// A child's death queue: an event queue with room for the relay's post
/// ([`DEATH_QUEUE_CAPACITY`]) and no death-observer node, since nothing is
/// bound to it. Returns the original, or `None` when the queue cannot be
/// created.
pub fn new_death_queue() -> Option<u64>
{
    let bytes = syscall_abi::event_queue_retype_bytes(u64::from(DEATH_QUEUE_CAPACITY), 0);
    std::os::seraph::object_slab_retype(bytes, |slab| {
        syscall::event_queue_create(slab, DEATH_QUEUE_CAPACITY).ok()
    })
}

/// A `POST`-only derivation of `death_queue`: the relay a create request
/// carries under `CREATE_DEATH_RELAY`, to which procmgr posts the child's
/// end.
pub fn derive_death_relay(death_queue: u64) -> Option<u64>
{
    syscall::cap_derive(death_queue, syscall::RIGHTS_EQ_POST).ok()
}

/// Start a process procmgr created with a death relay
/// ([`derive_death_relay`]).
///
/// `reply_caps` are the caps of the `CREATE_PROCESS` / `CREATE_FROM_FILE`
/// success reply: `[process_handle, child Thread cap]`. Every cap but the
/// process handle is deleted unused: procmgr holds the relay from the create
/// on, so the child's end posts to its death queue whenever it comes. The
/// process handle is returned. A process that cannot be
/// started is destroyed (`DESTROY_PROCESS`) so procmgr does not keep it, and
/// its handle deleted. Returns `None` without any call when the reply
/// carried no process handle.
pub fn start_child(reply_caps: &[u64], ipc_buf: *mut u64) -> Option<u64>
{
    let mut reply = reply_caps.iter().copied();
    let process_handle = reply.next()?;
    for cap in reply
    {
        let _ = syscall::cap_delete(cap);
    }

    let start_msg = IpcMessage::new(procmgr_labels::START_PROCESS);
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer page.
    let start_reply = unsafe { ipc::ipc_call(process_handle, &start_msg, ipc_buf) };
    if matches!(start_reply, Ok(ref r) if r.label == 0)
    {
        return Some(process_handle);
    }
    end_child(process_handle, ipc_buf);
    None
}

/// End the child `process` names ([`destroy`]) and delete the handle. A failure of
/// either is logged.
pub fn end_child(process: u64, ipc_buf: *mut u64)
{
    destroy(process, ipc_buf);
    crate::log_cap_delete("child process handle", process);
}

/// Destroy the child `process` names (`DESTROY_PROCESS`, a no-op for one that
/// exited). A failure is logged.
pub fn destroy(process: u64, ipc_buf: *mut u64)
{
    let destroy = IpcMessage::new(procmgr_labels::DESTROY_PROCESS);
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer page.
    if let Err(code) = unsafe { ipc::ipc_call(process, &destroy, ipc_buf) }
    {
        std::os::seraph::log!(warn: "DESTROY_PROCESS of a child failed, code={code}");
    }
}

/// Boot-module spawn path: register the bootstrap order, then issue
/// `CREATE_PROCESS` directly from main and `START_PROCESS`. Used before the root
/// is mounted, when no installed file is reachable.
///
/// Returns the child's process handle once the child holds its bootstrap
/// caps. On `None` no cap of `bootstrap`, no `badged_creator` and no cap
/// derived from `child`'s death queue is left in vfsd's `CSpace`.
fn spawn_via_module(
    caps: &VfsdCaps,
    pool: &WorkerPool,
    bootstrap: BootstrapOrder,
    module: BootModule,
    badged_creator: u64,
    child: &Child<'_>,
    ipc_buf: *mut u64,
) -> Option<u64>
{
    let Program { name, path } = child.program;
    let module_copy = syscall::cap_derive(module.cap, syscall::RIGHTS_ALL).ok();
    let relay = derive_death_relay(child.death_queue);
    let (Some(module_copy), Some(relay)) = (module_copy, relay)
    else
    {
        for cap in [module_copy, relay].into_iter().flatten()
        {
            let _ = syscall::cap_delete(cap);
        }
        let _ = syscall::cap_delete(badged_creator);
        bootstrap.caps.delete();
        return None;
    };

    let badge = bootstrap.badge;
    // A refused order has its caps released by the pool.
    let Some(handle) = pool.submit_bootstrap(bootstrap)
    else
    {
        let _ = syscall::cap_delete(module_copy);
        let _ = syscall::cap_delete(relay);
        let _ = syscall::cap_delete(badged_creator);
        return None;
    };

    let argv_env = child_argv_env(child);
    let argv_env_flag = if argv_env.is_some()
    {
        procmgr_labels::CREATE_ARGV_ENV
    }
    else
    {
        0
    };
    // Same placement as the installed spawn path (worker.rs): a child runs at
    // vfsd's own level with a matching band ceiling.
    // Caps: [module, creator, argv_env?, relay]; the module's length rides
    // in data word 0, the argv/env header in words 1..5, the module's bundle
    // entry name in the name block after them, and the relay is the last cap
    // (`services/procmgr/docs/ipc-interface.md` § Label 1).
    let label = procmgr_labels::CREATE_PROCESS
        | argv_env_flag
        | child.membership.create_flag()
        | procmgr_labels::CREATE_DEATH_RELAY
        | procmgr_labels::create_sched_bits(
            ipc::sched_policy::FS_DRIVER_PRIORITY,
            ipc::sched_policy::FS_DRIVER_PRIORITY,
        );
    let request = || {
        let builder = IpcMessage::builder(label)
            .word(0, module.len)
            .cap(module_copy)
            .cap(badged_creator);
        match &argv_env
        {
            Some(env) => builder
                .words(procmgr_labels::CREATE_FIRST_WORD, &env.header_words())
                .cap(env.cap()),
            None => builder,
        }
    };
    // The path fits a name block (`Program::new`); a request without one would
    // still carry every cap, for procmgr to refuse and delete.
    let create_msg = procmgr_labels::with_create_name(request(), label, path.as_bytes())
        .unwrap_or_else(request)
        .cap(relay)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let create_reply = unsafe { ipc::ipc_call(caps.procmgr_ep, &create_msg, ipc_buf) };
    // procmgr has copied the env by now, or refused the request.
    if let Some(env) = argv_env
    {
        env.settle(create_reply.as_ref().map_or(0, |r| r.label));
    }
    // A call refused before delivery transfers no cap, and an answered one
    // moved all three unless the kernel refused the transfer, which leaves
    // them vfsd's (docs/ipc-design.md § Message Format): each that moved has
    // a stale handle, whose delete fails closed, and each that did not is
    // deleted.
    let _ = syscall::cap_delete(module_copy);
    let _ = syscall::cap_delete(badged_creator);
    let _ = syscall::cap_delete(relay);
    let Ok(create_reply) = create_reply
    else
    {
        std::os::seraph::log!(warn: "{name} CREATE_PROCESS ipc_call failed");
        pool.abandon_bootstrap(badge, handle);
        return None;
    };
    if create_reply.label != 0
    {
        std::os::seraph::log!(
            warn: "{name} CREATE_PROCESS refused, label={:#x}",
            create_reply.label
        );
        pool.abandon_bootstrap(badge, handle);
        return None;
    }

    if create_reply.caps().is_empty()
    {
        std::os::seraph::log!(warn: "{name} CREATE_PROCESS reply missing caps");
        pool.abandon_bootstrap(badge, handle);
        return None;
    }

    let Some(process) = start_child(create_reply.caps(), ipc_buf)
    else
    {
        std::os::seraph::log!(warn: "{name} START_PROCESS failed");
        pool.abandon_bootstrap(badge, handle);
        return None;
    };

    pool.await_bootstrap(badge, handle, child, process, ipc_buf)
}

/// The argv and env `child` is created with: its name, and vfsd's own level, which
/// every child inherits (`std::os::seraph::log::inherited_level_entry`), as its
/// one env entry while vfsd logs at another level than info. `None`, after a
/// warning, when the cap cannot be built; the child then has no name and logs at
/// info. Both spawn paths use it.
fn child_argv_env(child: &Child<'_>) -> Option<ArgvEnvCap>
{
    let entry = std::os::seraph::log::inherited_level_entry();
    let (env, env_count) = entry.as_deref().map_or((&[][..], 0), |e| (e, 1));
    match ArgvEnvCap::new(child.argv, 1, env, env_count)
    {
        Ok(argv_env) => argv_env,
        Err(e) =>
        {
            std::os::seraph::log!(warn: "{} spawn: argv/env not built, {e}", child.program.name);
            None
        }
    }
}

/// Walk to `program`'s installed file from vfsd's own root, on the calling thread
/// and within one request's bound.
fn walk_to(rt: &VfsdRuntime, program: Program) -> Result<WalkedFile, NsError>
{
    // LOOKUP on each directory the walk passes, READ on the file.
    let rights = u64::from(namespace_protocol::rights::LOOKUP | namespace_protocol::rights::READ);
    Deadline::start(&rt.hold).walk(|| {
        // SAFETY: the calling thread's registered IPC buffer.
        unsafe {
            ns_client::walk_to_file(
                rt.system_root_cap,
                program.path.trim_start_matches('/').as_bytes(),
                rights,
                FALLTHROUGH_TIMEOUT_MS,
                std::os::seraph::current_ipc_buf(),
            )
        }
    })
}

/// Walk to `program`'s installed file once, before anything starts it from there. The
/// root filesystem's driver keeps the node of each entry its service endpoint reached
/// while the entry exists, so the walk of a later start takes no new page of it, which
/// memmgr refuses it while memory is critical
/// (`services/memmgr/docs/memory-pool.md` § Distribution policy, System reserve). A
/// failure is logged.
pub fn warm(rt: &VfsdRuntime, program: Program)
{
    match walk_to(rt, program)
    {
        Ok(walked) => crate::log_cap_delete("walked file cap", walked.file_cap),
        Err(e) =>
        {
            let Program { name, path } = program;
            std::os::seraph::log!(warn: "{name}: {path} not reached, err={e:?}");
        }
    }
}

/// Post-boot spawn path: resolve the program's installed file via vfsd's held
/// namespace cap, then hand the resulting file cap plus size hint to an active
/// worker that issues `CREATE_FROM_FILE` and `START_PROCESS` from
/// outside main. The walk runs on the calling thread (cross-thread to
/// one of vfsd's own namespace dispatchers, so safe); the worker absorbs the
/// procmgr round so a re-entry into vfsd's OPEN does not deadlock the
/// caller's MOUNT reply path.
///
/// Returns the child's process handle once the child holds its bootstrap
/// caps. On `None` no cap of `bootstrap`, no `badged_creator` and no cap
/// derived from `child`'s death queue is left in vfsd's `CSpace`.
fn spawn_via_vfs(
    rt: &VfsdRuntime,
    bootstrap: BootstrapOrder,
    badged_creator: u64,
    child: &Child<'_>,
) -> Option<u64>
{
    let Program { name, path } = child.program;
    let walked = match walk_to(rt, child.program)
    {
        Ok(walked) => walked,
        Err(e) =>
        {
            std::os::seraph::log!(warn: "{name} spawn: {path} not opened, err={e:?}");
            let _ = syscall::cap_delete(badged_creator);
            bootstrap.caps.delete();
            return None;
        }
    };

    // A refused order has every cap it carries released by the pool, and
    // the worker releases them on each of its failure returns.
    let handle = rt.pool.submit_create_from_file(CreateFromFileOrder {
        program: child.program,
        procmgr_ep: rt.caps.procmgr_ep,
        file_cap: walked.file_cap,
        file_size: walked.size,
        badged_creator,
        death_queue: child.death_queue,
        argv_env: child_argv_env(child),
        membership: child.membership,
        bootstrap,
    })?;
    handle.wait()
}
