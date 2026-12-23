// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fixtures/program-modes/src/relay.rs

//! The relay through which svctest makes procmgr requests as a process of a
//! session, and launches the app children they create into the session's
//! view service (services/fixtures/program-modes/README.md § job leader).
//! Two processes run it:
//!
//! - the job leader: this binary run with no argument, as sessiond starts
//!   the leader of the services layer's `job-leader` profile, the fixtures
//!   set's hidden entry, which sessiond marks a job root. It binds the socket
//!   [`SOCKET`] in its view's `/runtime`, which svctest connects to through
//!   the session's view root (sessiond's `HOLD_ROOTS`), and relays each
//!   request that arrives there. Each child its create makes is the first
//!   process of a job of its own, which it launches into a job of the view
//!   service's (`JOB_BADGE` with an empty ceiling).
//! - the host: the `app` mode's `host` operation, a job's first process the
//!   leader launched. It passes its creator a SEND on an endpoint of its own
//!   ([`HOST_READY`]) and relays each request that arrives there. Each child
//!   its create makes is a member of its job, launched through the job badge
//!   its own launch view grants it (`viewd_labels::JOB_NAME`).
//!
//! A relayed request goes to procmgr on the relay's own procmgr cap, with the
//! words and caps it came with, and procmgr's reply, caps included, goes back.
//! A `CREATE_FROM_APP` that procmgr answers `SUCCESS` is launched first
//! (`LAUNCH_VIEW` granting no path), so the child may start: a launch the
//! view service refuses destroys the child and is answered
//! [`LAUNCH_REFUSED`], with the view service's code in `data[0]`.
//! [`RELAY_LAUNCH`] launches the launcher handle it carries and is answered
//! the view service's code; [`RELAY_INHERIT`], on the host alone, installs
//! the host's own launch view on the child of the launcher handle it carries
//! (`INHERIT_VIEW`) and is answered the view service's code;
//! [`RELAY_EXIT`] is answered and ends the relay,
//! which exits 0. A relay that cannot start, or whose receive fails, exits
//! with a code of its own after a line on stderr.

use ipc::{
    IpcMessage, fs_errors, fs_labels, memmgr_errors, memmgr_labels, procmgr_errors, procmgr_labels,
    viewd_errors, viewd_labels,
};
use std::os::seraph::{
    bootstrap_cap, current_ipc_buf, namespace_lookup_dir, root_dir_cap, startup_info,
};
use std::process::ExitCode;
use std::sync::OnceLock;

/// The name of the socket the job leader binds in its view's `/runtime`.
pub const SOCKET: &str = "job-leader";

/// The label of the host's call that passes its creator the SEND on the
/// endpoint it relays from, its one cap.
pub const HOST_READY: u64 = 10;

/// The answer to a relayed `CREATE_FROM_APP` whose launch the view service
/// refused: `data[0]` its code, or `u64::MAX` when no launch was sent. The
/// relay destroyed the child.
pub const LAUNCH_REFUSED: u64 = 0x1_0000;

/// The order to launch the launcher handle the order carries, its one cap,
/// into the relay's job: answered the view service's code.
pub const RELAY_LAUNCH: u64 = 0x1_0001;

/// The order to end the relay: answered `SUCCESS`, after which the relay
/// exits 0.
pub const RELAY_EXIT: u64 = 0x1_0002;

/// The answer to a request the relay could not pass on: its call to procmgr
/// failed, or an order did not carry its cap, or a [`RELAY_INHERIT`] came
/// to the job leader, whose badge names no launch view.
pub const RELAY_FAILED: u64 = 0x1_0003;

/// The order to install the host's launch view on the child of the launcher
/// handle the order carries, its one cap (`INHERIT_VIEW` on its job
/// badge): answered the view service's code.
pub const RELAY_INHERIT: u64 = 0x1_0004;

/// Exit code: the relay could not start.
const EXIT_SETUP: u8 = 11;

/// Exit code: a receive on the relay's endpoint failed.
const EXIT_RELAY: u8 = 12;

/// The rights asked for on `/runtime`: the walk, the bind of a socket in it,
/// and `STAT` for the socket's cap to carry, since a bind whose socket cap
/// would carry no right is refused.
const RUNTIME_RIGHTS: u64 = (namespace_protocol::rights::LOOKUP
    | namespace_protocol::rights::MUTATE_DIR
    | namespace_protocol::rights::STAT) as u64;

/// The job badges a relay launches on.
enum Badge
{
    /// The job leader's: a new job's badge for each launch, from its
    /// resolver, and the one taken for a launch that did not happen.
    Leader
    {
        resolver: u64, pending: Option<u64>
    },
    /// A job member's: the job badge its launch view grants it.
    Member
    {
        job: u64
    },
}

impl Badge
{
    /// The job badge of the next launch, or the view service's code when
    /// it refused a new job (`JOB_BADGE`).
    fn get(&mut self) -> Result<u64, u64>
    {
        match self
        {
            Self::Member { job }
            | Self::Leader {
                pending: Some(job), ..
            } => Ok(*job),
            Self::Leader { resolver, pending } =>
            {
                let job = job_badge(*resolver)?;
                *pending = Some(job);
                Ok(job)
            }
        }
    }

    /// Note that the launch on the badge [`Self::get`] gave succeeded: a
    /// leader's job badge launches once, so its copy is let go.
    fn launched(&mut self)
    {
        if let Self::Leader { pending, .. } = self
            && let Some(job) = pending.take()
        {
            let _ = syscall::cap_delete(job);
        }
    }
}

/// Print `what` on stderr and return `code`.
fn fail(code: u8, what: &str) -> u8
{
    eprintln!("program-modes relay: {what}");
    code
}

/// The job leader: bind [`SOCKET`] and relay what arrives on it.
pub fn leader() -> ExitCode
{
    match lead()
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => ExitCode::from(code),
    }
}

/// The body of [`leader`].
fn lead() -> Result<(), u8>
{
    let resolver = bootstrap_cap(viewd_labels::RESOLVER_NAME)
        .or_else(|| crate::app::granted_entry(viewd_labels::RESOLVER_NAME))
        .ok_or_else(|| fail(EXIT_SETUP, "no viewd.resolver"))?;
    let runtime = namespace_lookup_dir(root_dir_cap(), "runtime", RUNTIME_RIGHTS)
        .map_err(|e| fail(EXIT_SETUP, &format!("looking up /runtime: {e}")))?;
    let receive = bind(runtime);
    let _ = syscall::cap_delete(runtime);
    serve(
        receive?,
        &mut Badge::Leader {
            resolver,
            pending: None,
        },
    )
}

/// Bind [`SOCKET`] in the directory `runtime`: the receive cap on its
/// endpoint.
fn bind(runtime: u64) -> Result<u64, u8>
{
    let name = SOCKET.as_bytes();
    let len = u64::try_from(name.len()).map_err(|_| fail(EXIT_SETUP, "the socket's name"))?;
    let msg = IpcMessage::builder(fs_labels::FS_BIND | (len << 16))
        .bytes(0, name)
        .build();
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(runtime, &msg, current_ipc_buf()) }
        .map_err(|e| fail(EXIT_SETUP, &format!("FS_BIND failed ({e})")))?;
    match (reply.label, reply.caps())
    {
        (fs_errors::SUCCESS, &[node, receive]) =>
        {
            let _ = syscall::cap_delete(node);
            Ok(receive)
        }
        (label, caps) =>
        {
            for &cap in caps
            {
                let _ = syscall::cap_delete(cap);
            }
            Err(fail(EXIT_SETUP, &format!("FS_BIND replied {label:#x}")))
        }
    }
}

/// The `app` mode's `host` operation: pass the creator a SEND on an
/// endpoint of its own ([`HOST_READY`]) and relay what arrives there.
pub fn host() -> Result<(), u8>
{
    let creator = startup_info().creator_endpoint;
    if creator == 0
    {
        return Err(fail(EXIT_SETUP, "host: no creator endpoint"));
    }
    let job = crate::app::granted_entry(viewd_labels::JOB_NAME)
        .ok_or_else(|| fail(EXIT_SETUP, "host: no viewd.job in the granted table"))?;
    let endpoint = std::os::seraph::create_endpoint()
        .ok_or_else(|| fail(EXIT_SETUP, "host: creating its endpoint failed"))?;
    let send = syscall::cap_derive(endpoint, syscall::RIGHTS_EP_SEND_GRANT)
        .map_err(|e| fail(EXIT_SETUP, &format!("host: deriving its SEND failed ({e})")))?;
    let msg = IpcMessage::builder(HOST_READY).cap(send).build();
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let answer = unsafe { ipc::ipc_call(creator, &msg, current_ipc_buf()) };
    // A moved cap's handle is stale, and one a failed call left here is freed.
    let _ = syscall::cap_delete(send);
    let answer =
        answer.map_err(|e| fail(EXIT_SETUP, &format!("host: the ready call failed ({e})")))?;
    for &cap in answer.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    serve(endpoint, &mut Badge::Member { job })
}

/// Relay what arrives on `receive`, launching on `badge`, until
/// [`RELAY_EXIT`].
fn serve(receive: u64, badge: &mut Badge) -> Result<(), u8>
{
    let ipc_buf = current_ipc_buf();
    loop
    {
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        let msg = unsafe { ipc::ipc_recv(receive, ipc_buf) }
            .map_err(|e| fail(EXIT_RELAY, &format!("receive failed ({e})")))?;
        let exit = msg.label == RELAY_EXIT;
        let answer = match msg.label
        {
            RELAY_EXIT => IpcMessage::new(procmgr_errors::SUCCESS),
            RELAY_LAUNCH => launch_order(&msg, badge),
            RELAY_INHERIT => inherit_order(&msg, badge),
            _ => relay(&msg, badge),
        };
        // SAFETY: as above; the receive left a reply pending.
        if unsafe { ipc::ipc_reply(&answer, ipc_buf) }.is_err()
        {
            // The caps a failed reply did not move are freed.
            for &cap in answer.caps()
            {
                let _ = syscall::cap_delete(cap);
            }
        }
        if exit
        {
            return Ok(());
        }
    }
}

/// `msg` again, its label, words and caps, as a message of the relay's
/// own.
fn copy_of(msg: &IpcMessage) -> IpcMessage
{
    msg.caps()
        .iter()
        .fold(
            IpcMessage::builder(msg.label).words(0, msg.words()),
            |builder, &cap| builder.cap(cap),
        )
        .build()
}

/// Send the request `msg` to procmgr and launch the child of a
/// `CREATE_FROM_APP` it answers `SUCCESS`: the answer to relay.
fn relay(msg: &IpcMessage, badge: &mut Badge) -> IpcMessage
{
    let request = copy_of(msg);
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let reply = match unsafe {
        ipc::ipc_call(startup_info().procmgr_endpoint, &request, current_ipc_buf())
    }
    {
        Ok(reply) => reply,
        Err(e) =>
        {
            for &cap in request.caps()
            {
                let _ = syscall::cap_delete(cap);
            }
            eprintln!(
                "program-modes relay: the call of label {:#x} failed ({e})",
                msg.label
            );
            return IpcMessage::new(RELAY_FAILED);
        }
    };
    let create =
        msg.label & procmgr_labels::CREATE_APP_OPCODE_MASK == procmgr_labels::CREATE_FROM_APP;
    if let (true, procmgr_errors::SUCCESS, &[handle]) = (create, reply.label, reply.caps())
    {
        let code = match syscall::cap_derive(handle, syscall::RIGHTS_EP_SEND_GRANT)
        {
            Ok(copy) => launch(badge, copy),
            Err(_) => u64::MAX,
        };
        if code != viewd_errors::SUCCESS
        {
            destroy(handle);
            return IpcMessage::builder(LAUNCH_REFUSED).word(0, code).build();
        }
    }
    copy_of(&reply)
}

/// The [`RELAY_LAUNCH`] order `msg`: the view service's code, as the
/// answer.
fn launch_order(msg: &IpcMessage, badge: &mut Badge) -> IpcMessage
{
    match msg.caps()
    {
        &[launcher] => IpcMessage::new(launch(badge, launcher)),
        caps =>
        {
            for &cap in caps
            {
                let _ = syscall::cap_delete(cap);
            }
            IpcMessage::new(RELAY_FAILED)
        }
    }
}

/// The [`RELAY_INHERIT`] order `msg`: the view service's code, as the
/// answer.
fn inherit_order(msg: &IpcMessage, badge: &Badge) -> IpcMessage
{
    match (msg.caps(), badge)
    {
        (&[launcher], &Badge::Member { job }) =>
        {
            let Some(request) = viewd_labels::inherit_view_message(None, launcher)
            else
            {
                let _ = syscall::cap_delete(launcher);
                return IpcMessage::new(RELAY_FAILED);
            };
            // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
            let answer = unsafe { ipc::ipc_call(job, &request, current_ipc_buf()) };
            // The view service deletes the handle on every path; one a failed
            // call left here is freed.
            let _ = syscall::cap_delete(launcher);
            IpcMessage::new(answer.map_or(u64::MAX, |reply| {
                for &cap in reply.caps()
                {
                    let _ = syscall::cap_delete(cap);
                }
                reply.label
            }))
        }
        (caps, _) =>
        {
            for &cap in caps
            {
                let _ = syscall::cap_delete(cap);
            }
            IpcMessage::new(RELAY_FAILED)
        }
    }
}

/// `LAUNCH_VIEW` of the child whose launcher handle `launcher` copies,
/// granting no path, on the job badge `badge` gives: the view service's
/// code, `u64::MAX` when the call failed. `launcher` is gone afterwards.
fn launch(badge: &mut Badge, launcher: u64) -> u64
{
    let job = match badge.get()
    {
        Ok(job) => job,
        Err(code) =>
        {
            let _ = syscall::cap_delete(launcher);
            return code;
        }
    };
    let Some(msg) = viewd_labels::Paths::new(&[])
        .and_then(|paths| viewd_labels::launch_view_message(&paths, None, launcher))
    else
    {
        let _ = syscall::cap_delete(launcher);
        return u64::MAX;
    };
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let answer = unsafe { ipc::ipc_call(job, &msg, current_ipc_buf()) };
    // The view service deletes the handle on every path; one a failed call
    // left here is freed.
    let _ = syscall::cap_delete(launcher);
    let code = answer.map_or(u64::MAX, |reply| {
        for &cap in reply.caps()
        {
            let _ = syscall::cap_delete(cap);
        }
        reply.label
    });
    if code == viewd_errors::SUCCESS
    {
        badge.launched();
    }
    code
}

/// Call memmgr's `target` with `msg` for one cap: the cap of a `SUCCESS`
/// reply, `None` otherwise, every other cap of the reply deleted.
fn memmgr_cap(target: u64, msg: &IpcMessage) -> Option<u64>
{
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(target, msg, current_ipc_buf()) }.ok()?;
    match (reply.label, reply.caps())
    {
        (memmgr_errors::SUCCESS, &[cap]) => Some(cap),
        (_, caps) =>
        {
            for &cap in caps
            {
                let _ = syscall::cap_delete(cap);
            }
            None
        }
    }
}

/// A charge-only handle (`NODE_CHARGE_HANDLE`) of the node every job's
/// `/scratch` is charged to: a sub-node of the relay's own with no max of
/// its own (`CREATE_SUB_NODE`), made on first use, whose handle state lives
/// as the relay does.
fn job_charge() -> Option<u64>
{
    static NODE: OnceLock<u64> = OnceLock::new();
    let node = if let Some(&node) = NODE.get()
    {
        node
    }
    else
    {
        let msg = IpcMessage::builder(memmgr_labels::CREATE_SUB_NODE)
            .word(0, u64::MAX)
            .word(1, 0)
            .build();
        let node = memmgr_cap(startup_info().memmgr_endpoint, &msg)?;
        *NODE.get_or_init(|| node)
    };
    memmgr_cap(node, &IpcMessage::new(memmgr_labels::NODE_CHARGE_HANDLE))
}

/// A new job's badge, with an empty ceiling and its `/scratch` charged
/// through [`job_charge`], from the leader's resolver `resolver`
/// (`JOB_BADGE`), or the view service's code.
fn job_badge(resolver: u64) -> Result<u64, u64>
{
    let Some(paths) = viewd_labels::Paths::new(&[])
    else
    {
        return Err(u64::MAX);
    };
    let charge = job_charge().ok_or(u64::MAX)?;
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let reply = unsafe {
        ipc::ipc_call(
            resolver,
            &viewd_labels::job_badge_message(&paths, charge),
            current_ipc_buf(),
        )
    };
    // A handle the call moved has a stale slot, whose delete is refused; one
    // a failed call left here is freed.
    let _ = syscall::cap_delete(charge);
    let reply = reply.map_err(|_| u64::MAX)?;
    match (reply.label, reply.caps())
    {
        (viewd_errors::SUCCESS, &[job]) => Ok(job),
        (label, caps) =>
        {
            for &cap in caps
            {
                let _ = syscall::cap_delete(cap);
            }
            Err(
                if label == viewd_errors::SUCCESS
                {
                    u64::MAX
                }
                else
                {
                    label
                },
            )
        }
    }
}

/// Destroy the child whose launcher handle is `handle`, and let the handle
/// go.
fn destroy(handle: u64)
{
    let msg = IpcMessage::new(procmgr_labels::DESTROY_PROCESS);
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let _ = unsafe { ipc::ipc_call(handle, &msg, current_ipc_buf()) };
    let _ = syscall::cap_delete(handle);
}
