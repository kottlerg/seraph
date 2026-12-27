// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fixtures/leader/src/job.rs

//! The job badges the leader launches its jobs on.
//!
//! A job names an app executable (`/apps/<identifier>/bin/<exec>`), which
//! the leader's view service launches on a job badge the leader mints on its
//! resolver (granted name `viewd.resolver`), with the ceiling `/`, the
//! leader's whole view, and a charge-only handle of a memory node the job's
//! `/scratch` is charged to
//! (services/viewd/docs/launch.md § Jobs and badges). The node is a sub-node
//! of the leader's own, made on first use. A badge is spent by one launch, so
//! each job is minted its own.

use std::io;

use ipc::viewd_labels::{self, Paths};
use ipc::{IpcMessage, memmgr_errors, memmgr_labels, viewd_errors};

use crate::granted;

/// The ceiling of every job a command starts: the root, the leader's whole
/// view.
pub const CEILING: &[u8] = b"/";

/// The memory node the leader's jobs are charged to.
pub struct Jobs
{
    /// The leader's sub-node, made on first use.
    node: Option<u64>,
}

impl Jobs
{
    /// A leader's jobs, with no node made yet.
    pub const fn new() -> Self
    {
        Self { node: None }
    }

    /// Mint a job badge on the leader's resolver, which one launch spends, of
    /// a job with the ceiling `ceiling`, a session path the leader's view holds.
    ///
    /// # Errors
    ///
    /// When the leader holds no resolver, a call fails, or a reply refuses.
    pub fn mint(&mut self, ceiling: &[u8]) -> io::Result<u64>
    {
        let resolver = granted(viewd_labels::RESOLVER_NAME)
            .ok_or_else(|| io::Error::other("no viewd.resolver"))?;
        let paths = Paths::new(&[ceiling]).ok_or_else(|| io::Error::other("the job's ceiling"))?;
        let charge = self.charge()?;
        let reply = call_giving(
            resolver,
            &viewd_labels::job_badge_message(&paths, charge),
            charge,
        )
        .map_err(|e| io::Error::other(format!("JOB_BADGE failed ({e})")))?;
        match (reply.label, reply.caps())
        {
            (viewd_errors::SUCCESS, &[badge]) => Ok(badge),
            (label, _) =>
            {
                delete_caps(&reply);
                Err(io::Error::other(format!("JOB_BADGE replied {label:#x}")))
            }
        }
    }

    /// A charge-only handle of the jobs' node (`NODE_CHARGE_HANDLE`), which
    /// `JOB_BADGE` hands the view service. The node is a sub-node of the
    /// leader's own with no max of its own (`CREATE_SUB_NODE`), made on first
    /// use.
    fn charge(&mut self) -> io::Result<u64>
    {
        let node = if let Some(node) = self.node
        {
            node
        }
        else
        {
            let msg = IpcMessage::builder(memmgr_labels::CREATE_SUB_NODE)
                .word(0, u64::MAX)
                .word(1, 0)
                .build();
            let memmgr = std::os::seraph::startup_info().memmgr_endpoint;
            let node = one_cap(&call(memmgr, &msg, "CREATE_SUB_NODE")?, "CREATE_SUB_NODE")?;
            self.node = Some(node);
            node
        };
        let msg = IpcMessage::new(memmgr_labels::NODE_CHARGE_HANDLE);
        one_cap(
            &call(node, &msg, "NODE_CHARGE_HANDLE")?,
            "NODE_CHARGE_HANDLE",
        )
    }
}

/// The one cap of memmgr's `SUCCESS` reply `reply` to `what`.
fn one_cap(reply: &IpcMessage, what: &str) -> io::Result<u64>
{
    match (reply.label, reply.caps())
    {
        (memmgr_errors::SUCCESS, &[cap]) => Ok(cap),
        (label, _) =>
        {
            delete_caps(reply);
            Err(io::Error::other(format!("{what} replied {label:#x}")))
        }
    }
}

/// The IPC call of `msg` on `cap`, named `what` in its error.
fn call(cap: u64, msg: &IpcMessage, what: &str) -> io::Result<IpcMessage>
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page, which
    // nothing else on the thread uses during the call.
    unsafe { ipc::ipc_call(cap, msg, ipc_buf) }
        .map_err(|e| io::Error::other(format!("{what} failed ({e})")))
}

/// The IPC call of `msg`, which carries `given`, on `cap`. A call that fails
/// may leave `given` with its sender (docs/ipc-design.md § Message Format), so
/// it is deleted here; the stale handle of one that moved names nothing, and
/// its delete is refused.
pub fn call_giving(cap: u64, msg: &IpcMessage, given: u64) -> Result<IpcMessage, i64>
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page, which
    // nothing else on the thread uses during the call.
    let answer = unsafe { ipc::ipc_call(cap, msg, ipc_buf) };
    if answer.is_err()
    {
        let _ = syscall::cap_delete(given);
    }
    answer
}

/// Delete every cap `reply` carries.
pub fn delete_caps(reply: &IpcMessage)
{
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
}
