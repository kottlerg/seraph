// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/scratch.rs

//! A session's scratch node (docs/session-supervision.md § Attribution): a
//! sub-node of the jobs node, whose max is the session-scratch quota
//! (`sessiond_config::launch::scratch_quota`), to which the view service
//! charges the session's `/temp`, its `/runtime` and the in-memory owner
//! storage of a profile that keeps none on disk. The view service charges
//! the leader's `/scratch` to the jobs node itself. sessiond gives the view
//! service a charge-only handle to each in its `INIT` (`crate::view`), and
//! releases the node with the view service, at the session's end.

use sessiond_config::launch;

use crate::{calls, vfsd};

/// Make the session-scratch node under the jobs node `jobs`, whose max is
/// `jobs_max` pages: its handle, or the code `CREATE_FAILED` carries.
pub fn make(jobs: u64, jobs_max: u64) -> Result<u64, u64>
{
    calls::create_child_node(jobs, launch::scratch_quota(jobs_max)).inspect_err(|code| {
        std::os::seraph::log!(warn: "a session-scratch node was not made, code {code:#x}");
    })
}

/// Charge-only handles to the session-scratch node `scratch` and to the
/// jobs node `jobs`, for the view service's `INIT`; the code
/// `CREATE_FAILED` carries, neither left made, when memmgr refuses one.
pub fn charges(scratch: u64, jobs: u64) -> Result<[u64; 2], u64>
{
    let scratch = vfsd::charge_handle(scratch)?;
    match vfsd::charge_handle(jobs)
    {
        Ok(jobs) => Ok([scratch, jobs]),
        Err(code) =>
        {
            let _ = syscall::cap_delete(scratch);
            Err(code)
        }
    }
}

/// Release the session-scratch node `scratch` (0 for none): its charges
/// return as the view service's end gives its pages back.
pub fn release(scratch: u64)
{
    if scratch != 0
    {
        calls::release_node(scratch);
    }
}
