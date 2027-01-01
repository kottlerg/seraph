// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/sleeps.rs

//! sessiond's bounds over a system sleep (docs/power-management.md § What a
//! client sees). Each wait of sessiond's that a filesystem driver can hold, on
//! the driver itself, on procmgr or on a view service, is bounded, and the bound
//! counts only time in which no sleep holds the disks: once it has passed,
//! sessiond asks devmgr, waits an open device phase out, and makes the request
//! again with the whole bound from the phase's end. So only what may be made
//! twice waits here. pwrmgr asks sessiond for nothing during a phase, and a
//! shutdown has a thread of its own, so no wait here holds a phase open.

use std::io;
use std::sync::OnceLock;
use std::time::Duration;

use held_disk::{Sleeps, Wait};
use ipc::IpcMessage;
use syscall_abi::SyscallError;

static SLEEPS: OnceLock<Sleeps> = OnceLock::new();

/// Take the `devmgr.phase` seed, before the first file is read; 0 when svcmgr
/// did not resolve it: a server is then given up at its bound whatever holds its
/// disk.
pub fn learn(phase_query: u64)
{
    if phase_query == 0
    {
        std::os::seraph::log!(warn: "no devmgr.phase: a sleep ends what waits for a disk");
    }
    let _ = SLEEPS.set(Sleeps::new(phase_query));
}

/// What sessiond knows of the device phases, and the clock its waits are
/// counted on.
pub fn clock() -> &'static Sleeps
{
    // Set at the start of `main`; until then no phase is known of.
    SLEEPS.get_or_init(|| Sleeps::new(0))
}

/// The wait of a request that begins now and may last `ms`, a device phase not
/// counted.
pub fn wait(ms: u64) -> Wait<'static>
{
    Wait::start(clock(), Duration::from_millis(ms))
}

/// Whether a file operation that failed with `e` may have failed for a held
/// disk: a call unanswered, a walk its server would not admit for a sleep until
/// the time was up, or an answer that the storage failed.
pub fn unread(e: &io::Error) -> bool
{
    matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::Other)
}

/// Call `ep` with `msg`, which carries no capability and may be carried out
/// twice, within `wait`: the reply, or the call's error.
pub fn call(wait: &Wait<'_>, ep: u64, msg: &IpcMessage) -> Result<IpcMessage, i64>
{
    loop
    {
        // SAFETY: current_ipc_buf is the calling thread's registered IPC buffer
        // page (`calls::call`).
        let reply = unsafe {
            ipc::ipc_call_within(
                ep,
                msg,
                std::os::seraph::current_ipc_buf(),
                Some(wait.left()),
            )
        };
        if !matches!(reply, Err(e) if e == SyscallError::WouldBlock as i64) || !wait.goes_on()
        {
            return reply;
        }
    }
}
