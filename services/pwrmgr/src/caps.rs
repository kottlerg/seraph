// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/pwrmgr/src/caps.rs

//! Bootstrap for pwrmgr.
//!
//! pwrmgr is a svcmgr-launched provider. Its bootstrap round (served by
//! svcmgr's provider path) delivers:
//!
//! * `caps[0]` = pwrmgr's own service endpoint (RECV; the SHUTDOWN, REBOOT and
//!   SUSPEND receive end). svcmgr holds the persistent source and publishes
//!   `pwrmgr.shutdown` and `pwrmgr.suspend`, and in an svctest or test image
//!   `pwrmgr.deny` and `pwrmgr.shutdown.test`, SENDs against it.
//! * `caps[1]` = `REGISTRY_QUERY_AUTHORITY | SHUTDOWN_DEVICE_AUTHORITY`-badged
//!   SEND on devmgr's registry endpoint (the `devmgr.shutdown` seed), through
//!   which the RISC-V arch module acquires the SBI shutdown and sleep authority.
//! * `caps[2]` = `POWER_AUTHORITY`-badged SEND on acpid's service endpoint
//!   (the `acpid.power` seed), through which pwrmgr waits for the power
//!   button and the x86-64 arch module reaches the ACPI sleep and reset
//!   registers.
//! * `caps[3]` = `LOG_FLUSH_AUTHORITY`-badged SEND on logd's master log
//!   endpoint (the `logd.flush` seed), through which pwrmgr waits for the
//!   log to be written before it powers off or resets
//!   (`services/logd/docs/ipc-interface.md` § Flush barrier).
//! * `caps[4]` = `SHUTDOWN_AUTHORITY`-badged SEND on sessiond's shutdown
//!   endpoint (the `sessiond.shutdown` seed), through which pwrmgr ends every
//!   operator session before a requested power-off or reset
//!   (`ipc::sessiond_labels::END_SESSIONS`).
//! * `caps[5]` = `SLEEP_AUTHORITY`-badged SEND on devmgr's registry endpoint
//!   (the `devmgr.sleep` seed), through which pwrmgr takes the drivers into a
//!   system sleep and back, one step at a time
//!   (`ipc::devmgr_labels::SLEEP_STEP`).
//! * `caps[6]` = a receive-only derivation of the core-death queue, which
//!   the death observers of svcmgr's, memmgr's and procmgr's main threads and
//!   address spaces post to and which svcmgr serves the shutdown actuator
//!   after its seeds; an entry on it is a core death (docs/supervision.md
//!   § Core Set and System Death).
//!
//! The target's arch module ([`crate::arch::current`]) acquires the hardware
//! cap it holds for the core-death power-off and the sleep call through one of
//! the first two seeds: `acpid.power` on x86-64, which deletes
//! `devmgr.shutdown` unused, and `devmgr.shutdown` on RISC-V, which deletes it
//! after that.

use std::os::seraph::StartupInfo;

/// Caps delivered to pwrmgr by svcmgr's provider bootstrap round.
pub struct Bootstrap
{
    /// pwrmgr's service endpoint (RECV). Zero if the round was empty.
    pub service_ep: u64,
    /// The `devmgr.shutdown` seed. Zero if absent.
    pub devmgr_shutdown: u64,
    /// The `acpid.power` seed. Zero if absent.
    pub acpid_power: u64,
    /// The `logd.flush` seed. Zero if absent.
    pub log_flush: u64,
    /// The `sessiond.shutdown` seed. Zero if absent.
    pub sessions: u64,
    /// The `devmgr.sleep` seed. Zero if absent.
    pub devmgr_sleep: u64,
    /// The receive-only derivation of the core-death queue. Zero if absent.
    pub core_death: u64,
}

/// Drain the provider bootstrap rounds from `creator_endpoint`.
pub fn request_bootstrap(info: &StartupInfo, ipc_buf: *mut u64) -> Option<Bootstrap>
{
    let creator = info.creator_endpoint;
    if creator == 0
    {
        return None;
    }
    // SAFETY: `ipc_buf` is the kernel-registered per-thread IPC buffer.
    // Only the present caps ride, named by each round's presence word; an
    // absent slot decodes as `0`.
    let [
        service_ep,
        devmgr_shutdown,
        acpid_power,
        log_flush,
        sessions,
        devmgr_sleep,
        core_death,
    ] = unsafe { ipc::bootstrap::request_slots::<7>(creator, ipc_buf) }.ok()?;
    Some(Bootstrap {
        service_ep,
        devmgr_shutdown,
        acpid_power,
        log_flush,
        sessions,
        devmgr_sleep,
        core_death,
    })
}
