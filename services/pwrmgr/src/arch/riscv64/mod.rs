// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/pwrmgr/src/arch/riscv64/mod.rs

//! RISC-V platform shutdown and reboot via the SBI SRST extension, and the
//! authority of its sleep, SBI SUSP.
//!
//! pwrmgr owns the actuation; devmgr owns the `SbiControl` authority. At
//! startup pwrmgr asks devmgr for a derivation of it with the Reset
//! and Suspend rights via [`devmgr_labels::QUERY_SHUTDOWN_DEVICE`], then
//! forwards an SBI `system_reset` call through the kernel to M-mode firmware;
//! the kernel's sleep call takes it too. The
//! `SbiControl` cap gates kernel-side acceptance; pwrmgr's cap-gating
//! gates the userspace IPC. acpid serves no power request on RISC-V; its
//! `acpid.power` seed is for the power button ([`crate::power_button`]) and
//! the sleep ([`crate::system_sleep`]).

use crate::caps::Bootstrap;
use ipc::{IpcMessage, devmgr_errors, devmgr_labels, reply};

const SBI_EXT_SRST: u64 = 0x5352_5354; // "SRST" in ASCII.
const SBI_SRST_RESET: u64 = 0; // function 0: system_reset
const SRST_TYPE_SHUTDOWN: u64 = 0;
const SRST_TYPE_COLD_REBOOT: u64 = 1;
const SRST_REASON_NONE: u64 = 0;

/// The most a power-off's platform call takes: it is a system call, which
/// waits on no process.
pub(crate) const ACTUATION_BOUND_MS: u32 = 0;

/// The bound on the one devmgr call, made at startup, from the send to the
/// reply, in milliseconds. A time bound that bounds no capacity: devmgr answers
/// from a capability it holds, so a live one answers far within it, and one
/// that does not leaves pwrmgr serving without an actuator instead of never
/// serving.
const DEVMGR_CALL_TIMEOUT_MS: u32 = 30_000;

/// Resolved shutdown actuation state: a derivation of devmgr's `SbiControl` cap
/// with the Reset and Suspend rights, acquired once at startup and held for
/// pwrmgr's lifetime.
#[derive(Clone, Copy)]
pub struct Actuator
{
    sbi_control_cap: u64,
}

/// Resolve the SBI authority from devmgr through the
/// `devmgr.shutdown` seed, which is then deleted. Returns `None` if the seed
/// is absent, the query fails or is not answered within
/// [`DEVMGR_CALL_TIMEOUT_MS`], or devmgr's reply is not the one capability:
/// the reply gate then deletes what it delivered.
pub fn resolve(bootstrap: &Bootstrap, ipc_buf: *mut u64) -> Option<Actuator>
{
    let registry = bootstrap.devmgr_shutdown;
    if registry == 0
    {
        return None;
    }
    let msg = IpcMessage::new(devmgr_labels::QUERY_SHUTDOWN_DEVICE);
    // SAFETY: `ipc_buf` is the kernel-registered per-thread IPC buffer.
    let reply = unsafe { ipc::ipc_call_timeout(registry, &msg, ipc_buf, DEVMGR_CALL_TIMEOUT_MS) };
    let _ = syscall::cap_delete(registry);
    let reply = match reply
    {
        Ok(reply) => reply,
        Err(e) =>
        {
            std::os::seraph::log!(error: "QUERY_SHUTDOWN_DEVICE failed, err={e}");
            return None;
        }
    };
    let refusals = [devmgr_errors::NO_DEVICE, devmgr_errors::INVALID_REQUEST];
    match reply::take::<0, 1>(&reply, &refusals)
    {
        Ok(([], [sbi_control_cap])) => Some(Actuator { sbi_control_cap }),
        Err(fault) =>
        {
            std::os::seraph::log!(error: "QUERY_SHUTDOWN_DEVICE gave no capability: {fault}");
            None
        }
    }
}

/// The core-death power-off: the same `SbiControl` derivation, which the
/// SRST call needs alone.
pub struct PowerOff
{
    sbi_control_cap: u64,
}

impl PowerOff
{
    /// The authority of the kernel's sleep call: the derivation's Suspend right.
    pub fn sleep_authority(&self) -> u64
    {
        self.sbi_control_cap
    }
}

/// The core-death power-off from `actuator`, the SRST authority resolved at
/// startup; `None` without one.
pub fn resolve_power_off(actuator: Option<&Actuator>, _ipc_buf: *mut u64) -> Option<PowerOff>
{
    actuator.map(|act| PowerOff {
        sbi_control_cap: act.sbi_control_cap,
    })
}

/// Power off at once: SBI SRST shutdown through the kernel. Allocates,
/// logs and calls nothing; returns only when the kernel or the firmware
/// refuses the call, and the caller then takes the ordinary shutdown.
pub fn power_off_now(power_off: &PowerOff)
{
    let _ = syscall::sbi_call(
        power_off.sbi_control_cap,
        SBI_EXT_SRST,
        SBI_SRST_RESET,
        SRST_TYPE_SHUTDOWN,
        SRST_REASON_NONE,
        0,
    );
}

/// Attempt SBI SRST shutdown. Logs and returns on failure. The flush pwrmgr
/// waited on before it is the whole of an orderly end here: no service runs
/// between it and the call.
pub fn shutdown(act: &Actuator, _flush: ipc::log_flush::Flush, _ipc_buf: *mut u64)
{
    sbi_reset(*act, SRST_TYPE_SHUTDOWN, "shutdown");
}

/// Attempt SBI SRST cold reboot. Logs and returns on failure, as
/// [`shutdown`] does.
pub fn reboot(act: &Actuator, _flush: ipc::log_flush::Flush, _ipc_buf: *mut u64)
{
    sbi_reset(*act, SRST_TYPE_COLD_REBOOT, "reboot");
}

/// Issue SBI `system_reset` of `reset_type` through the kernel. Does not
/// return when the platform resets. Logs and returns when the kernel or
/// firmware rejects the call, and, after [`crate::await_reset`]'s grace,
/// when the call returned success but the platform kept running (SRST does
/// not return on success, so that is a firmware failure too).
fn sbi_reset(act: Actuator, reset_type: u64, op: &str)
{
    let result = syscall::sbi_call(
        act.sbi_control_cap,
        SBI_EXT_SRST,
        SBI_SRST_RESET,
        reset_type,
        SRST_REASON_NONE,
        0,
    );
    match result
    {
        Ok(Ok(_)) => crate::await_reset(op),
        Ok(Err(sbi_err)) =>
        {
            std::os::seraph::log!(error: "{op} refused by firmware, sbi_err={sbi_err}");
        }
        Err(e) => std::os::seraph::log!(error: "{op} failed, err={e}"),
    }
}
