// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/arch/riscv64/sbi_gating.rs

//! Tier 2 (RISC-V): `SYS_SBI_CALL` extension gating.
//!
//! Verifies the two layers of the `SbiControl` gate defined in
//! [capability-model.md](../../../../../docs/capability-model.md) § `SbiControl`
//! (RISC-V only), without triggering an actual firmware action (SRST would
//! reset the machine):
//!
//! 1. **Kernel floor** — TIME, HSM, PMU, SUSP and DBCN are rejected even when
//!    the cap holds every sanctioned right.
//! 2. **Per-extension rights** — SRST through a cap derived without `SBI_RESET`
//!    is rejected, so no reset occurs.
//!
//! The positive SRST path (cap holds `SBI_RESET`) is exercised by the harness's
//! own `sbi_shutdown` at end of run.

use syscall::{cap_delete, cap_derive, sbi_call};
use syscall_abi::SyscallError;

use crate::{TestContext, TestResult};

/// SBI Timer extension ID (kernel-reserved: scheduler timer).
const SBI_EXT_TIME: u64 = 0x5449_4D45;

/// SBI Hart State Management extension ID (kernel-reserved: hart lifecycle).
const SBI_EXT_HSM: u64 = 0x0048_534D;

/// SBI Performance Monitoring Unit extension ID (kernel-reserved: performance
/// counters).
const SBI_EXT_PMU: u64 = 0x0050_4D55;

/// SBI System Suspend extension ID (never forwarded: the caller would choose the
/// physical address the hart resumes at in S-mode).
const SBI_EXT_SUSP: u64 = 0x5355_5350;

/// SBI Debug Console extension ID (never forwarded: its buffer functions name a
/// physical address the firmware reads or writes).
const SBI_EXT_DBCN: u64 = 0x4442_434E;

/// SBI System Reset extension ID (sanctioned, requires `SBI_RESET`).
const SBI_EXT_SRST: u64 = 0x5352_5354;

pub fn run(ctx: &TestContext) -> TestResult
{
    crate::log("sbi_gating: starting");

    if ctx.sbi_control_cap == 0
    {
        return Err("sbi_gating: missing SbiControl cap");
    }

    // ── Kernel floor: reserved extension never forwardable ───────────────────
    if sbi_call(ctx.sbi_control_cap, SBI_EXT_TIME, 0, 0, 0, 0)
        != Err(SyscallError::InvalidArgument as i64)
    {
        return Err("sbi_gating: TIME (reserved) should be rejected with InvalidArgument");
    }

    // ── Kernel floor: a second reserved extension, same rejection ────────────
    if sbi_call(ctx.sbi_control_cap, SBI_EXT_HSM, 0, 0, 0, 0)
        != Err(SyscallError::InvalidArgument as i64)
    {
        return Err("sbi_gating: HSM (reserved) should be rejected with InvalidArgument");
    }

    // ── Kernel floor: PMU, whose counters count every thread on the hart ──────
    // Function 0 is `sbi_pmu_num_counters`, which changes no counter state if
    // the floor lets it through.
    if sbi_call(ctx.sbi_control_cap, SBI_EXT_PMU, 0, 0, 0, 0)
        != Err(SyscallError::InvalidArgument as i64)
    {
        return Err("sbi_gating: PMU (reserved) should be rejected with InvalidArgument");
    }

    // ── Kernel floor: SUSP, whose caller would choose the S-mode resume address ─
    // Function 0 is `sbi_system_suspend`; sleep type 0x7FFF_FFFF is reserved, so
    // firmware refuses it (`SBI_ERR_INVALID_PARAM`, `NotSupported` here) if the
    // floor lets it through, and the hart never suspends.
    if sbi_call(ctx.sbi_control_cap, SBI_EXT_SUSP, 0, 0x7FFF_FFFF, 0, 0)
        != Err(SyscallError::InvalidArgument as i64)
    {
        return Err("sbi_gating: SUSP should be rejected with InvalidArgument");
    }

    // ── Kernel floor: DBCN, whose buffer functions take a physical address ─────
    // Function 1 is `sbi_debug_console_read`; a read of zero bytes moves no
    // byte if the floor lets it through.
    if sbi_call(ctx.sbi_control_cap, SBI_EXT_DBCN, 1, 0, 0, 0)
        != Err(SyscallError::InvalidArgument as i64)
    {
        return Err("sbi_gating: DBCN should be rejected with InvalidArgument");
    }

    // ── Per-extension rights: SRST without SBI_RESET is denied, no reset ──────
    let no_rights =
        cap_derive(ctx.sbi_control_cap, 0).map_err(|_| "sbi_gating: cap_derive(0) failed")?;
    let denied = sbi_call(no_rights, SBI_EXT_SRST, 0, 0, 0, 0);
    let _ = cap_delete(no_rights);
    if denied != Err(SyscallError::InsufficientRights as i64)
    {
        return Err("sbi_gating: SRST without SBI_RESET should fail with InsufficientRights");
    }

    Ok(())
}
