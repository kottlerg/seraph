// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/arch/riscv64/sleep.rs

//! The RISC-V half of `unit::system_sleep`: the authority is an `SbiControl`
//! capability with the `Suspend` right, and the machine can sleep where its
//! firmware offers the SBI System Suspend extension (SUSP).

use syscall::{RIGHTS_SBI_BASE, RIGHTS_SBI_RESET, sbi_call};

use crate::{TestContext, TestResult};

/// SBI Base extension ID.
const SBI_EXT_BASE: u64 = 0x10;
/// Base function `sbi_probe_extension`.
const SBI_PROBE_EXTENSION: u64 = 3;
/// SBI System Suspend extension ID.
const SBI_EXT_SUSP: u64 = 0x5355_5350;

/// Operands with a bit set: the call takes none.
pub const MALFORMED_OPERANDS: &[u64] = &[1, 1 << 63];

/// Every `SbiControl` right but `Suspend`.
pub const RIGHTS_WITHOUT_SLEEP: u64 = RIGHTS_SBI_RESET | RIGHTS_SBI_BASE;

/// The root `SbiControl` capability, when the kernel minted one.
pub fn authority(ctx: &TestContext) -> Option<u64>
{
    (ctx.sbi_control_cap != 0).then_some(ctx.sbi_control_cap)
}

/// Whether the machine can sleep: its firmware offers SUSP. The bundled
/// `OpenSBI` does on a launch with `cargo xtask run --suspend` alone.
pub fn can_sleep(ctx: &TestContext) -> bool
{
    let probe = sbi_call(
        ctx.sbi_control_cap,
        SBI_EXT_BASE,
        SBI_PROBE_EXTENSION,
        SBI_EXT_SUSP,
        0,
        0,
    );
    matches!(probe, Ok(Ok(offered)) if offered != 0)
}

/// No refusal of its own: the capability covers no range.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the x86-64 half, which shares the signature, can fail"
)]
pub fn refusals(_ctx: &TestContext) -> TestResult
{
    Ok(())
}
