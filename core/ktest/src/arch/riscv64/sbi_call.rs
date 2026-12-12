// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/arch/riscv64/sbi_call.rs

//! Tier 1 (RISC-V): `SYS_SBI_CALL` forwards to the SBI firmware.

use crate::{TestContext, TestResult};

/// SBI Base extension ID.
const SBI_EXT_BASE: u64 = 0x10;

/// SBI System Reset extension ID, ASCII "SRST".
const SBI_EXT_SRST: u64 = 0x5352_5354;

/// An extension ID in the SBI specification's experimental range
/// (`0x0800_0000` to `0x08FF_FFFF`), which no firmware the harness boots
/// implements.
const SBI_EXT_UNIMPLEMENTED: u64 = 0x08AB_CDEF;

/// `sbi_call(sbi_control_cap, EID=0x10, FID=0, …)` reads the SBI spec version.
/// Verifies the call path: the kernel forwards to SBI and returns a plausible
/// version (major in `0..=3`).
pub fn get_spec_version(ctx: &TestContext) -> TestResult
{
    // FID_GET_SPEC_VERSION = 0 per the SBI base extension.
    let version = syscall::sbi_call(ctx.sbi_control_cap, SBI_EXT_BASE, 0, 0, 0, 0)
        .map_err(|_| "hw::sbi_call_get_spec_version: kernel refused the call")?
        .map_err(|_| "hw::sbi_call_get_spec_version: firmware returned an error")?;
    let major = version >> 24;
    if major > 3
    {
        return Err("hw::sbi_call_get_spec_version: implausible SBI major version");
    }
    Ok(())
}

/// The firmware's value reaches the caller from the secondary return
/// register: a probe of SRST, which the harness's own shutdown uses, reads
/// non-zero, and a probe of an unimplemented extension reads 0, not the
/// register's value on entry (the extension ID argument, `0x10`). The Base
/// reads of `marchid` and `mimpid`, whose values may have their most
/// significant bit set, return the firmware's success.
pub fn probe_and_machine_ids(ctx: &TestContext) -> TestResult
{
    let call = |function: u64, a0: u64| {
        syscall::sbi_call(ctx.sbi_control_cap, SBI_EXT_BASE, function, a0, 0, 0)
    };
    // FID 3 = sbi_probe_extension.
    match call(3, SBI_EXT_SRST)
    {
        Ok(Ok(0)) => return Err("hw::sbi_call_probe_and_machine_ids: SRST probe read 0"),
        Ok(Ok(_)) =>
        {}
        Ok(Err(_)) | Err(_) => return Err("hw::sbi_call_probe_and_machine_ids: SRST probe failed"),
    }
    if call(3, SBI_EXT_UNIMPLEMENTED) != Ok(Ok(0))
    {
        return Err(
            "hw::sbi_call_probe_and_machine_ids: probe of an unimplemented extension not 0",
        );
    }
    // FID 5 = sbi_get_marchid, FID 6 = sbi_get_mimpid.
    for function in [5, 6]
    {
        if !matches!(call(function, 0), Ok(Ok(_)))
        {
            return Err("hw::sbi_call_probe_and_machine_ids: marchid or mimpid read failed");
        }
    }
    Ok(())
}
