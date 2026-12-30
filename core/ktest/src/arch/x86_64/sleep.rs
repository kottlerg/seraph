// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/arch/x86_64/sleep.rs

//! The x86-64 half of `unit::system_sleep`: the authority is an `IoPort` or
//! `Mmio` capability over the sleep control register, `PM1a_CNT_BLK` on the
//! machines ktest runs on, which all have fixed ACPI hardware.

use init_protocol::{CapType, InitInfo};
use syscall::{RIGHTS_MMIO_MAP, cap_delete, cap_derive};
use syscall_abi::SyscallError;

use super::{acpi_shutdown, ioport};
use crate::{TestContext, TestResult};

/// Operands with a bit set outside `SLP_TYPa` (bits 0 to 2) and `SLP_TYPb`
/// (bits 8 to 10).
pub const MALFORMED_OPERANDS: &[u64] = &[1 << 3, 1 << 11, 1 << 63];

/// Whether the kernel's entry refuses every sleep: it does, for want of a resume path
/// (#1934), so `integration::system_sleep::wakes` is not registered.
pub const ENTRY_REFUSES: bool = true;

/// Every `IoPort` right but the one a sleep needs: `Use` is the only one.
pub const RIGHTS_WITHOUT_SLEEP: u64 = 0;

/// The root `IoPort` capability, which covers every port.
pub fn authority(_ctx: &TestContext) -> Option<u64>
{
    ioport::root_cap()
}

/// The port of the sleep control register the FADT names.
fn control_port(ctx: &TestContext) -> Option<u16>
{
    // SAFETY: the kernel maps the read-only InitInfo page at init_info_va for
    // ktest's lifetime.
    let info: &'static InitInfo = unsafe { &*(ctx.init_info_va as *const InitInfo) };
    acpi_shutdown::pm1a_control(info)
}

/// Whether the machine can sleep: its FADT names `PM1a_CNT_BLK`, beside which
/// ACPI requires the FACS, the kernel's other need.
pub fn can_sleep(ctx: &TestContext) -> bool
{
    control_port(ctx).is_some()
}

/// The refusals of a capability that does not cover the whole register: the
/// ports beside it, its first byte alone, and an `Mmio` capability, whose
/// addresses are not ports; and of an `Mmio` capability that may not write.
/// One over exactly the register passes the check, and the call ends at the
/// entry.
pub fn refusals(ctx: &TestContext) -> TestResult
{
    let insufficient = Err(SyscallError::InsufficientRights as i64);
    if let Some(mmio) = crate::unit::hw::boot_caps(ctx, CapType::Mmio).next()
    {
        let read_only = cap_derive(mmio.slot, RIGHTS_MMIO_MAP)
            .map_err(|_| "system_sleep: cap_derive of an Mmio cap failed")?;
        let refused = syscall::system_sleep(read_only, 0);
        cap_delete(read_only).ok();
        if refused != insufficient
        {
            return Err("system_sleep: an Mmio cap that may not write was not refused");
        }
    }
    let Some(port) = control_port(ctx)
    else
    {
        crate::log("system_sleep: no PM1a_CNT_BLK, so no range is checked against it");
        return Ok(());
    };
    if let Some(mmio) = crate::unit::hw::boot_caps(ctx, CapType::Mmio).next()
        && syscall::system_sleep(mmio.slot, 0) != insufficient
    {
        return Err("system_sleep: an Mmio cap was taken for a register that is a port");
    }
    let over = |first: u16, count: u16| {
        let cap = ioport::derive_ports(first, count)
            .ok_or("system_sleep: deriving the register's ports failed")?;
        let ret = syscall::system_sleep(cap, 0);
        cap_delete(cap).ok();
        Ok::<_, &'static str>(ret)
    };
    if over(port, 1)? != insufficient || over(port.saturating_add(2), 2)? != insufficient
    {
        return Err("system_sleep: a range that misses part of the register was not refused");
    }
    if over(port, 2)? != Err(SyscallError::NotSupported as i64)
    {
        return Err("system_sleep: a range of exactly the register was refused");
    }
    Ok(())
}

/// The operand of a sleep the machine enters: none yet ([`ENTRY_REFUSES`]).
pub fn wake_operand(_ctx: &TestContext) -> Result<u64, &'static str>
{
    Err(NO_WAKE)
}

/// Why nothing here wakes a machine.
const NO_WAKE: &str = "system_sleep: x86-64 has no resume path";

/// The alarm that wakes the machine: none yet ([`ENTRY_REFUSES`]), so the type has no
/// value.
pub enum Alarm {}

#[expect(
    clippy::unused_self,
    reason = "the riscv64 half, which shares the signatures, has a device"
)]
impl Alarm
{
    /// The RTC's ISA line.
    pub const LINE: u32 = 8;
    /// The mode of its line.
    pub const MODE: u64 = 0;
    /// Whether the line stays asserted from the alarm until [`quiet`](Self::quiet).
    pub const ASSERTS: bool = false;

    /// No alarm.
    pub fn new(_ctx: &TestContext) -> Result<Self, &'static str>
    {
        Err(NO_WAKE)
    }

    /// The clock of the alarm (ms).
    pub fn now_ms(&self) -> u64
    {
        0
    }

    /// Assert the line in `lead_ms` from now.
    pub fn set(&self, _lead_ms: u64) {}

    /// Drop the alarm and lower the line.
    pub fn quiet(&self) {}
}
