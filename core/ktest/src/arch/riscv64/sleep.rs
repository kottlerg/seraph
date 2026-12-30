// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/arch/riscv64/sleep.rs

//! The RISC-V half of `unit::system_sleep` and `integration::system_sleep`: the
//! authority is an `SbiControl` capability with the `Suspend` right, and the machine
//! can sleep where its firmware offers the SBI System Suspend extension (SUSP). The
//! alarm of QEMU's Goldfish RTC wakes it.

use init_protocol::CapType;
use syscall::{
    RIGHTS_ALL, RIGHTS_SBI_BASE, RIGHTS_SBI_RESET, RIGHTS_SBI_SUSPEND, cap_delete, cap_derive,
    cap_derive_range, mem_unmap, sbi_call,
};
use syscall_abi::IRQ_MODE_LEVEL;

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

/// Whether the kernel has a way to sleep, and so looks at the lines: exactly where the
/// machine can sleep.
pub fn looks_at_lines(ctx: &TestContext) -> bool
{
    can_sleep(ctx)
}

/// A capability with the `Suspend` right alone.
pub fn narrowest_authority(ctx: &TestContext) -> Option<u64>
{
    cap_derive(authority(ctx)?, RIGHTS_SBI_SUSPEND).ok()
}

/// An operand on which the machine stays awake: none, since the call takes one operand.
pub fn ignored_operand(_ctx: &TestContext) -> Option<u64>
{
    None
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

/// The operand of a sleep the machine enters: 0, the only one.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the x86-64 half, which shares the signature, can fail"
)]
pub fn wake_operand(_ctx: &TestContext) -> Result<u64, &'static str>
{
    Ok(0)
}

/// Physical address of the Goldfish RTC's register page on QEMU's virt machine.
const RTC_PHYS: u64 = 0x10_1000;
/// Scratch VA it is mapped at (crate docs § Scratch VAs).
const RTC_VA: u64 = 0x1_7900_0000;
const PAGE: u64 = 0x1000;

/// Registers of the RTC. A read of `TIME_LOW` latches `TIME_HIGH`, and a write of
/// `ALARM_LOW` arms the alarm with the `ALARM_HIGH` written before it; both are times in
/// nanoseconds.
const TIME_LOW: u64 = 0x00;
const TIME_HIGH: u64 = 0x04;
const ALARM_LOW: u64 = 0x08;
const ALARM_HIGH: u64 = 0x0C;
const IRQ_ENABLED: u64 = 0x10;
const CLEAR_ALARM: u64 = 0x14;
const CLEAR_INTERRUPT: u64 = 0x1C;

const NS_PER_MS: u64 = 1_000_000;

/// The low and the high half of `value`.
#[expect(
    clippy::cast_possible_truncation,
    reason = "each half is cut to its 32 bits on purpose"
)]
const fn words(value: u64) -> [u32; 2]
{
    [value as u32, (value >> 32) as u32]
}

/// The RTC, mapped; quiet and unmapped when this drops.
pub struct Alarm
{
    cap: u64,
    aspace: u64,
    /// Where the register page is mapped.
    base: u64,
}

impl Alarm
{
    /// The RTC's APLIC source.
    pub const LINE: u32 = 11;
    /// The mode of its line.
    pub const MODE: u64 = IRQ_MODE_LEVEL;
    /// The first alarm's distance (ms).
    pub const LEAD_MS: u64 = 2_000;

    /// Map the RTC, with no alarm armed.
    pub fn new(ctx: &TestContext) -> Result<Self, &'static str>
    {
        let cap = crate::unit::hw::boot_caps(ctx, CapType::Mmio)
            .find_map(|d| {
                let offset = RTC_PHYS.checked_sub(d.aux0)?;
                (offset < d.aux1)
                    .then(|| cap_derive_range(d.slot, RIGHTS_ALL, offset, PAGE).ok())
                    .flatten()
            })
            .ok_or("system_sleep: no Mmio cap covers the RTC")?;
        // SAFETY: `RTC_VA` is a scratch VA (crate docs § Scratch VAs) that only this type
        // maps; it is reached by volatile access alone, and unmapped at the drop.
        if unsafe { syscall::mmio_map(ctx.aspace_cap, cap, RTC_VA, 0) }.is_err()
        {
            cap_delete(cap).ok();
            return Err("system_sleep: mapping the RTC failed");
        }
        let alarm = Self {
            cap,
            aspace: ctx.aspace_cap,
            base: RTC_VA,
        };
        alarm.quiet();
        Ok(alarm)
    }

    /// Write `value` to register `register`.
    fn write(&self, register: u64, value: u32)
    {
        // SAFETY: the RTC's page is mapped at `base` while `self` lives, and
        // `register` is one of its 32-bit registers.
        unsafe { core::ptr::write_volatile((self.base | register) as *mut u32, value) };
    }

    fn read(&self, register: u64) -> u32
    {
        // SAFETY: as in `write`.
        unsafe { core::ptr::read_volatile((self.base | register) as *const u32) }
    }

    fn now_ns(&self) -> u64
    {
        let low = self.read(TIME_LOW);
        (u64::from(self.read(TIME_HIGH)) << 32) | u64::from(low)
    }

    /// The RTC's time, which runs on over a sleep (ms).
    pub fn now_ms(&self) -> u64
    {
        self.now_ns() / NS_PER_MS
    }

    /// The time since `start_ms`, a time of [`now_ms`](Self::now_ms).
    pub fn ms_since(&self, start_ms: u64) -> u64
    {
        self.now_ms().saturating_sub(start_ms)
    }

    /// Assert the line within milliseconds, and hold it until
    /// [`quiet`](Self::quiet).
    pub fn raise(&self)
    {
        self.wake_in(1);
    }

    /// Assert the line, and wake the machine, in `lead_ms` from now.
    pub fn wake_in(&self, lead_ms: u64)
    {
        let at = self
            .now_ns()
            .saturating_add(lead_ms.saturating_mul(NS_PER_MS));
        self.write(IRQ_ENABLED, 1);
        let [low, high] = words(at);
        self.write(ALARM_HIGH, high);
        self.write(ALARM_LOW, low);
    }

    /// Drop the alarm and lower the line.
    pub fn quiet(&self)
    {
        self.write(IRQ_ENABLED, 0);
        self.write(CLEAR_ALARM, 1);
        self.write(CLEAR_INTERRUPT, 1);
    }
}

impl Drop for Alarm
{
    fn drop(&mut self)
    {
        self.quiet();
        // SAFETY: `RTC_VA` is this type's alone, and nothing holds a reference into it.
        unsafe { mem_unmap(self.aspace, self.base, 1) }.ok();
        cap_delete(self.cap).ok();
    }
}
