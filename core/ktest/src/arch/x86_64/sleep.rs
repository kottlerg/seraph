// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/arch/x86_64/sleep.rs

//! The x86-64 half of `unit::system_sleep` and `integration::system_sleep`: the
//! authority is an `IoPort` or `Mmio` capability over the sleep control register,
//! `PM1a_CNT_BLK` on the machines ktest runs on, which all have fixed ACPI hardware.
//! The machine can sleep where its tables offer S3, and the alarm of the PC's
//! real-time clock wakes it.

use init_protocol::{CapType, InitInfo};
use syscall::{RIGHTS_MMIO_MAP, cap_delete, cap_derive};
use syscall_abi::{IRQ_MODE_LEVEL, SyscallError};

use super::{acpi_shutdown, ioport};
use crate::{TestContext, TestResult};

/// Operands with a bit set outside `SLP_TYPa` (bits 0 to 2) and `SLP_TYPb`
/// (bits 8 to 10).
pub const MALFORMED_OPERANDS: &[u64] = &[1 << 3, 1 << 11, 1 << 63];

/// Every `IoPort` right but the one a sleep needs: `Use` is the only one.
pub const RIGHTS_WITHOUT_SLEEP: u64 = 0;

/// The root `IoPort` capability, which covers every port.
pub fn authority(_ctx: &TestContext) -> Option<u64>
{
    ioport::root_cap()
}

/// The boot information the kernel gave ktest.
fn init_info(ctx: &TestContext) -> &'static InitInfo
{
    // SAFETY: the kernel maps the read-only InitInfo page at init_info_va for
    // ktest's lifetime.
    unsafe { &*(ctx.init_info_va as *const InitInfo) }
}

/// The port of the sleep control register the FADT names.
fn control_port(ctx: &TestContext) -> Option<u16>
{
    acpi_shutdown::pm1a_control(init_info(ctx))
}

/// Whether the kernel has a way to sleep, and so looks at the lines: the FADT names
/// `PM1a_CNT_BLK`, beside which ACPI requires the FACS, the kernel's other need. The
/// kernel reads no table, so it does not know which states they offer.
pub fn looks_at_lines(ctx: &TestContext) -> bool
{
    control_port(ctx).is_some()
}

/// Whether the machine can sleep: its tables offer `\_S3_`. A launch with
/// `cargo xtask run --suspend` alone has them do so.
pub fn can_sleep(ctx: &TestContext) -> bool
{
    looks_at_lines(ctx) && acpi_shutdown::s3_types(init_info(ctx)).is_some()
}

/// A capability over exactly the sleep control register, where there is one.
pub fn narrowest_authority(ctx: &TestContext) -> Option<u64>
{
    ioport::derive_ports(control_port(ctx)?, 2)
}

/// The refusals of a capability that does not cover the whole register: the
/// ports beside it, its first byte alone, and an `Mmio` capability, whose
/// addresses are not ports; and of an `Mmio` capability that may not write.
/// `unit::system_sleep::refuses_while_a_line_owes` shows that one over exactly the
/// register passes the check.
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
    Ok(())
}

/// The operand of a sleep the machine enters: the types of S3 its tables give.
pub fn wake_operand(ctx: &TestContext) -> Result<u64, &'static str>
{
    let (type_a, type_b) = acpi_shutdown::s3_types(init_info(ctx))
        .ok_or("system_sleep: the tables offer no \\_S3_")?;
    u8::try_from(type_a)
        .ok()
        .zip(u8::try_from(type_b).ok())
        .and_then(|(type_a, type_b)| syscall_abi::sleep_operand(type_a, type_b))
        .ok_or("system_sleep: a sleep type of \\_S3_ is past the field")
}

/// The type QEMU's machines enter S3 by.
const QEMU_S3_TYPE: u16 = 1;
/// A type QEMU's machines have no state for, and ignore. A real chipset may have one,
/// S4 or S5 among them.
const QEMU_UNUSED_TYPE: u8 = 4;

/// An operand on which the machine stays awake, where it is known to have one.
pub fn ignored_operand(ctx: &TestContext) -> Option<u64>
{
    acpi_shutdown::s3_types(init_info(ctx))
        .filter(|&(type_a, _)| type_a == QEMU_S3_TYPE)
        .and_then(|_| syscall_abi::sleep_operand(QEMU_UNUSED_TYPE, QEMU_UNUSED_TYPE))
}

// ── The alarm ─────────────────────────────────────────────────────────────────

/// The RTC's ports: the index of a register, and after it the register's value.
const RTC: u16 = 0x70;
const RTC_PORTS: u16 = 2;

/// Registers of the RTC: the time and its alarm, and the controls.
const SECONDS: u8 = 0x00;
const SECONDS_ALARM: u8 = 0x01;
const MINUTES: u8 = 0x02;
const MINUTES_ALARM: u8 = 0x03;
const HOURS: u8 = 0x04;
const HOURS_ALARM: u8 = 0x05;
const REG_A: u8 = 0x0A;
const REG_B: u8 = 0x0B;
const REG_C: u8 = 0x0C;

/// `REG_A`: the time is changing.
const UPDATING: u8 = 1 << 7;
/// `REG_A`: the 32.768 kHz time base, and a periodic interrupt every 976 µs.
const PERIODIC_1024_HZ: u8 = 0x26;
/// `REG_B`: the periodic, the alarm and the update interrupt.
const PERIODIC: u8 = 1 << 6;
const ALARM: u8 = 1 << 5;
const UPDATE: u8 = 1 << 4;
/// `REG_B`: the time is in binary, not in BCD; the hours run to 23.
const BINARY: u8 = 1 << 2;
const FULL_DAY: u8 = 1 << 1;

/// `PM1` status and enable: the RTC's bit; and the wake status.
const PM1_RTC: u16 = 1 << 10;
const PM1_WAKE_STATUS: u16 = 1 << 15;

const DAY_MS: u64 = 86_400_000;

/// Read port `port`.
fn inb(port: u16) -> u8
{
    let value: u8;
    // SAFETY: `Alarm::new` granted this thread the port; the read touches no memory.
    unsafe {
        core::arch::asm!("in al, dx", in("dx") port, out("al") value, options(nomem, nostack));
    }
    value
}

/// Write `value` to port `port`.
fn outb(port: u16, value: u8)
{
    // SAFETY: as in `inb`.
    unsafe {
        core::arch::asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack));
    }
}

/// Write `value` to the 16-bit register at port `port`.
fn outw(port: u16, value: u16)
{
    // SAFETY: as in `inb`.
    unsafe {
        core::arch::asm!("out dx, ax", in("dx") port, in("ax") value, options(nomem, nostack));
    }
}

/// The PC's real-time clock, which wakes the machine through ACPI's fixed RTC event;
/// quiet, and its event off, when this drops.
pub struct Alarm
{
    /// The capabilities over the RTC's ports and over the `PM1a` event block's.
    caps: [u64; 2],
    /// The RTC's index port, and its data port.
    rtc: [u16; 2],
    /// The `PM1a` status register, and the enable register after it.
    status: u16,
    enable: u16,
}

impl Alarm
{
    /// The RTC's ISA line.
    pub const LINE: u32 = 8;
    /// The mode of its line. The RTC holds the line until `REG_C` is read, so it serves
    /// as a level line too, whose assertion outlasts a mask.
    pub const MODE: u64 = IRQ_MODE_LEVEL;
    /// The first alarm's distance (ms). The RTC counts seconds.
    pub const LEAD_MS: u64 = 4_000;

    /// Bind the RTC and the `PM1a` event block to this thread, with no alarm armed.
    pub fn new(ctx: &TestContext) -> Result<Self, &'static str>
    {
        let (event, len) = acpi_shutdown::pm1a_event(init_info(ctx))
            .ok_or("system_sleep: the FADT names no PM1a_EVT_BLK")?;
        let bind = |first, count| {
            let cap = ioport::derive_ports(first, count)
                .ok_or("system_sleep: deriving the alarm's ports failed")?;
            syscall::ioport_bind(ctx.thread_cap, cap)
                .map_err(|_| "system_sleep: binding the alarm's ports failed")?;
            Ok::<_, &'static str>(cap)
        };
        let alarm = Self {
            caps: [bind(RTC, RTC_PORTS)?, bind(event, len)?],
            rtc: [RTC, RTC + 1],
            status: event,
            enable: event.saturating_add(len / 2),
        };
        if alarm.read(REG_B) & FULL_DAY == 0
        {
            return Err("system_sleep: the RTC runs on a 12-hour clock");
        }
        alarm.quiet();
        Ok(alarm)
    }

    /// The time of day (ms), which runs on over a sleep.
    pub fn now_ms(&self) -> u64
    {
        loop
        {
            while self.read(REG_A) & UPDATING != 0
            {
                core::hint::spin_loop();
            }
            let read = || [HOURS, MINUTES, SECONDS].map(|part| self.decoded(self.read(part)));
            let time = read();
            if time == read()
            {
                return time.into_iter().zip([3_600_000, 60_000, 1_000]).fold(
                    0,
                    |total: u64, (part, ms)| {
                        total.saturating_add(u64::from(part).saturating_mul(ms))
                    },
                );
            }
        }
    }

    /// The time since `start_ms`, a time of day of [`now_ms`](Self::now_ms), less than
    /// a day.
    pub fn ms_since(&self, start_ms: u64) -> u64
    {
        self.now_ms()
            .saturating_add(DAY_MS)
            .saturating_sub(start_ms)
            % DAY_MS
    }

    /// Assert the line, and wake the machine, in `lead_ms` from now, less than a day, or
    /// up to a second before. The RTC's event is turned on each time, since a sleep
    /// clears its enable bit.
    pub fn wake_in(&self, lead_ms: u64)
    {
        self.quiet();
        let at = self.now_ms().saturating_add(lead_ms) % DAY_MS / 1_000;
        for (register, part) in [
            (SECONDS_ALARM, at % 60),
            (MINUTES_ALARM, at / 60 % 60),
            (HOURS_ALARM, at / 3_600),
        ]
        {
            self.write(register, self.encoded(part));
        }
        outw(self.enable, PM1_RTC);
        self.write(REG_B, self.read(REG_B) | ALARM);
    }

    /// Assert the line within milliseconds, and hold it until
    /// [`quiet`](Self::quiet).
    pub fn raise(&self)
    {
        self.write(REG_A, PERIODIC_1024_HZ);
        self.write(REG_B, self.read(REG_B) | PERIODIC);
    }

    /// Drop the alarm and lower the line.
    pub fn quiet(&self)
    {
        self.write(REG_B, self.read(REG_B) & !(PERIODIC | ALARM | UPDATE));
        self.read(REG_C);
        outw(self.status, PM1_RTC | PM1_WAKE_STATUS);
    }

    /// Read register `register` of the RTC.
    fn read(&self, register: u8) -> u8
    {
        let [index, data] = self.rtc;
        outb(index, register);
        inb(data)
    }

    /// Write `value` to register `register` of the RTC.
    fn write(&self, register: u8, value: u8)
    {
        let [index, data] = self.rtc;
        outb(index, register);
        outb(data, value);
    }

    /// The value of `byte`, a part of the time, in the RTC's format.
    fn decoded(&self, byte: u8) -> u8
    {
        if self.read(REG_B) & BINARY != 0
        {
            return byte;
        }
        (byte >> 4).wrapping_mul(10).wrapping_add(byte & 0x0F)
    }

    /// `part`, below 60, in the RTC's format.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a part of a time is below 60, in either format below 256"
    )]
    fn encoded(&self, part: u64) -> u8
    {
        if self.read(REG_B) & BINARY != 0
        {
            return part as u8;
        }
        (((part / 10) << 4) | (part % 10)) as u8
    }
}

impl Drop for Alarm
{
    fn drop(&mut self)
    {
        self.quiet();
        outw(self.enable, 0);
        for cap in self.caps
        {
            cap_delete(cap).ok();
        }
    }
}
