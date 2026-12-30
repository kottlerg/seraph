// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/goldfish-rtc/src/lib.rs

//! Host-testable register sequences of the goldfish-rtc driver: the read of
//! the clock ([`epoch_ns`]) and the alarm that wakes the machine from a sleep
//! ([`quiet`], [`arm`]), over a [`Registers`] accessor the driver binary
//! (`main.rs`) implements on the mapped register page.

/// Low half of the time; a read latches the high half.
pub const TIME_LOW: usize = 0x00;
/// High half of the time, as the last read of [`TIME_LOW`] latched it.
pub const TIME_HIGH: usize = 0x04;
/// Low half of the alarm's time; a write sets the alarm.
pub const ALARM_LOW: usize = 0x08;
/// High half of the alarm's time, which the write of [`ALARM_LOW`] takes.
pub const ALARM_HIGH: usize = 0x0C;
/// Bit 0: a passed alarm raises the interrupt.
pub const IRQ_ENABLED: usize = 0x10;
/// A write turns the alarm off.
pub const CLEAR_ALARM: usize = 0x14;
/// Non-zero while an alarm is set and has not passed.
pub const ALARM_STATUS: usize = 0x18;
/// A write clears the interrupt a passed alarm left.
pub const CLEAR_INTERRUPT: usize = 0x1C;

/// Bytes of the register window the driver uses.
pub const WINDOW_BYTES: usize = 0x20;

/// The RTC's 32-bit registers, by offset.
pub trait Registers
{
    fn read(&mut self, offset: usize) -> u32;
    fn write(&mut self, offset: usize, value: u32);
}

/// The time in nanoseconds since the Unix epoch. [`TIME_LOW`] is read first,
/// so both halves are of one instant.
pub fn epoch_ns(regs: &mut impl Registers) -> u64
{
    let low = regs.read(TIME_LOW);
    let high = regs.read(TIME_HIGH);
    u64::from(low) | (u64::from(high) << 32)
}

/// Turn the alarm and its interrupt off, and clear an interrupt it left.
/// Returns whether no alarm was still to pass, as after one that did.
pub fn quiet(regs: &mut impl Registers) -> bool
{
    let passed = regs.read(ALARM_STATUS) == 0;
    regs.write(IRQ_ENABLED, 0);
    regs.write(CLEAR_ALARM, 1);
    regs.write(CLEAR_INTERRUPT, 1);
    passed
}

/// Set the alarm of a [`quiet`] clock `delay_ms` milliseconds from now and let
/// it raise the interrupt; an alarm that passes first raises it at once.
/// Returns whether the alarm is set: not past the time the clock counts to.
pub fn arm(regs: &mut impl Registers, delay_ms: u64) -> bool
{
    let half = |v: u64| u32::try_from(v & u64::from(u32::MAX)).ok();
    let Some((high, low)) = delay_ms
        .checked_mul(1_000_000)
        .and_then(|delay| epoch_ns(regs).checked_add(delay))
        // The device compares the time as a signed value.
        .filter(|&at| i64::try_from(at).is_ok())
        .and_then(|at| Some((half(at >> 32)?, half(at)?)))
    else
    {
        return false;
    };
    regs.write(ALARM_HIGH, high);
    regs.write(ALARM_LOW, low);
    regs.write(IRQ_ENABLED, 1);
    true
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// The device as QEMU models it (`hw/rtc/goldfish_rtc.c`): the write of
    /// `ALARM_LOW` sets the alarm, and one already passed is pending at once.
    #[derive(Default)]
    struct Device
    {
        now: u64,
        latched: u32,
        alarm: u64,
        running: bool,
        pending: bool,
        enabled: bool,
    }

    impl Device
    {
        fn at(now: u64) -> Self
        {
            Self {
                now,
                ..Self::default()
            }
        }

        fn pass(&mut self, ns: u64)
        {
            self.now += ns;
            if self.running && self.alarm <= self.now
            {
                self.running = false;
                self.pending = true;
            }
        }

        fn line(&self) -> bool
        {
            self.pending && self.enabled
        }
    }

    impl Registers for Device
    {
        fn read(&mut self, offset: usize) -> u32
        {
            match offset
            {
                TIME_LOW =>
                {
                    self.latched = u32::try_from(self.now >> 32).unwrap();
                    u32::try_from(self.now & u64::from(u32::MAX)).unwrap()
                }
                TIME_HIGH => self.latched,
                ALARM_STATUS => u32::from(self.running),
                other => panic!("read of {other:#x}"),
            }
        }

        fn write(&mut self, offset: usize, value: u32)
        {
            match offset
            {
                ALARM_HIGH =>
                {
                    self.alarm = (self.alarm & u64::from(u32::MAX)) | (u64::from(value) << 32);
                }
                ALARM_LOW =>
                {
                    self.alarm = (self.alarm >> 32 << 32) | u64::from(value);
                    self.running = true;
                    self.pass(0);
                }
                IRQ_ENABLED => self.enabled = value & 1 != 0,
                CLEAR_ALARM => self.running = false,
                CLEAR_INTERRUPT => self.pending = false,
                other => panic!("write of {other:#x}"),
            }
        }
    }

    #[test]
    fn the_time_is_both_halves_of_one_instant()
    {
        assert_eq!(
            epoch_ns(&mut Device::at(0x1234_5678_9ABC_DEF0)),
            0x1234_5678_9ABC_DEF0
        );
    }

    // Defect caught: an alarm set with a stale high half (the low half written
    // first), one that rings early, or one whose interrupt stays off.
    #[test]
    fn an_alarm_raises_the_line_once_its_delay_passed()
    {
        // The delay carries into the high half.
        let mut device = Device::at(0x1_FFFF_FFFF);
        assert!(quiet(&mut device));
        assert!(arm(&mut device, 8000));
        device.pass(7_999_999_999);
        assert!(!device.line());
        device.pass(1);
        assert!(device.line());
        assert!(quiet(&mut device));
        assert!(!device.line());
    }

    // Defect caught: an alarm left on after the wake.
    #[test]
    fn quiet_ends_an_alarm_still_to_pass()
    {
        let mut device = Device::at(1);
        assert!(arm(&mut device, 1));
        assert!(!quiet(&mut device));
        device.pass(10_000_000);
        assert!(!device.pending && !device.enabled);
    }

    #[test]
    fn a_time_past_the_clock_s_count_is_refused()
    {
        let mut device = Device::at(1);
        for delay_ms in [
            u64::MAX,
            u64::MAX / 1_000_000,
            i64::MAX as u64 / 1_000_000 + 1,
        ]
        {
            assert!(!arm(&mut device, delay_ms), "{delay_ms}");
            assert!(!device.running && !device.enabled);
        }
    }
}
