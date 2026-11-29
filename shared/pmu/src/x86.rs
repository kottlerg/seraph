// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/pmu/src/x86.rs

//! The kernel's counter on an x86-64 CPU as the hardlockup detector programs
//! it: the MSR its count is written to, how it starts counting with its
//! overflow interrupt, the global enable it needs, and how its overflow shows
//! in an NMI (core/kernel/docs/perfmon.md § The kernel counter). The vendor
//! modules build it ([`intel::kernel_counter`](crate::intel::kernel_counter),
//! [`amd::kernel_counter`](crate::amd::kernel_counter)).

/// The kernel's counter, programmed to overflow and interrupt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelCounter
{
    /// The MSR the count is written to and read from.
    pub count: u32,
    /// The counter's width in bits.
    pub width: u8,
    /// The bits an overflow period may span: below half the counter's range,
    /// so the start value has the top bit set ([`Overflow::TopBit`]), and
    /// below 2^31 where a write keeps only 32 bits, sign-extended.
    pub period_width: u8,
    /// How the counter starts and stops.
    pub start: Start,
    /// The global control bit the counter needs, where one gates it.
    pub global: Option<Global>,
    /// How an NMI finds that the counter overflowed.
    pub overflow: Overflow,
}

/// How the kernel's counter starts counting with its overflow interrupt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start
{
    /// Its own event select at `msr`: `value` starts it, zero stops it.
    Select
    {
        msr: u32, value: u64
    },
    /// A field of the control MSR `msr` that other counters share: the bits
    /// of `mask`, which `value` sets to start it and zero stops it.
    Field
    {
        msr: u32, mask: u64, value: u64
    },
}

impl Start
{
    /// The control MSR.
    #[must_use]
    pub const fn msr(self) -> u32
    {
        match self
        {
            Start::Select { msr, .. } | Start::Field { msr, .. } => msr,
        }
    }

    /// The control MSR's value that stops the counter, from its value
    /// `current`: every other counter's field kept.
    #[must_use]
    pub const fn stopped(self, current: u64) -> u64
    {
        match self
        {
            Start::Select { .. } => 0,
            Start::Field { mask, .. } => current & !mask,
        }
    }

    /// The control MSR's value that starts the counter, from its value
    /// `current`: every other counter's field kept.
    #[must_use]
    pub const fn started(self, current: u64) -> u64
    {
        match self
        {
            Start::Select { value, .. } => value,
            Start::Field { mask, value, .. } => (current & !mask) | value,
        }
    }
}

/// A global control bit: `bit` (a mask of one bit) of `msr`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Global
{
    pub msr: u32,
    pub bit: u64,
}

/// How an NMI finds that the kernel's counter overflowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Overflow
{
    /// `bit` (a mask of one bit) of the status MSR `msr`, cleared by writing
    /// it to `reset`.
    Status
    {
        msr: u32, bit: u64, reset: u32
    },
    /// The count's top bit, clear once the count wrapped: the period spans
    /// fewer bits than the counter's top one ([`KernelCounter::period_width`]),
    /// so the start value has it set.
    TopBit,
}

impl Overflow
{
    /// The MSR the test reads, for a counter whose count is at `count`.
    #[must_use]
    pub const fn msr(self, count: u32) -> u32
    {
        match self
        {
            Overflow::Status { msr, .. } => msr,
            Overflow::TopBit => count,
        }
    }

    /// Whether `value`, read from [`msr`](Self::msr), shows the overflow of a
    /// counter `width` bits wide.
    #[must_use]
    pub const fn overflowed(self, value: u64, width: u8) -> bool
    {
        match self
        {
            Overflow::Status { bit, .. } => value & bit != 0,
            Overflow::TopBit => match 1u64.checked_shl(width.saturating_sub(1) as u32)
            {
                Some(top) => value & top == 0,
                None => false,
            },
        }
    }
}

/// How a write to a counter's count register lands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CountWrite
{
    /// The written value is the count, at the counter's whole width: an AMD
    /// counter, or an Intel one written at its full-width alias.
    FullWidth,
    /// The count takes the written value's low 32 bits, bit 31 sign-extended
    /// to the counter's width: an Intel counter without full-width writes.
    SignExtended32,
}

/// The bits an overflow period may span on a counter `width` bits wide,
/// whose count is written as `write` says: below its top bit, and, for a
/// [`CountWrite::SignExtended32`] write, below bit 31.
#[must_use]
pub const fn period_width(width: u8, write: CountWrite) -> u8
{
    let below_top = width.saturating_sub(1);
    if matches!(write, CountWrite::FullWidth) || below_top < 31
    {
        below_top
    }
    else
    {
        31
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect guarded: a stop or start that clears or sets another counter's
    // field of a shared control MSR.
    #[test]
    fn a_shared_control_keeps_the_other_fields()
    {
        let field = Start::Field {
            msr: 0x38D,
            mask: 0xF0,
            value: 0xB0,
        };
        assert_eq!(field.stopped(0x0B0B), 0x0B0B & !0xF0);
        assert_eq!(field.started(0x0A0B), 0x0ABB);
        assert_eq!(field.msr(), 0x38D);
        let select = Start::Select {
            msr: 0x187,
            value: 0x53_003C,
        };
        assert_eq!((select.stopped(0x1234), select.started(0)), (0, 0x53_003C));
    }

    // Defect guarded: an overflow read from the wrong MSR, a status bit of
    // another counter taken for the kernel's, or the top bit of the wrong
    // width.
    #[test]
    fn the_overflow_test_reads_its_own_bit()
    {
        let status = Overflow::Status {
            msr: 0x38E,
            bit: 1 << 33,
            reset: 0x390,
        };
        assert_eq!(status.msr(0x30A), 0x38E);
        assert!(status.overflowed(1 << 33, 48));
        assert!(!status.overflowed((1 << 32) | 1, 48));
        let top = Overflow::TopBit;
        assert_eq!(top.msr(0xC001_020B), 0xC001_020B);
        // A 48-bit count started below the wrap has bit 47 set.
        assert!(!top.overflowed((1 << 48) - 1000, 48));
        assert!(top.overflowed(5, 48));
        assert!(!top.overflowed(1 << 47, 48));
        assert!(!top.overflowed(u64::MAX, 0));
    }

    // Defect guarded: a period that reaches the top bit, so the top-bit test
    // misses its wrap, or past bit 31 where a write keeps 32 bits.
    #[test]
    fn the_period_stays_below_the_top_bit_and_a_short_write()
    {
        assert_eq!(period_width(48, CountWrite::FullWidth), 47);
        assert_eq!(period_width(48, CountWrite::SignExtended32), 31);
        assert_eq!(period_width(32, CountWrite::SignExtended32), 31);
        assert_eq!(period_width(31, CountWrite::SignExtended32), 30);
        assert_eq!(period_width(0, CountWrite::FullWidth), 0);
    }
}
