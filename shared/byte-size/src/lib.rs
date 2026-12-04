// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/byte-size/src/lib.rs

//! A byte count in the form a size takes in a log message: the largest binary
//! unit that gives a whole number, `4 KiB`, `261 MiB`, and the byte for a
//! count that is not a whole multiple of 1 KiB, `1536 B`
//! (docs/coding-standards.md § Log Messages).
//!
//! One definition for every log line that prints a size: the kernel's, the
//! bootloader's, and those of the services and drivers.
//!
//! `no_std`, no allocation, no dependencies.

#![no_std]

use core::fmt;

/// A byte count, displayed in the largest binary unit that gives a whole
/// number: `0 B`, `36 B`, `4 KiB`, `3 GiB`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByteSize(pub u64);

impl fmt::Display for ByteSize
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        // Each unit is 1024 times the one before; EiB is the largest a `u64`
        // reaches.
        let mut value = self.0;
        let mut unit = "B";
        for larger in ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"]
        {
            if value == 0 || !value.is_multiple_of(1024)
            {
                break;
            }
            value /= 1024;
            unit = larger;
        }
        write!(f, "{value} {unit}")
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use std::string::ToString;

    use super::ByteSize;

    // Defect caught: a size printed in a unit that is not the largest whole
    // one, a count that is no whole multiple of 1 KiB printed in a fraction,
    // or zero printed in a unit above the byte.
    #[test]
    fn a_size_takes_the_largest_whole_binary_unit()
    {
        for (bytes, text) in [
            (0, "0 B"),
            (36, "36 B"),
            (1023, "1023 B"),
            (1024, "1 KiB"),
            (1536, "1536 B"),
            (4096, "4 KiB"),
            (1025 * 1024, "1025 KiB"),
            (261 << 20, "261 MiB"),
            (3 << 30, "3 GiB"),
            ((1 << 30) + 4096, "1048580 KiB"),
            (5 << 40, "5 TiB"),
            (7 << 50, "7 PiB"),
            (1 << 60, "1 EiB"),
            (u64::MAX, "18446744073709551615 B"),
        ]
        {
            assert_eq!(ByteSize(bytes).to_string(), text, "{bytes}");
        }
    }
}
