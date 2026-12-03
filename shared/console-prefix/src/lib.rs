// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/console-prefix/src/lib.rs

//! The prefix of a console line in the system log's shape,
//! `[sec.usfrac] LEVEL  [name] `: the stamp, the seconds right-aligned to
//! [`SECONDS_WIDTH`] columns; the level's tag padded to [`TAG_WIDTH`]
//! columns; and the sender's name in brackets
//! (services/logd/docs/sinks.md § The console format).
//!
//! One definition for every writer and reader of the shape: the log
//! receivers' codec (`services/logd/codec`), the kernel's own lines
//! (`core/kernel/src/console.rs`), ktest's rendering of kernel log records,
//! and xtask's readers of a boot log. A level is an RFC 5424 severity, 0
//! (emergency) to 7 (debug), as `ipc::stream_labels::LEVEL_*` and a kernel
//! log record's level byte number it.
//!
//! `no_std`, no allocation, no dependencies.

#![no_std]

use core::fmt;

/// Columns the seconds of a stamp are right-aligned to, as Linux's `dmesg`
/// writes them: a stamp below 100000 s is one width, so the fields after it
/// line up.
pub const SECONDS_WIDTH: usize = 5;

/// Bytes of the longest `[sec.usfrac]` stamp: the brackets, a `u64`'s 20
/// digits of seconds, the point and six digits of microseconds.
pub const STAMP_MAX: usize = 1 + 20 + 1 + 6 + 1;

/// The stamp of a line written before its writer's clock runs (the kernel's
/// lines before timer calibration): dashes the width of `[    0.000000]`.
pub const NO_STAMP: &str = "[------------]";

/// Columns a tag is padded to: the longest tag, `NOTICE`.
pub const TAG_WIDTH: usize = 6;

/// The tag of each level, indexed by the level's RFC 5424 severity.
pub const TAGS: [&str; 8] = [
    "EMERG", "ALERT", "CRIT", "ERROR", "WARN", "NOTICE", "INFO", "DEBUG",
];

/// The tag of the informational level, which a code past the eight reads as.
const INFO_TAG: &str = "INFO";

/// The name the kernel's lines carry, whether the kernel wrote them or a log
/// receiver relayed them from the kernel log.
pub const KERNEL_NAME: &str = "kernel";

/// The tag of `level` ([`TAGS`]); any code past the eight is tagged `INFO`,
/// as a receiver reads it. At most [`TAG_WIDTH`] bytes.
#[must_use]
pub fn tag(level: u64) -> &'static str
{
    usize::try_from(level)
        .ok()
        .and_then(|i| TAGS.get(i))
        .copied()
        .unwrap_or(INFO_TAG)
}

/// Write `[sec.usfrac]` for `us` microseconds: the seconds right-aligned
/// with spaces to [`SECONDS_WIDTH`] columns, wider when they need more, and
/// six digits of microseconds.
pub fn write_stamp(us: u64, out: &mut impl FnMut(u8))
{
    out(b'[');
    write_decimal(us / 1_000_000, SECONDS_WIDTH, b' ', out);
    out(b'.');
    write_decimal(us % 1_000_000, 6, b'0', out);
    out(b']');
}

/// Write the tag of `level` ([`tag`]).
pub fn write_tag(level: u64, out: &mut impl FnMut(u8))
{
    for &b in tag(level).as_bytes()
    {
        out(b);
    }
}

/// Write the spaces that pad the tag of `level` to [`TAG_WIDTH`] columns.
pub fn pad_tag(level: u64, out: &mut impl FnMut(u8))
{
    for _ in tag(level).len()..TAG_WIDTH
    {
        out(b' ');
    }
}

/// Write `value` in decimal, padded on the left with `pad` to at least
/// `width` bytes (at most 20, a `u64`'s widest).
pub fn write_decimal(value: u64, width: usize, pad: u8, out: &mut impl FnMut(u8))
{
    let mut digits = [pad; 20];
    let mut n = value;
    let mut start = digits.len();
    for d in digits.iter_mut().rev()
    {
        *d = b'0'.saturating_add((n % 10) as u8);
        n /= 10;
        // The loop visits each of the 20 digits at most once.
        start = start.saturating_sub(1);
        if n == 0
        {
            break;
        }
    }
    let start = start.min(digits.len().saturating_sub(width));
    for &d in digits.get(start..).unwrap_or_default()
    {
        out(d);
    }
}

/// The prefix of one line, written through `core::fmt`:
/// `[sec.usfrac] LEVEL  [name] `, with [`NO_STAMP`] for a line without a
/// time. Its stamp and tag are composed in a buffer and written in one call.
#[derive(Clone, Copy, Debug)]
pub struct Prefix<'a>
{
    /// Microseconds since boot, `None` before the writer's clock runs.
    pub us: Option<u64>,
    /// The line's RFC 5424 severity ([`tag`]).
    pub level: u64,
    /// The sender's name, written in brackets as it is.
    pub name: &'a str,
}

impl fmt::Display for Prefix<'_>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        let mut buf = [0u8; STAMP_MAX + 1 + TAG_WIDTH + 1];
        let mut len = 0usize;
        let mut push = |b: u8| {
            if let Some(slot) = buf.get_mut(len)
            {
                *slot = b;
                len = len.saturating_add(1);
            }
        };
        match self.us
        {
            Some(us) => write_stamp(us, &mut push),
            None => NO_STAMP.bytes().for_each(&mut push),
        }
        push(b' ');
        write_tag(self.level, &mut push);
        pad_tag(self.level, &mut push);
        push(b' ');
        // Every byte pushed is ASCII, so the buffer is UTF-8.
        let head = buf.get(..len).and_then(|b| core::str::from_utf8(b).ok());
        f.write_str(head.unwrap_or_default())?;
        f.write_str("[")?;
        f.write_str(self.name)?;
        f.write_str("] ")
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use std::format;
    use std::string::String;
    use std::vec::Vec;

    use super::*;

    fn stamp(us: u64) -> String
    {
        let mut bytes = Vec::new();
        write_stamp(us, &mut |b| bytes.push(b));
        String::from_utf8(bytes).unwrap()
    }

    // Defect caught: seconds not right-aligned (so the fields after the stamp
    // of lines at different times do not line up), a fraction that loses its
    // leading zeros, or a wide stamp cut rather than widened.
    #[test]
    fn the_stamp_right_aligns_seconds_and_keeps_six_fraction_digits()
    {
        assert_eq!(stamp(0), "[    0.000000]");
        assert_eq!(stamp(1_717_006), "[    1.717006]");
        assert_eq!(stamp(99_999_000_001), "[99999.000001]");
        assert_eq!(stamp(123_456_000_000), "[123456.000000]");
        assert_eq!(stamp(u64::MAX).len(), STAMP_MAX - 6);
    }

    // Defect caught: a line without a time whose fields start in another
    // column than a stamped line's.
    #[test]
    fn the_unstamped_mark_is_as_wide_as_a_stamp()
    {
        assert_eq!(NO_STAMP.len(), stamp(0).len());
    }

    // Defect caught: a level rendered with another's tag, a tag wider than
    // its column, or a code past the eight rendered as anything but
    // informational.
    #[test]
    fn each_level_has_its_own_tag_and_an_unknown_code_is_info()
    {
        let want = [
            "EMERG", "ALERT", "CRIT", "ERROR", "WARN", "NOTICE", "INFO", "DEBUG",
        ];
        for (level, w) in (0u64..).zip(want)
        {
            assert_eq!(tag(level), w);
            assert!(w.len() <= TAG_WIDTH);
        }
        assert_eq!(tag(8), "INFO");
        assert_eq!(tag(u64::MAX), "INFO");
    }

    // Defect caught: a field out of order, a tag not padded to its column, a
    // missing separator, or an unstamped line without the dashes.
    #[test]
    fn the_prefix_is_stamp_padded_tag_then_name()
    {
        let p = |us, level, name| format!("{}", Prefix { us, level, name });
        assert_eq!(
            p(Some(1_717_006), 6, KERNEL_NAME),
            "[    1.717006] INFO   [kernel] "
        );
        assert_eq!(
            p(Some(22_860_000), 0, KERNEL_NAME),
            "[   22.860000] EMERG  [kernel] "
        );
        assert_eq!(p(None, 5, "kernel"), "[------------] NOTICE [kernel] ");
        assert_eq!(
            p(Some(u64::MAX), 2, "k"),
            "[18446744073709.551615] CRIT   [k] "
        );
    }
}
