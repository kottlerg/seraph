// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/logd/codec/src/prefix.rs

//! The prefix both log receivers, init-logd and logd, write before each
//! console line in the default fields: `[sec.usfrac] LEVEL  [label] `, the
//! seconds right-aligned to [`SECONDS_WIDTH`] columns and the level's tag
//! ([`crate::level::tag`]) padded to [`TAG_WIDTH`] columns
//! ([sinks.md](../../docs/sinks.md) § The console format). The stamp and tag
//! fields, their widths and their writers are `shared/console-prefix`'s, the
//! one definition the kernel's own lines share; the name field, with its
//! instance number, is the receivers' own. The console format
//! ([`crate::console`]) writes each field with these writers.

pub use console_prefix::{SECONDS_WIDTH, STAMP_MAX};
pub(crate) use console_prefix::{pad_tag, write_decimal, write_stamp, write_tag};

use crate::MAX_NAME_LEN;
use crate::instance::{SUFFIX_MAX, write_label};
use crate::level::TAG_WIDTH;
use crate::reclaim::UNNAMED;

/// Bytes of the longest `[label]`: the brackets and the label of a name of at
/// most [`MAX_NAME_LEN`] bytes with its instance number
/// ([`crate::instance::write_label`]).
pub const NAME_FIELD_MAX: usize = MAX_NAME_LEN + SUFFIX_MAX + 2;

/// Longest prefix [`write`] writes: the stamp and its space, the padded tag
/// and its space, and the `[label]` and its space.
pub const PREFIX_MAX: usize = STAMP_MAX + 1 + TAG_WIDTH + 1 + NAME_FIELD_MAX + 1;

/// Write the prefix of a line at `level` (an `ipc::stream_labels::LEVEL_*`
/// code) from the instance `instance` of the sender name `name`, stamped `us`
/// microseconds since boot, a byte at a time through `out`: the stamp
/// ([`write_stamp`]) and a space, the level's tag padded with spaces to
/// [`TAG_WIDTH`] columns and a space, then the label ([`write_name`]) and a
/// space.
pub fn write(us: u64, level: u64, name: &[u8], instance: u32, mut out: impl FnMut(u8))
{
    write_stamp(us, &mut out);
    out(b' ');
    write_tag(level, &mut out);
    pad_tag(level, &mut out);
    out(b' ');
    write_name(None, name, instance, &mut out);
    out(b' ');
}

/// Write the label of the instance `instance` of `name` in brackets
/// (`[name]`, `[name#2]`; [`write_label`]), `?` for an empty `name`, after
/// the session's `profile` name and a `:` for a sender of a session's
/// origin (`[profile:name#2]`, `[profile:?]`).
pub(crate) fn write_name(
    profile: Option<&[u8]>,
    name: &[u8],
    instance: u32,
    out: &mut impl FnMut(u8),
)
{
    out(b'[');
    if let Some(profile) = profile
    {
        for &b in profile
        {
            out(b);
        }
        out(b':');
    }
    if name.is_empty()
    {
        write_label(UNNAMED.as_bytes(), 0, out);
    }
    else
    {
        write_label(name, instance, out);
    }
    out(b']');
}

#[cfg(test)]
mod tests
{
    use super::*;
    use ipc::stream_labels::{LEVEL_DEBUG, LEVEL_INFO, LEVEL_NOTICE, LEVEL_WARN};

    fn prefix(us: u64, level: u64, name: &[u8]) -> String
    {
        labelled(us, level, name, 1)
    }

    fn labelled(us: u64, level: u64, name: &[u8], instance: u32) -> String
    {
        let mut bytes = Vec::new();
        write(us, level, name, instance, |b| bytes.push(b));
        String::from_utf8(bytes).unwrap()
    }

    // Defect caught: a field out of order, a tag not padded to its column, or
    // seconds not right-aligned (so the names of lines at different levels or
    // times do not line up), or a fraction that loses its leading zeros.
    #[test]
    fn the_prefix_is_aligned_stamp_padded_tag_then_name()
    {
        assert_eq!(
            prefix(259_459, LEVEL_INFO, b"init"),
            "[    0.259459] INFO   [init] "
        );
        assert_eq!(
            prefix(6_000_457, LEVEL_WARN, b"svcmgr"),
            "[    6.000457] WARN   [svcmgr] "
        );
        assert_eq!(
            prefix(12_000_031, LEVEL_NOTICE, b"logd"),
            "[   12.000031] NOTICE [logd] "
        );
        assert_eq!(
            prefix(0, LEVEL_DEBUG, b"vfsd"),
            "[    0.000000] DEBUG  [vfsd] "
        );
        assert_eq!(
            prefix(99_999_000_001, LEVEL_INFO, b"a"),
            "[99999.000001] INFO   [a] "
        );
        // Past five columns the stamp widens rather than cuts.
        assert_eq!(
            prefix(123_456_000_000, LEVEL_INFO, b"a"),
            "[123456.000000] INFO   [a] "
        );
    }

    // Defect caught: a nameless sender's line with an empty `[]` or a number,
    // a later instance's line without its number, or a long name with the
    // widest number or the widest stamp written past the bound the receivers
    // size their line buffers by.
    #[test]
    fn the_name_field_is_the_label_and_the_longest_prefix_fits_the_bound()
    {
        assert_eq!(prefix(1, LEVEL_INFO, b""), "[    0.000001] INFO   [?] ");
        assert_eq!(
            labelled(1, LEVEL_INFO, b"", 3),
            "[    0.000001] INFO   [?] "
        );
        assert_eq!(
            labelled(1, LEVEL_INFO, b"fatfs", 2),
            "[    0.000001] INFO   [fatfs#2] "
        );
        let name = [b'n'; MAX_NAME_LEN];
        let longest = labelled(u64::MAX, LEVEL_NOTICE, &name, u32::MAX);
        assert!(longest.len() <= PREFIX_MAX);
        assert!(longest.starts_with("[18446744073709.551615] NOTICE [nnn"));
        assert!(longest.ends_with("n#4294967295] "));
    }
}
