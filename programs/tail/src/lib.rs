// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/tail/src/lib.rs

//! The lines `tail` writes: the last lines of a file's bytes.

/// The last `count` lines of `bytes`, each with its newline. A last line
/// with no newline is a line too; fewer lines than `count` give them all.
#[must_use]
pub fn last_lines(bytes: &[u8], count: usize) -> &[u8]
{
    if count == 0
    {
        return &[];
    }
    // A final newline ends the last line rather than starting another, so
    // the search for line starts skips it.
    let body = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    let start = body
        .iter()
        .enumerate()
        .rev()
        .filter(|(_, b)| **b == b'\n')
        .nth(count.saturating_sub(1))
        .map_or(0, |(at, _)| at.saturating_add(1));
    bytes.get(start..).unwrap_or(bytes)
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect guarded: a line count off by one, or the final newline read as
    // the start of an empty last line.
    #[test]
    fn the_last_lines_start_after_the_newline_before_them()
    {
        assert_eq!(last_lines(b"a\nb\nc\n", 2), b"b\nc\n");
        assert_eq!(last_lines(b"a\nb\nc", 2), b"b\nc");
    }

    // Defect guarded: a file shorter than the count cut, or an empty one
    // read past its start.
    #[test]
    fn a_short_file_is_written_whole()
    {
        assert_eq!(last_lines(b"a\nb\n", 5), b"a\nb\n");
        assert_eq!(last_lines(b"", 5), b"");
    }

    // Defect guarded: a count of zero writing the last line.
    #[test]
    fn a_count_of_zero_writes_nothing()
    {
        assert_eq!(last_lines(b"a\nb\n", 0), b"");
    }
}
