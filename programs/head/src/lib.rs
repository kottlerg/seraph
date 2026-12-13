// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/head/src/lib.rs

//! The lines `head` writes: the first lines of a file's bytes.

/// The first `count` lines of `bytes`, each with its newline. A last line
/// with no newline is a line too; fewer lines than `count` give them all.
#[must_use]
pub fn first_lines(bytes: &[u8], count: usize) -> &[u8]
{
    if count == 0
    {
        return &[];
    }
    let end = bytes
        .iter()
        .enumerate()
        .filter(|(_, b)| **b == b'\n')
        .nth(count.saturating_sub(1))
        .map_or(bytes.len(), |(at, _)| at.saturating_add(1));
    bytes.get(..end).unwrap_or(bytes)
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect guarded: a line count off by one, or a newline dropped from the
    // last line written.
    #[test]
    fn the_first_lines_end_after_the_counted_newline()
    {
        assert_eq!(first_lines(b"a\nb\nc\n", 2), b"a\nb\n");
        assert_eq!(first_lines(b"a\nb\nc\n", 3), b"a\nb\nc\n");
    }

    // Defect guarded: a file shorter than the count, or one whose last line
    // has no newline, cut or read past its end.
    #[test]
    fn a_short_file_or_an_unterminated_line_is_written_whole()
    {
        assert_eq!(first_lines(b"a\nb", 5), b"a\nb");
        assert_eq!(first_lines(b"", 5), b"");
    }

    // Defect guarded: a count of zero writing the first line.
    #[test]
    fn a_count_of_zero_writes_nothing()
    {
        assert_eq!(first_lines(b"a\nb\n", 0), b"");
    }
}
