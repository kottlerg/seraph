// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/wc/src/lib.rs

//! What `wc` counts and how it writes a count line.

/// The counts of one file's bytes.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counts
{
    /// Newline bytes.
    pub lines: u64,
    /// Maximal runs of bytes that are not ASCII whitespace.
    pub words: u64,
    /// The length in bytes.
    pub bytes: u64,
}

impl Counts
{
    /// Add `other` to these counts, saturating at the largest count.
    pub fn add(&mut self, other: &Counts)
    {
        self.lines = self.lines.saturating_add(other.lines);
        self.words = self.words.saturating_add(other.words);
        self.bytes = self.bytes.saturating_add(other.bytes);
    }
}

/// Which counts a line shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Selection
{
    /// Show the line count.
    pub lines: bool,
    /// Show the word count.
    pub words: bool,
    /// Show the byte count.
    pub bytes: bool,
}

impl Selection
{
    /// The selection the flags `l`, `w` and `c` name; no flag selects all three.
    #[must_use]
    pub fn from_flags(flags: &[char]) -> Selection
    {
        let lines = flags.contains(&'l');
        let words = flags.contains(&'w');
        let bytes = flags.contains(&'c');
        if lines || words || bytes
        {
            Selection {
                lines,
                words,
                bytes,
            }
        }
        else
        {
            Selection {
                lines: true,
                words: true,
                bytes: true,
            }
        }
    }
}

/// Count the lines, words and bytes of `bytes`.
#[must_use]
pub fn count(bytes: &[u8]) -> Counts
{
    let mut counts = Counts {
        lines: 0,
        words: 0,
        bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
    };
    let mut in_word = false;
    for byte in bytes
    {
        if *byte == b'\n'
        {
            counts.lines = counts.lines.saturating_add(1);
        }
        if byte.is_ascii_whitespace()
        {
            in_word = false;
        }
        else if !in_word
        {
            in_word = true;
            counts.words = counts.words.saturating_add(1);
        }
    }
    counts
}

/// The line for `name`: the selected counts in the order lines, words,
/// bytes, each right-aligned in 7 columns and joined by one space, then a
/// space and `name`.
#[must_use]
pub fn line(c: &Counts, s: &Selection, name: &str) -> String
{
    let mut fields: Vec<String> = [(s.lines, c.lines), (s.words, c.words), (s.bytes, c.bytes)]
        .into_iter()
        .filter(|(shown, _)| *shown)
        .map(|(_, value)| format!("{value:>7}"))
        .collect();
    fields.push(name.to_owned());
    fields.join(" ")
}

#[cfg(test)]
mod tests
{
    use super::*;

    const ALL: Selection = Selection {
        lines: true,
        words: true,
        bytes: true,
    };

    // Defect guarded: a miscount of lines, words or bytes of an ordinary file.
    #[test]
    fn an_ordinary_file_is_counted()
    {
        assert_eq!(
            count(b"one two\nthree\n"),
            Counts {
                lines: 2,
                words: 3,
                bytes: 14
            }
        );
    }

    // Defect guarded: a last line with no newline counted as a line.
    #[test]
    fn lines_are_newline_bytes_only()
    {
        let c = count(b"a\nb");
        assert_eq!((c.lines, c.words, c.bytes), (1, 2, 3));
    }

    // Defect guarded: tabs or runs of spaces splitting a word or adding an
    // empty one.
    #[test]
    fn runs_of_whitespace_separate_one_word_from_the_next()
    {
        let c = count(b"  a \t\t b  \n\n  ");
        assert_eq!(c.words, 2);
        assert_eq!(c.lines, 2);
    }

    // Defect guarded: an empty file counted as a word or a line.
    #[test]
    fn an_empty_file_counts_nothing()
    {
        assert_eq!(count(b""), Counts::default());
    }

    // Defect guarded: a column width, order or separator other than the
    // documented one.
    #[test]
    fn a_line_has_seven_columns_per_count()
    {
        let c = Counts {
            lines: 2,
            words: 3,
            bytes: 14,
        };
        assert_eq!(line(&c, &ALL, "f.txt"), "      2       3      14 f.txt");
    }

    // Defect guarded: a selection that shows a count it was not asked for.
    #[test]
    fn a_selection_shows_only_its_counts()
    {
        let c = Counts {
            lines: 2,
            words: 3,
            bytes: 14,
        };
        let l = Selection::from_flags(&['l']);
        assert_eq!(line(&c, &l, "f.txt"), "      2 f.txt");
        let wc = Selection::from_flags(&['w', 'c']);
        assert_eq!(line(&c, &wc, "f.txt"), "      3      14 f.txt");
        assert_eq!(Selection::from_flags(&[]), ALL);
    }

    // Defect guarded: a total that overflows or loses a file.
    #[test]
    fn counts_add_and_saturate()
    {
        let mut c = Counts {
            lines: 1,
            words: 2,
            bytes: u64::MAX,
        };
        c.add(&Counts {
            lines: 1,
            words: 1,
            bytes: 1,
        });
        assert_eq!((c.lines, c.words, c.bytes), (2, 3, u64::MAX));
    }
}
