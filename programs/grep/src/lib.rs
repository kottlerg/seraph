// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/grep/src/lib.rs

//! The lines `grep` selects: those of a file's bytes that contain a fixed
//! string.

/// How letters compare.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Case
{
    /// A letter matches only itself.
    #[default]
    Sensitive,
    /// An ASCII letter matches itself in either case (`-i`).
    Insensitive,
}

/// What the flags of `grep` mean.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Options
{
    /// How letters compare (`-i`).
    pub case: Case,
    /// Select the lines that do not contain the pattern (`-v`).
    pub invert: bool,
    /// Prefix each selected line with its line number (`-n`).
    pub number: bool,
    /// Write only the count of selected lines (`-c`).
    pub count: bool,
}

impl Options
{
    /// The options the flags `i`, `v`, `n` and `c` name.
    #[must_use]
    pub fn from_flags(flags: &[char]) -> Options
    {
        Options {
            case: if flags.contains(&'i')
            {
                Case::Insensitive
            }
            else
            {
                Case::Sensitive
            },
            invert: flags.contains(&'v'),
            number: flags.contains(&'n'),
            count: flags.contains(&'c'),
        }
    }
}

/// Whether `line` contains `pattern`, its letters compared as `case` says.
/// An empty pattern is in every line.
#[must_use]
pub fn contains(line: &[u8], pattern: &[u8], case: Case) -> bool
{
    if pattern.is_empty()
    {
        return true;
    }
    line.windows(pattern.len()).any(|window| match case
    {
        Case::Insensitive => window.eq_ignore_ascii_case(pattern),
        Case::Sensitive => window == pattern,
    })
}

/// The lines of `bytes` the options select, each with its 1-based line
/// number and without its newline. Lines end at `\n`; a last line with no
/// newline is a line too.
#[must_use]
pub fn selected<'a>(bytes: &'a [u8], pattern: &[u8], o: &Options) -> Vec<(usize, &'a [u8])>
{
    let mut lines: Vec<&[u8]> = bytes.split(|b| *b == b'\n').collect();
    if lines.last().is_some_and(|last| last.is_empty())
    {
        lines.pop();
    }
    lines
        .into_iter()
        .enumerate()
        .filter(|(_, text)| contains(text, pattern, o.case) != o.invert)
        .map(|(at, text)| (at.saturating_add(1), text))
        .collect()
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn texts<'a>(found: &[(usize, &'a [u8])]) -> Vec<&'a [u8]>
    {
        found.iter().map(|(_, text)| *text).collect()
    }

    // Defect guarded: a match missed, a line number off by one, or a
    // non-matching line selected.
    #[test]
    fn a_plain_match_selects_its_lines_with_their_numbers()
    {
        let found = selected(b"apple\nBanana\ncherry\n", b"an", &Options::default());
        assert_eq!(found, vec![(2, &b"Banana"[..])]);
    }

    // Defect guarded: -i comparing case, or ignoring it without -i.
    #[test]
    fn ignore_case_folds_ascii_letters_only_when_asked()
    {
        let i = Options {
            case: Case::Insensitive,
            ..Options::default()
        };
        assert_eq!(texts(&selected(b"Banana\n", b"BAN", &i)).len(), 1);
        assert_eq!(
            selected(b"Banana\n", b"BAN", &Options::default()),
            Vec::<(usize, &[u8])>::new()
        );
    }

    // Defect guarded: -v selecting the matching lines.
    #[test]
    fn invert_selects_the_other_lines()
    {
        let v = Options {
            invert: true,
            ..Options::default()
        };
        let found = selected(b"apple\nBanana\ncherry\n", b"an", &v);
        assert_eq!(texts(&found), vec![&b"apple"[..], &b"cherry"[..]]);
    }

    // Defect guarded: an empty pattern matching nothing, or the empty text
    // after the final newline taken for a line.
    #[test]
    fn an_empty_pattern_selects_every_line()
    {
        let found = selected(b"a\n\nb\n", b"", &Options::default());
        assert_eq!(found.len(), 3);
        assert_eq!(
            selected(b"", b"", &Options::default()),
            Vec::<(usize, &[u8])>::new()
        );
    }

    // Defect guarded: a last line with no newline dropped.
    #[test]
    fn an_unterminated_last_line_is_a_line()
    {
        let found = selected(b"a\nb", b"b", &Options::default());
        assert_eq!(found, vec![(2, &b"b"[..])]);
    }

    // Defect guarded: a missing pattern selecting a line, or a window read
    // past the end of a line shorter than the pattern.
    #[test]
    fn no_match_and_a_pattern_longer_than_the_line_select_nothing()
    {
        assert_eq!(
            selected(b"abc\n", b"zzz", &Options::default()),
            Vec::<(usize, &[u8])>::new()
        );
        assert!(!contains(b"ab", b"abc", Case::Sensitive));
        assert!(!contains(b"", b"a", Case::Insensitive));
    }
}
