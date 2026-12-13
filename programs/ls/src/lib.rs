// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/ls/src/lib.rs

//! The lines `ls` writes: sorted entry names, and the headers of a run over
//! several operands.

/// What `ls` lists for one operand.
#[derive(Debug, PartialEq, Eq)]
pub struct Group
{
    /// The operand as typed.
    pub operand: String,
    /// The entry names of a directory operand; `None` for a file operand,
    /// which is listed as its operand.
    pub names: Option<Vec<String>>,
}

/// `names` in byte order, so an upper-case name comes before a lower-case one.
#[must_use]
pub fn sorted(mut names: Vec<String>) -> Vec<String>
{
    names.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    names
}

/// The text written for `groups`, the operands of a command line of
/// `operands` operands that could be read, one name per line. A file operand
/// is its operand. With more than one operand on the command line, each
/// directory's names follow an `<operand>:` line, so a listing stays
/// labelled when another operand failed, and a blank line separates one
/// group from the next.
#[must_use]
pub fn render(groups: &[Group], operands: usize) -> String
{
    let several = operands > 1;
    let mut out = String::new();
    for (index, group) in groups.iter().enumerate()
    {
        if index > 0
        {
            out.push('\n');
        }
        match &group.names
        {
            None =>
            {
                out.push_str(&group.operand);
                out.push('\n');
            }
            Some(names) =>
            {
                if several
                {
                    out.push_str(&group.operand);
                    out.push_str(":\n");
                }
                for name in names
                {
                    out.push_str(name);
                    out.push('\n');
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn group(operand: &str, names: Option<&[&str]>) -> Group
    {
        Group {
            operand: operand.to_owned(),
            names: names.map(|n| n.iter().map(|s| (*s).to_owned()).collect()),
        }
    }

    // Defect guarded: names sorted by locale or case rather than by bytes.
    #[test]
    fn names_sort_by_bytes()
    {
        let names = vec!["a".to_owned(), "B".to_owned(), "c".to_owned()];
        assert_eq!(sorted(names), vec!["B", "a", "c"]);
    }

    // Defect guarded: a header written for a single operand.
    #[test]
    fn one_directory_is_its_names_only()
    {
        assert_eq!(render(&[group("d", Some(&["x", "y"]))], 1), "x\ny\n");
    }

    // Defect guarded: a file operand given a header, or no blank line
    // between operands.
    #[test]
    fn a_file_and_a_directory_are_separated_by_a_blank_line()
    {
        let groups = [group("f", None), group("d", Some(&["x"]))];
        assert_eq!(render(&groups, 2), "f\n\nd:\nx\n");
    }

    // Defect guarded: the listing of the one operand left after another
    // failed written without the header that names it.
    #[test]
    fn a_header_stays_when_another_operand_failed()
    {
        assert_eq!(render(&[group("d", Some(&["x"]))], 2), "d:\nx\n");
    }

    // Defect guarded: an empty directory written as a blank line.
    #[test]
    fn an_empty_directory_alone_is_nothing()
    {
        assert_eq!(render(&[group("d", Some(&[]))], 1), "");
    }
}
