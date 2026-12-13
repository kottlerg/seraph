// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/stat/src/lib.rs

//! The line `stat` writes for one operand.

/// What an operand is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind
{
    /// A directory.
    Directory,
    /// A regular file.
    RegularFile,
    /// Anything else.
    Other,
}

impl Kind
{
    /// The kind's name as `stat` writes it.
    #[must_use]
    pub fn name(self) -> &'static str
    {
        match self
        {
            Self::Directory => "directory",
            Self::RegularFile => "regular file",
            Self::Other => "other",
        }
    }
}

/// `<operand>: <kind>, <size> bytes`, with no newline. The unit is always
/// `bytes`, including for a size of one.
#[must_use]
pub fn describe(operand: &str, kind: Kind, size: u64) -> String
{
    format!("{operand}: {}, {size} bytes", kind.name())
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect guarded: a kind written under another kind's name.
    #[test]
    fn each_kind_has_its_name()
    {
        assert_eq!(describe("d", Kind::Directory, 0), "d: directory, 0 bytes");
        assert_eq!(
            describe("f", Kind::RegularFile, 5),
            "f: regular file, 5 bytes"
        );
        assert_eq!(describe("x", Kind::Other, 9), "x: other, 9 bytes");
    }

    // Defect guarded: the unit pluralised by count, so a script reading the
    // line sees two forms.
    #[test]
    fn the_unit_is_bytes_for_one_too()
    {
        assert_eq!(
            describe("f", Kind::RegularFile, 1),
            "f: regular file, 1 bytes"
        );
    }
}
