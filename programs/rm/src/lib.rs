// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/rm/src/lib.rs

//! The refusal `rm` makes before it removes anything.

/// Whether `rm` refuses `operand`, whose resolved path is `resolved`: its last
/// component (trailing slashes ignored) is `.` or `..`, or it resolves to the
/// root.
#[must_use]
pub fn refused(operand: &str, resolved: &str) -> bool
{
    let last = operand
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or("");
    last == "." || last == ".." || resolved == "/"
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect guarded: a dot or dot-dot operand, bare or at the end of a
    // path, or with a trailing slash, removing the working directory or its
    // parent.
    #[test]
    fn dot_and_dot_dot_operands_are_refused()
    {
        assert!(refused(".", "/data/t"));
        assert!(refused("..", "/data"));
        assert!(refused("a/..", "/data/t"));
        assert!(refused("a/.", "/data/t/a"));
        assert!(refused("./", "/data/t"));
        assert!(refused("../..", "/"));
    }

    // Defect guarded: the root removed through any spelling that resolves to
    // it.
    #[test]
    fn the_root_is_refused()
    {
        assert!(refused("/", "/"));
        assert!(refused("/a/..", "/"));
    }

    // Defect guarded: an ordinary name that merely starts with a dot refused.
    #[test]
    fn ordinary_names_are_not_refused()
    {
        assert!(!refused("a", "/data/t/a"));
        assert!(!refused(".a", "/data/t/.a"));
        assert!(!refused("..b", "/data/t/..b"));
    }
}
