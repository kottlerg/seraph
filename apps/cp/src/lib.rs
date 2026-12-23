// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/cp/src/lib.rs

//! The operand plan of `cp`, which target each source is copied to, and the
//! comparison that finds a target that needs no copy.

use std::io::Read;

/// The bytes [`same_bytes`] compares at a time.
const BLOCK: usize = 64 * 1024;

/// Whether `a` and `b` hold the same bytes to their ends.
///
/// # Errors
///
/// The first error of a read of either.
pub fn same_bytes(mut a: impl Read, mut b: impl Read) -> std::io::Result<bool>
{
    let limit = u64::try_from(BLOCK).unwrap_or(u64::MAX);
    let (mut left, mut right) = (Vec::with_capacity(BLOCK), Vec::with_capacity(BLOCK));
    loop
    {
        left.clear();
        right.clear();
        a.by_ref().take(limit).read_to_end(&mut left)?;
        b.by_ref().take(limit).read_to_end(&mut right)?;
        if left != right
        {
            return Ok(false);
        }
        if left.is_empty()
        {
            return Ok(true);
        }
    }
}

/// The last non-empty component of `path`; trailing slashes are ignored, and
/// a path of slashes alone has none.
#[must_use]
pub fn basename(path: &str) -> &str
{
    path.trim_end_matches('/').rsplit('/').next().unwrap_or("")
}

/// The (source operand, target path) pairs of a `cp` over `operands`, the
/// target left unresolved: when `is_dir` holds for the last operand, it
/// is a directory and each source goes to `<directory>/<basename of source>`;
/// otherwise exactly two operands are required and the source goes to the
/// second.
///
/// # Errors
///
/// Unit, for a command line that is a usage error: fewer than two operands,
/// or more than two with no directory last.
#[expect(
    clippy::result_unit_err,
    reason = "the only failure is a malformed command line, which the caller reports as usage"
)]
pub fn plan(operands: &[String], is_dir: impl Fn(&str) -> bool)
-> Result<Vec<(String, String)>, ()>
{
    let Some((last, sources)) = operands.split_last()
    else
    {
        return Err(());
    };
    if sources.is_empty()
    {
        return Err(());
    }
    if is_dir(last)
    {
        let dir = last.trim_end_matches('/');
        return Ok(sources
            .iter()
            .map(|s| (s.clone(), format!("{dir}/{}", basename(s))))
            .collect());
    }
    match sources
    {
        [only] => Ok(vec![(only.clone(), last.clone())]),
        _ => Err(()),
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn args(list: &[&str]) -> Vec<String>
    {
        list.iter().map(|a| (*a).to_owned()).collect()
    }

    // Defect guarded: a difference past the first block missed, a stream that
    // ends early taken for the same bytes, or a short read taken for a
    // difference.
    #[test]
    fn bytes_are_the_same_only_to_both_ends()
    {
        let long: Vec<u8> = (0..=u8::MAX).cycle().take(BLOCK * 2 + 3).collect();
        let (head, tail) = long.split_at(7);
        assert!(same_bytes(&long[..], head.chain(tail)).unwrap());
        assert!(same_bytes(&[][..], &[][..]).unwrap());
        let mut last = long.clone();
        *last.last_mut().unwrap() ^= 1;
        assert!(!same_bytes(&long[..], &last[..]).unwrap());
        assert!(!same_bytes(&long[..], &long[..BLOCK]).unwrap());
        assert!(!same_bytes(&long[..BLOCK], &long[..]).unwrap());
    }

    // Defect guarded: two operands with no directory planned to anywhere but
    // the second operand.
    #[test]
    fn two_operands_with_no_directory_go_source_to_dest()
    {
        assert_eq!(
            plan(&args(&["a", "b"]), |_| false),
            Ok(vec![("a".to_owned(), "b".to_owned())])
        );
    }

    // Defect guarded: a source into a directory keeping its whole path, or a
    // source dropped from a run over several.
    #[test]
    fn several_sources_go_into_the_directory_by_basename()
    {
        assert_eq!(
            plan(&args(&["x/a", "b", "d/"]), |_| true),
            Ok(vec![
                ("x/a".to_owned(), "d/a".to_owned()),
                ("b".to_owned(), "d/b".to_owned()),
            ])
        );
    }

    // Defect guarded: three operands with no directory last accepted, so the
    // middle one is silently dropped or overwritten.
    #[test]
    fn three_operands_with_no_directory_are_refused()
    {
        assert_eq!(plan(&args(&["a", "b", "c"]), |_| false), Err(()));
    }

    // Defect guarded: a lone operand, or none, planned as a cp of nothing.
    #[test]
    fn fewer_than_two_operands_are_refused()
    {
        assert_eq!(plan(&args(&["a"]), |_| false), Err(()));
        assert_eq!(plan(&args(&["a"]), |_| true), Err(()));
        assert_eq!(plan(&[], |_| false), Err(()));
    }

    // Defect guarded: a trailing slash giving an empty name, or the whole
    // path taken for the name.
    #[test]
    fn the_basename_is_the_last_non_empty_component()
    {
        assert_eq!(basename("a/b/"), "b");
        assert_eq!(basename("/x"), "x");
        assert_eq!(basename("c"), "c");
        assert_eq!(basename("/"), "");
    }
}
