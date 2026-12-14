// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/hash_tree.rs

//! `cargo xtask hash-tree <file>`: a file's length, SHA-512 and hash tree's
//! root, the values of the line an app's seal carries for it
//! (docs/signing.md § Seals and Sets). A seal's line carries the root only
//! for a data file over one block; the root is printed for any file that is
//! not empty.

use std::fs;

use crate::cli::HashTreeArgs;
use crate::error::{Context, Result, err};
use crate::signing::store::hex;

/// The lines `run` prints for the file `bytes`: `length`, `sha512` and
/// `root`, each a name and its value.
///
/// # Errors
///
/// When `bytes` is empty, which has no hash tree.
pub fn report(bytes: &[u8]) -> Result<String>
{
    let root = objsig::app::tree::tree_root(bytes)
        .map_err(|e| err!("no hash tree ({e:?}): an empty file has none"))?;
    let carried = objsig::app::Line::has_tree(
        objsig::app::LineRole::Data,
        u64::try_from(bytes.len()).context("a file longer than u64")?,
    );
    Ok(format!(
        "length {}\nsha512 {}\nroot {}{}\n",
        bytes.len(),
        hex(&crypto::sha512(bytes)),
        hex(&root),
        if carried
        {
            ""
        }
        else
        {
            " (a line of a file of at most one block carries none)"
        }
    ))
}

/// Print the line values of `args.file` ([`report`]).
///
/// # Errors
///
/// When the file cannot be read, and those of [`report`].
pub fn run(args: &HashTreeArgs) -> Result<()>
{
    let bytes = fs::read(&args.file).with_context(|| format!("reading {}", args.file.display()))?;
    print!(
        "{}",
        report(&bytes).with_context(|| args.file.display().to_string())?
    );
    Ok(())
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: the tool printing a root other than the one the packer
    // writes in a data file's line, or a SHA-512 other than the line's.
    #[test]
    fn the_report_states_the_line_the_packer_writes()
    {
        let bytes: Vec<u8> = (0..9000u32).map(|i| (i % 251) as u8).collect();
        let printed = report(&bytes).unwrap();
        let root = objsig::app::tree::tree_root(&bytes).unwrap();
        assert_eq!(
            printed,
            format!(
                "length 9000\nsha512 {}\nroot {}\n",
                hex(&crypto::sha512(&bytes)),
                hex(&root)
            )
        );
        assert!(report(b"short").unwrap().contains("carries none"));
        report(b"").unwrap_err();
    }
}
