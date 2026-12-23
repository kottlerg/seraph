// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/mkdir/src/main.rs

//! `mkdir [-p] dir...`: make each directory. Without `-p` an existing
//! directory or a missing parent is an error; with `-p` the parents are made
//! and an existing directory is not an error. An operand that fails is an
//! error line, and the operands after it are still run
//! (apps/mkdir/README.md).

use cli_support::{EXIT_FAILURE, report, resolve, split_flags, usage};

const TOOL: &str = "mkdir";
const SYNOPSIS: &str = "[-p] dir...";

/// Make the directory `path` and those above it. A directory that exists is
/// taken as made before any is made: `/` and the entries of the view's root
/// are directories no driver makes.
fn make_with_parents(path: &str) -> std::io::Result<()>
{
    if std::fs::metadata(path).is_ok_and(|m| m.is_dir())
    {
        return Ok(());
    }
    std::fs::create_dir_all(path)
}

fn main()
{
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Ok(parsed) = split_flags(&args, "p")
    else
    {
        usage(TOOL, SYNOPSIS)
    };
    if parsed.operands.is_empty()
    {
        usage(TOOL, SYNOPSIS);
    }
    let make = if parsed.flags.contains(&'p')
    {
        make_with_parents
    }
    else
    {
        |path: &str| std::fs::create_dir(path)
    };
    let mut failed = false;
    for operand in parsed.operands
    {
        if let Err(e) = resolve(operand).and_then(|path| make(&path))
        {
            report(TOOL, operand, &e);
            failed = true;
        }
    }
    if failed
    {
        std::process::exit(EXIT_FAILURE);
    }
}
