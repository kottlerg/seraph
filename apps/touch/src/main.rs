// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/touch/src/main.rs

//! `touch file...`: create each file that does not exist, empty. An existing
//! file or directory is left as it is: Seraph's filesystems keep no times to
//! update. An operand that cannot be created is an error line, and the
//! operands after it are still run (apps/touch/README.md).

use cli_support::{EXIT_FAILURE, report, resolve, split_flags, usage};

const TOOL: &str = "touch";
const SYNOPSIS: &str = "file...";

/// Create the file `path` unless a file or a directory of that name exists.
fn create(path: &str) -> std::io::Result<()>
{
    if std::fs::metadata(path).is_ok_and(|m| m.is_dir())
    {
        return Ok(());
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map(drop)
}

fn main()
{
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Ok(parsed) = split_flags(&args, "")
    else
    {
        usage(TOOL, SYNOPSIS)
    };
    if parsed.operands.is_empty()
    {
        usage(TOOL, SYNOPSIS);
    }
    let mut failed = false;
    for operand in parsed.operands
    {
        if let Err(e) = resolve(operand).and_then(|path| create(&path))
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
