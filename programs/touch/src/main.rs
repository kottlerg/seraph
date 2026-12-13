// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/touch/src/main.rs

//! `touch file...`: create each file that does not exist, empty. An existing
//! file or directory is left as it is: Seraph's filesystems keep no times to
//! update. An operand that cannot be created is an error line, and the
//! operands after it are still run (programs/touch/README.md).

use cli_support::{EXIT_FAILURE, report, resolve, split_flags, usage};

const TOOL: &str = "touch";
const SYNOPSIS: &str = "file...";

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
        let path = resolve(operand);
        if std::fs::metadata(&path).is_ok_and(|m| m.is_dir())
        {
            continue;
        }
        if let Err(e) = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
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
