// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/cat/src/main.rs

//! `cat file...`: write each file's bytes to stdout, in the order named.
//!
//! An operand that cannot be read is an error line, and the files after it
//! are still written. `cat` reads no standard input: with no pipes a command
//! can only be fed what is typed at the shell, which has no end-of-input
//! key, so a file operand is required (apps/cat/README.md).

use std::io::Write;

use cli_support::{EXIT_FAILURE, report, resolve, split_flags, usage};

const TOOL: &str = "cat";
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
    let mut out = std::io::stdout().lock();
    let mut failed = false;
    for operand in parsed.operands
    {
        match resolve(operand).and_then(std::fs::read)
        {
            Ok(bytes) =>
            {
                if let Err(e) = out.write_all(&bytes)
                {
                    report(TOOL, "stdout", &e);
                    std::process::exit(EXIT_FAILURE);
                }
            }
            Err(e) =>
            {
                report(TOOL, operand, &e);
                failed = true;
            }
        }
    }
    if let Err(e) = out.flush()
    {
        report(TOOL, "stdout", &e);
        failed = true;
    }
    if failed
    {
        std::process::exit(EXIT_FAILURE);
    }
}
