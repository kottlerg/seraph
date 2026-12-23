// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/stat/src/main.rs

//! `stat path...`: write one line per operand, `<operand>: <kind>, <size>
//! bytes`. An operand that cannot be read is an error line, and the operands
//! after it are still written. No standard input is read
//! (apps/stat/README.md).

use std::io::Write;

use cli_support::{EXIT_FAILURE, report, resolve, split_flags, usage};
use stat::{Kind, describe};

const TOOL: &str = "stat";
const SYNOPSIS: &str = "path...";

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
        match resolve(operand).and_then(std::fs::metadata)
        {
            Ok(meta) =>
            {
                let kind = if meta.is_dir()
                {
                    Kind::Directory
                }
                else if meta.is_file()
                {
                    Kind::RegularFile
                }
                else
                {
                    Kind::Other
                };
                if let Err(e) = writeln!(out, "{}", describe(operand, kind, meta.len()))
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
