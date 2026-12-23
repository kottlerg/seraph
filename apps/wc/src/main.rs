// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/wc/src/main.rs

//! `wc [-l] [-w] [-c] file...`: write the line, word and byte counts of each
//! file, and with several files their sum as `total`. An operand that cannot
//! be read is an error line, is left out of the total, and the files after
//! it are still counted. No standard input is read: a file operand is
//! required (apps/wc/README.md).

use std::io::Write;

use cli_support::{EXIT_FAILURE, report, resolve, split_flags, usage};
use wc::{Counts, Selection, count, line};

const TOOL: &str = "wc";
const SYNOPSIS: &str = "[-l] [-w] [-c] file...";

fn main()
{
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Ok(parsed) = split_flags(&args, "lwc")
    else
    {
        usage(TOOL, SYNOPSIS)
    };
    if parsed.operands.is_empty()
    {
        usage(TOOL, SYNOPSIS);
    }
    let selection = Selection::from_flags(&parsed.flags);
    let mut out = std::io::stdout().lock();
    let mut failed = false;
    let mut total = Counts::default();
    for operand in parsed.operands
    {
        let bytes = match resolve(operand).and_then(std::fs::read)
        {
            Ok(bytes) => bytes,
            Err(e) =>
            {
                report(TOOL, operand, &e);
                failed = true;
                continue;
            }
        };
        let counts = count(&bytes);
        total.add(&counts);
        if let Err(e) = writeln!(out, "{}", line(&counts, &selection, operand))
        {
            report(TOOL, "stdout", &e);
            std::process::exit(EXIT_FAILURE);
        }
    }
    if parsed.operands.len() > 1
        && let Err(e) = writeln!(out, "{}", line(&total, &selection, "total"))
    {
        report(TOOL, "stdout", &e);
        std::process::exit(EXIT_FAILURE);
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
