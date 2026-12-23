// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/head/src/main.rs

//! `head [-n count] file...`: write the first `count` lines of each file
//! (10 by default). With several files, each one's lines follow a
//! `==> <file> <==` header, and a blank line separates one file from the
//! next. An operand that cannot be read is an error line, and the files
//! after it are still written. No standard input is read: a file operand
//! is required (apps/head/README.md).

use std::io::Write;

use cli_support::{EXIT_FAILURE, line_count, report, resolve, usage};

const TOOL: &str = "head";
const SYNOPSIS: &str = "[-n count] file...";

/// The lines written per file without `-n`.
const DEFAULT_LINES: usize = 10;

fn main()
{
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Ok((count, operands)) = line_count(&args, DEFAULT_LINES)
    else
    {
        usage(TOOL, SYNOPSIS)
    };
    if operands.is_empty()
    {
        usage(TOOL, SYNOPSIS);
    }
    let mut out = std::io::stdout().lock();
    let mut failed = false;
    let mut first = true;
    for operand in operands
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
        let written = if operands.len() > 1
        {
            let gap = if first { "" } else { "\n" };
            writeln!(out, "{gap}==> {operand} <==")
        }
        else
        {
            Ok(())
        }
        .and_then(|()| out.write_all(head::first_lines(&bytes, count)));
        first = false;
        if let Err(e) = written
        {
            report(TOOL, "stdout", &e);
            std::process::exit(EXIT_FAILURE);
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
