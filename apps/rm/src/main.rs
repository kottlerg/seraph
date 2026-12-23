// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/rm/src/main.rs

//! `rm [-r] [-f] path...`: remove each file; with `-r`, a directory and what
//! it holds too. `-f` makes an operand that does not exist no error. An
//! operand ending in `.` or `..`, or resolving to `/`, is refused. An
//! operand that fails is an error line, and the operands after it are still
//! removed (apps/rm/README.md).

use std::io::ErrorKind;

use cli_support::{EXIT_FAILURE, report, resolve, split_flags, usage};

const TOOL: &str = "rm";
const SYNOPSIS: &str = "[-r] [-f] path...";

/// What the flags ask of each removal.
struct Mode
{
    /// `-r`: a directory goes with what it holds.
    recursive: bool,
    /// `-f`: an operand that does not exist is no error.
    force: bool,
}

/// Remove `operand`; whether it succeeded. The error line is written here.
fn remove_one(operand: &str, mode: &Mode) -> bool
{
    let path = match resolve(operand)
    {
        Ok(path) => path,
        Err(e) if mode.force && e.kind() == ErrorKind::NotFound => return true,
        Err(e) =>
        {
            report(TOOL, operand, &e);
            return false;
        }
    };
    if rm::refused(operand, &path)
    {
        report(TOOL, operand, &"refusing to remove '.', '..' or '/'");
        return false;
    }
    let meta = match std::fs::metadata(&path)
    {
        Ok(meta) => meta,
        Err(e) if mode.force && e.kind() == ErrorKind::NotFound => return true,
        Err(e) =>
        {
            report(TOOL, operand, &e);
            return false;
        }
    };
    let removed = if meta.is_dir()
    {
        if !mode.recursive
        {
            report(TOOL, operand, &"is a directory");
            return false;
        }
        std::fs::remove_dir_all(&path)
    }
    else
    {
        std::fs::remove_file(&path)
    };
    if let Err(e) = removed
    {
        report(TOOL, operand, &e);
        return false;
    }
    true
}

fn main()
{
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Ok(parsed) = split_flags(&args, "rf")
    else
    {
        usage(TOOL, SYNOPSIS)
    };
    let mode = Mode {
        recursive: parsed.flags.contains(&'r'),
        force: parsed.flags.contains(&'f'),
    };
    if parsed.operands.is_empty()
    {
        if mode.force
        {
            return;
        }
        usage(TOOL, SYNOPSIS);
    }
    let mut failed = false;
    for operand in parsed.operands
    {
        if !remove_one(operand, &mode)
        {
            failed = true;
        }
    }
    if failed
    {
        std::process::exit(EXIT_FAILURE);
    }
}
