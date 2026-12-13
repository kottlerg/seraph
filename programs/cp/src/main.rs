// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/cp/src/main.rs

//! `cp source dest` or `cp source... directory`: copy each source file's
//! bytes to its target, truncating a target that exists. A source that is a
//! directory, or that is the target itself, is an error line, and the
//! sources after it are still copied. No standard input is read
//! (programs/cp/README.md).

use std::fs::File;

use cli_support::{EXIT_FAILURE, absolute, report, split_flags, usage};

const TOOL: &str = "cp";
const SYNOPSIS: &str = "source dest | source... directory";

/// Copy `source` to `target`, both as typed; whether it succeeded. The error
/// line is written here.
fn copy_one(source: &str, target: &str) -> bool
{
    let (Some(from), Some(to)) = (absolute(source), absolute(target))
    else
    {
        let relative = if source.starts_with('/')
        {
            target
        }
        else
        {
            source
        };
        report(
            TOOL,
            relative,
            &"relative, and the working directory's path is unknown",
        );
        return false;
    };
    if from == to
    {
        report(TOOL, source, &"is the same file as the target");
        return false;
    }
    if std::fs::metadata(&from).is_ok_and(|m| m.is_dir())
    {
        report(TOOL, source, &"is a directory; cp copies files only");
        return false;
    }
    let mut reader = match File::open(&from)
    {
        Ok(file) => file,
        Err(e) =>
        {
            report(TOOL, source, &e);
            return false;
        }
    };
    let mut writer = match File::create(&to)
    {
        Ok(file) => file,
        Err(e) =>
        {
            report(TOOL, target, &e);
            return false;
        }
    };
    if let Err(e) = std::io::copy(&mut reader, &mut writer)
    {
        report(TOOL, target, &e);
        return false;
    }
    true
}

fn main()
{
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Ok(parsed) = split_flags(&args, "")
    else
    {
        usage(TOOL, SYNOPSIS)
    };
    let is_dir =
        |operand: &str| std::fs::metadata(cli_support::resolve(operand)).is_ok_and(|m| m.is_dir());
    let Ok(pairs) = cp::plan(parsed.operands, is_dir)
    else
    {
        usage(TOOL, SYNOPSIS)
    };
    let mut failed = false;
    for (source, target) in &pairs
    {
        if !copy_one(source, target)
        {
            failed = true;
        }
    }
    if failed
    {
        std::process::exit(EXIT_FAILURE);
    }
}
