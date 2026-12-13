// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/ls/src/main.rs

//! `ls [path...]`: list the entries of each directory, or each other operand
//! as typed (the working directory with no operand). Names are sorted by
//! byte, one per line; with several operands each directory's names follow an
//! `<operand>:` line. An operand that cannot be read is an error line, and the
//! operands after it are still listed. No standard input is read
//! (programs/ls/README.md).

use std::io::Write;

use cli_support::{EXIT_FAILURE, report, resolve, split_flags, usage};
use ls::{Group, render, sorted};

const TOOL: &str = "ls";
const SYNOPSIS: &str = "[path...]";

/// The entry names of the directory at `path`.
fn entries(path: &str) -> std::io::Result<Vec<String>>
{
    let mut names = Vec::new();
    for entry in std::fs::read_dir(path)?
    {
        names.push(entry?.file_name().to_string_lossy().into_owned());
    }
    Ok(sorted(names))
}

/// What to list for `operand`: its names if a directory, else nothing.
fn group(operand: &str) -> std::io::Result<Group>
{
    let path = resolve(operand);
    let names = if std::fs::metadata(&path)?.is_dir()
    {
        Some(entries(&path)?)
    }
    else
    {
        None
    };
    Ok(Group {
        operand: operand.to_owned(),
        names,
    })
}

fn main()
{
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Ok(parsed) = split_flags(&args, "")
    else
    {
        usage(TOOL, SYNOPSIS)
    };
    let operands: Vec<String> = if parsed.operands.is_empty()
    {
        vec![".".to_owned()]
    }
    else
    {
        parsed.operands.to_vec()
    };
    let mut failed = false;
    let mut groups = Vec::new();
    for operand in &operands
    {
        match group(operand)
        {
            Ok(group) => groups.push(group),
            Err(e) =>
            {
                report(TOOL, operand, &e);
                failed = true;
            }
        }
    }
    let mut out = std::io::stdout().lock();
    if let Err(e) = out
        .write_all(render(&groups, operands.len()).as_bytes())
        .and_then(|()| out.flush())
    {
        report(TOOL, "stdout", &e);
        std::process::exit(EXIT_FAILURE);
    }
    if failed
    {
        std::process::exit(EXIT_FAILURE);
    }
}
