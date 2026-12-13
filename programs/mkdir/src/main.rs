// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/mkdir/src/main.rs

//! `mkdir [-p] dir...`: make each directory. Without `-p` an existing
//! directory or a missing parent is an error; with `-p` the parents are made
//! and an existing directory is not an error. An operand that fails is an
//! error line, and the operands after it are still run
//! (programs/mkdir/README.md).

use cli_support::{EXIT_FAILURE, report, resolve, split_flags, usage};

const TOOL: &str = "mkdir";
const SYNOPSIS: &str = "[-p] dir...";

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
    let parents = parsed.flags.contains(&'p');
    let mut failed = false;
    for operand in parsed.operands
    {
        let path = resolve(operand);
        let made = if parents
        {
            std::fs::create_dir_all(&path)
        }
        else
        {
            std::fs::create_dir(&path)
        };
        if let Err(e) = made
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
