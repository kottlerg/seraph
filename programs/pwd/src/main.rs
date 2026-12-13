// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/pwd/src/main.rs

//! `pwd`: write the absolute path of the working directory and a newline. It
//! takes no flag and no operand (programs/pwd/README.md).

use std::io::Write;

use cli_support::{EXIT_FAILURE, report, usage};

const TOOL: &str = "pwd";
const SYNOPSIS: &str = "";

fn main()
{
    if std::env::args().nth(1).is_some()
    {
        usage(TOOL, SYNOPSIS);
    }
    let cwd = match std::env::current_dir()
    {
        Ok(cwd) => cwd,
        Err(e) =>
        {
            report(TOOL, ".", &e);
            std::process::exit(EXIT_FAILURE);
        }
    };
    let mut out = std::io::stdout().lock();
    if let Err(e) = writeln!(out, "{}", cwd.display()).and_then(|()| out.flush())
    {
        report(TOOL, "stdout", &e);
        std::process::exit(EXIT_FAILURE);
    }
}
