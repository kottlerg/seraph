// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/nproc/src/main.rs

//! `nproc`: write the number of CPUs available to the process and a newline.
//! It takes no flag and no operand (programs/nproc/README.md).

use std::io::Write;

use cli_support::{EXIT_FAILURE, report, usage};

const TOOL: &str = "nproc";
const SYNOPSIS: &str = "";

fn main()
{
    if std::env::args().nth(1).is_some()
    {
        usage(TOOL, SYNOPSIS);
    }
    let count = match std::thread::available_parallelism()
    {
        Ok(count) => count,
        Err(e) =>
        {
            report(TOOL, "available_parallelism", &e);
            std::process::exit(EXIT_FAILURE);
        }
    };
    let mut out = std::io::stdout().lock();
    if let Err(e) = writeln!(out, "{count}").and_then(|()| out.flush())
    {
        report(TOOL, "stdout", &e);
        std::process::exit(EXIT_FAILURE);
    }
}
