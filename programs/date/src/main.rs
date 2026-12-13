// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/date/src/main.rs

//! `date`: write the wall clock in UTC in the POSIX default format. It takes
//! no flag and no operand (programs/date/README.md).

use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use cli_support::{EXIT_FAILURE, report, usage};

const TOOL: &str = "date";
const SYNOPSIS: &str = "";

fn main()
{
    if std::env::args().nth(1).is_some()
    {
        usage(TOOL, SYNOPSIS);
    }
    let now = SystemTime::now();
    // The runtime answers the epoch itself when timed cannot be reached.
    let secs = match now.duration_since(UNIX_EPOCH)
    {
        Ok(since) if now != UNIX_EPOCH => since.as_secs(),
        _ =>
        {
            report(TOOL, "clock", &"the wall clock is unavailable");
            std::process::exit(EXIT_FAILURE);
        }
    };
    let mut out = std::io::stdout().lock();
    if let Err(e) = writeln!(out, "{}", date::format_utc(secs)).and_then(|()| out.flush())
    {
        report(TOOL, "stdout", &e);
        std::process::exit(EXIT_FAILURE);
    }
}
