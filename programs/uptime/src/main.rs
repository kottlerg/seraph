// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/uptime/src/main.rs

//! `uptime`: write how long the kernel timer has run, as `up HH:MM:SS`. It
//! takes no flag and no operand (programs/uptime/README.md).

use std::io::Write;

use cli_support::{EXIT_FAILURE, report, usage};
use syscall_abi::SystemInfoType;

const TOOL: &str = "uptime";
const SYNOPSIS: &str = "";

fn main()
{
    if std::env::args().nth(1).is_some()
    {
        usage(TOOL, SYNOPSIS);
    }
    let micros = match syscall::system_info(SystemInfoType::ElapsedUs as u64)
    {
        Ok(micros) => micros,
        Err(code) =>
        {
            report(TOOL, "clock", &format!("system info call failed ({code})"));
            std::process::exit(EXIT_FAILURE);
        }
    };
    let mut out = std::io::stdout().lock();
    if let Err(e) = writeln!(out, "{}", uptime::format_uptime(micros)).and_then(|()| out.flush())
    {
        report(TOOL, "stdout", &e);
        std::process::exit(EXIT_FAILURE);
    }
}
