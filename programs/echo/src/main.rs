// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/echo/src/main.rs

//! `echo [-n] [string...]`: write the arguments joined by single spaces and a
//! newline. A first argument of exactly `-n` is dropped and the newline is
//! not written. No other option and no escape is read
//! (programs/echo/README.md).

use std::io::Write;

use cli_support::{EXIT_FAILURE, report};

const TOOL: &str = "echo";

fn main()
{
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (newline, words) = match args.split_first()
    {
        Some((first, rest)) if first == "-n" => (false, rest),
        _ => (true, args.as_slice()),
    };
    let mut out = std::io::stdout().lock();
    let mut line = words.join(" ");
    if newline
    {
        line.push('\n');
    }
    if let Err(e) = out.write_all(line.as_bytes()).and_then(|()| out.flush())
    {
        report(TOOL, "stdout", &e);
        std::process::exit(EXIT_FAILURE);
    }
}
