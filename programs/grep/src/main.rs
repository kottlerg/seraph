// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/grep/src/main.rs

//! `grep [-i] [-v] [-n] [-c] pattern file...`: write the lines of each file
//! that contain the fixed string `pattern`. With several files each line
//! is prefixed with its file name. Exit status 0 when any line was selected,
//! 1 when none was, 2 when an operand failed or the command line was
//! malformed. No standard input is read: a file operand is required
//! (programs/grep/README.md).

use std::io::Write;

use cli_support::{EXIT_FAILURE, EXIT_USAGE, report, resolve, split_flags, usage};
use grep::{Options, selected};

const TOOL: &str = "grep";
const SYNOPSIS: &str = "[-i] [-v] [-n] [-c] pattern file...";

fn main()
{
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Ok(parsed) = split_flags(&args, "ivnc")
    else
    {
        usage(TOOL, SYNOPSIS)
    };
    let Some((pattern, files)) = parsed.operands.split_first()
    else
    {
        usage(TOOL, SYNOPSIS)
    };
    if files.is_empty()
    {
        usage(TOOL, SYNOPSIS);
    }
    let options = Options::from_flags(&parsed.flags);
    let several = files.len() > 1;
    let mut out = std::io::stdout().lock();
    let mut failed = false;
    let mut any = false;
    for operand in files
    {
        let bytes = match std::fs::read(resolve(operand))
        {
            Ok(bytes) => bytes,
            Err(e) =>
            {
                report(TOOL, operand, &e);
                failed = true;
                continue;
            }
        };
        let found = selected(&bytes, pattern.as_bytes(), &options);
        any |= !found.is_empty();
        let prefix = if several
        {
            format!("{operand}:")
        }
        else
        {
            String::new()
        };
        let written = write_file(&mut out, &prefix, options, &found);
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
        std::process::exit(EXIT_USAGE);
    }
    std::process::exit(i32::from(!any));
}

/// Write one file's result, each line after `prefix` (its name and a colon
/// when there are several files): its selected lines, or with `-c` their
/// count.
fn write_file(
    out: &mut impl Write,
    prefix: &str,
    options: Options,
    found: &[(usize, &[u8])],
) -> std::io::Result<()>
{
    if options.count
    {
        return writeln!(out, "{prefix}{}", found.len());
    }
    for (number, text) in found
    {
        out.write_all(prefix.as_bytes())?;
        if options.number
        {
            write!(out, "{number}:")?;
        }
        out.write_all(text)?;
        out.write_all(b"\n")?;
    }
    Ok(())
}
