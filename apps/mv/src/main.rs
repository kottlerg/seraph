// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/mv/src/main.rs

//! `mv source dest` or `mv source... directory`: move each source to its
//! target. Within one directory a move is a rename. Seraph's filesystems
//! rename only within a directory, so a file moved to another directory is
//! copied there and then removed, and a directory moved to another directory
//! is an error. A target that exists and is not a directory is never replaced.
//! A source whose path is the target's, or that cannot be moved, is an error
//! line, and the sources after it are still moved. No standard input is read
//! (apps/mv/README.md).

use std::fs::File;

use cli_support::{EXIT_FAILURE, absolute, report, split_flags, usage};

const TOOL: &str = "mv";
const SYNOPSIS: &str = "source dest | source... directory";

/// Move `source` to `target`, both as typed; whether it succeeded. The error
/// line is written here.
fn move_one(source: &str, target: &str) -> bool
{
    let from = match absolute(source)
    {
        Ok(path) => path,
        Err(e) =>
        {
            report(TOOL, source, &e);
            return false;
        }
    };
    let to = match absolute(target)
    {
        Ok(path) => path,
        Err(e) =>
        {
            report(TOOL, target, &e);
            return false;
        }
    };
    if from == to
    {
        report(TOOL, source, &"is the same file as the target");
        return false;
    }
    let moved = if mv::parent(&from) == mv::parent(&to)
    {
        std::fs::rename(&from, &to)
    }
    else
    {
        match std::fs::metadata(&from)
        {
            Ok(meta) if meta.is_dir() =>
            {
                report(
                    TOOL,
                    source,
                    &"is a directory; a directory moves only within its directory",
                );
                return false;
            }
            Ok(_) => copy_then_remove(&from, &to),
            Err(e) => Err(e),
        }
    };
    if let Err(e) = moved
    {
        report(TOOL, source, &e);
        return false;
    }
    true
}

/// Move the file `from` to `to` in another directory: copy its bytes, then
/// remove it. The source is removed only once the copy is whole. A target
/// that exists is `AlreadyExists` before anything is written, as a rename's
/// is: it may be the source itself under another spelling, which a copy would
/// empty and the removal then lose.
fn copy_then_remove(from: &str, to: &str) -> std::io::Result<()>
{
    let mut reader = File::open(from)?;
    let mut writer = File::create_new(to)?;
    std::io::copy(&mut reader, &mut writer)?;
    writer.sync_all()?;
    std::fs::remove_file(from)
}

fn main()
{
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Ok(parsed) = split_flags(&args, "")
    else
    {
        usage(TOOL, SYNOPSIS)
    };
    let is_dir = |operand: &str| {
        cli_support::resolve(operand)
            .and_then(std::fs::metadata)
            .is_ok_and(|m| m.is_dir())
    };
    let Ok(pairs) = mv::plan(parsed.operands, is_dir)
    else
    {
        usage(TOOL, SYNOPSIS)
    };
    let mut failed = false;
    for (source, target) in &pairs
    {
        if !move_one(source, target)
        {
            failed = true;
        }
    }
    if failed
    {
        std::process::exit(EXIT_FAILURE);
    }
}
