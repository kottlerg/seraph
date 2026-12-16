// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fixtures/leader/src/files.rs

//! The file commands, through `std::fs` on the leader's own namespace root,
//! its session's view: `write <path> <text>`, `read <path>`, `rm <path>`
//! and `ls <dir>`. svctest's sessiond phase drives them over the view's
//! in-memory trees (`services/svctest/src/phases/session_scratch.rs`).

use std::io::ErrorKind;

/// The line of a file command: what it did, or `leader: <path>: <error>`.
pub fn line(command: &str, args: &[&str]) -> String
{
    let outcome = match (command, args)
    {
        ("write", [path, text @ ..]) =>
        {
            std::fs::write(path, text.join(" ")).map(|()| format!("wrote {path}"))
        }
        ("read", [path]) => match std::fs::read(path)
        {
            Ok(bytes) => Ok(format!("read {path} {}", String::from_utf8_lossy(&bytes))),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(format!("read {path} missing")),
            Err(e) => Err(e),
        },
        ("rm", [path]) => std::fs::remove_file(path).map(|()| format!("removed {path}")),
        ("ls", [dir]) => listing(dir).map(|names| format!("ls {dir}: {}", names.join(" "))),
        _ => return format!("leader: usage: {command} {}", usage(command)),
    };
    let path = args.first().copied().unwrap_or_default();
    outcome.unwrap_or_else(|e| format!("leader: {path}: {e}"))
}

/// The names `dir` lists, in name order.
fn listing(dir: &str) -> std::io::Result<Vec<String>>
{
    let mut names = Vec::new();
    for entry in std::fs::read_dir(dir)?
    {
        names.push(entry?.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    Ok(names)
}

/// The arguments `command` takes.
fn usage(command: &str) -> &'static str
{
    match command
    {
        "write" => "<path> <text>",
        "ls" => "<dir>",
        _ => "<path>",
    }
}
