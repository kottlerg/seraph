// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/run/src/main.rs

//! The runner: the entry `run` of the base app `seraph.run`, which runs a
//! file no key signed for a session's leader (docs/signing.md § Code with no
//! signer). A leader creates no agent, so std launches this entry as a job
//! for a file the leader names on a job badge, with the argv
//! `/apps/seraph.run/bin/run <file> <arguments>...`
//! (runtime/ruststd/README.md § Spawning). The runner spawns the file with
//! `std::process::Command`, which creates it as the runner's agent: it runs
//! under the runner's launch view, holding the runner's grants and not the
//! leader's, with the runner's standard streams and environment. The runner
//! waits for it and exits with its status.

use std::process::{Command, ExitCode};

/// Exit status when no file is named.
const EXIT_USAGE: u8 = 2;

/// Exit status when the file names nothing the runner's view holds.
const EXIT_NOT_FOUND: u8 = 127;

/// Exit status when the file is found and not started: procmgr refuses the
/// agent (`PermissionDenied` in a tree its profile leaves sealed), or the
/// file is no executable for this machine.
const EXIT_NOT_STARTED: u8 = 126;

/// Exit status of an agent that ended without one of its own, killed or
/// faulted.
const EXIT_NO_STATUS: u8 = 1;

fn main() -> ExitCode
{
    let mut args = std::env::args().skip(1);
    let Some(file) = args.next()
    else
    {
        eprintln!("run: no file named");
        return ExitCode::from(EXIT_USAGE);
    };
    match Command::new(&file).args(args).status()
    {
        Ok(status) => ExitCode::from(
            status
                .code()
                .and_then(|code| u8::try_from(code).ok())
                .unwrap_or(EXIT_NO_STATUS),
        ),
        Err(e) =>
        {
            eprintln!("run: {file}: {e}");
            if e.kind() == std::io::ErrorKind::NotFound
            {
                ExitCode::from(EXIT_NOT_FOUND)
            }
            else
            {
                ExitCode::from(EXIT_NOT_STARTED)
            }
        }
    }
}
