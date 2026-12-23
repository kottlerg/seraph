// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/usertest/src/runtime.rs

//! The runtime checks that need a session: the compatibility variables an
//! agent and a command it spawns each compute from their own view
//! (runtime/ruststd/README.md § Compatibility variables), and the refusal of
//! a checkpoint on a launcher handle (§ Checkpoint). The cases follow
//! apps/usertest/README.md § Runtime.

use std::io::ErrorKind;
use std::os::seraph::checkpoint::take;
use std::os::seraph::process::{ChildExt, CommandExt};
use std::process::{Command, Stdio};

use crate::report;

/// The executable of `test.seraph.nested`, program-modes, whose `view` mode
/// checks the process it runs in.
const SOURCE: &str = "/apps/test.seraph.nested/bin/nested";

/// The copy of [`SOURCE`] the runner creates as its agent, a file no seal
/// names.
const AGENT_FILE: &str = "/temp/usertest-runtime";

/// The command the agent spawns, the entry of `test.seraph.nested`, which
/// asks no path.
const COMMAND: &str = "/commands/nested";

/// The command of `test.seraph.asks.temp`, whose entry asks `temp` alone.
const TEMP_COMMAND: &str = "/commands/temp";

/// Run the checks and log each verdict; the count of failed ones is
/// returned.
pub fn check(resolver: u64) -> usize
{
    report(
        "runtime: an agent's variables, and those of a command it spawns",
        agent_command(resolver),
    )
    .saturating_add(report(
        "runtime: a checkpoint on a launcher handle",
        launcher_checkpoint(resolver),
    ))
}

/// A job badge whose ceiling is `ceiling`; the caller deletes it.
fn job(resolver: u64, ceiling: &[&str]) -> Result<u64, String>
{
    crate::launch::job_badge(resolver, &crate::launch::paths_of(ceiling)?)?
        .map_err(|code| format!("JOB_BADGE replied {code:#x}"))
}

/// The runner creates [`AGENT_FILE`] as its agent, whose variables name what
/// the runner's view holds, its `/files` and `/runtime`. The agent spawns
/// [`COMMAND`], an app of its own whose view holds neither: its variables
/// name its own `/scratch`, and none of the agent's crosses.
fn agent_command(resolver: u64) -> Result<(), String>
{
    let body = std::fs::read(SOURCE).map_err(|e| format!("reading {SOURCE}: {e}"))?;
    std::fs::write(AGENT_FILE, body).map_err(|e| format!("writing {AGENT_FILE}: {e}"))?;
    let outcome = job(resolver, &["/files", "/temp", "/runtime", "/commands"]).map(|badge| {
        let status = Command::new(AGENT_FILE)
            .job_badge(badge)
            .args([
                "view",
                "exe:/temp/usertest-runtime",
                "env:HOME=/files",
                "env:XDG_CONFIG_HOME=/scratch/config",
                "env:XDG_DATA_HOME=/scratch",
                "env:XDG_CACHE_HOME=/scratch",
                "env:XDG_RUNTIME_DIR=/runtime",
            ])
            .arg(format!("spawn:ok:-:{COMMAND}"))
            .args([
                "view",
                "exe:/apps/test.seraph.nested/bin/nested",
                "absent:/files",
                "absent:/runtime",
                "env:HOME=/scratch",
                "env:XDG_CONFIG_HOME=/scratch/config",
                "env:XDG_DATA_HOME=/scratch",
                "env:XDG_CACHE_HOME=/scratch",
                "env:XDG_RUNTIME_DIR",
            ])
            .status();
        let _ = syscall::cap_delete(badge);
        status
    });
    let _ = std::fs::remove_file(AGENT_FILE);
    match outcome?
    {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!("the runner exited {status}")),
        Err(e) => Err(format!("the runner not launched: {e}")),
    }
}

/// `std::os::seraph::checkpoint::take` on the launcher handle of a command
/// started on a job badge is refused `PermissionDenied`: procmgr admits a
/// `CHECKPOINT` on a process handle alone.
fn launcher_checkpoint(resolver: u64) -> Result<(), String>
{
    let badge = job(resolver, &["/temp"])?;
    let spawned = Command::new(TEMP_COMMAND)
        .job_badge(badge)
        .args(["view", "lists:/:apps,temp,scratch,self"])
        .stdin(Stdio::null())
        .spawn();
    let _ = syscall::cap_delete(badge);
    let mut child = spawned.map_err(|e| format!("{TEMP_COMMAND} not spawned: {e}"))?;
    let refusal = match take(child.process_handle())
    {
        Err(e) if e.kind() == ErrorKind::PermissionDenied => Ok(()),
        Err(e) => Err(format!("refused {e:?}, not PermissionDenied")),
        Ok(_) => Err("a checkpoint was taken".to_owned()),
    };
    let status = child
        .wait()
        .map_err(|e| format!("{TEMP_COMMAND} not waited for: {e}"))?;
    refusal.and(
        if status.success()
        {
            Ok(())
        }
        else
        {
            Err(format!("{TEMP_COMMAND} exited {status}"))
        },
    )
}
