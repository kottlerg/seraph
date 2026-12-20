// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/usertest/src/spawn.rs

//! The spawn checks: launch apps whose own process spawns children through
//! `std::process::Command`, which picks the route by where the path lies
//! (runtime/ruststd/README.md § Spawning), and checks its compatibility
//! variables (§ Compatibility variables), its own files and `current_exe`;
//! then the leader's own spawns of an app path, naming no job badge, then on the badges
//! of jobs it starts (`CommandExt::job_badge`). The
//! cases follow apps/usertest/README.md § Spawns.

use std::os::seraph::process::CommandExt;

use crate::launch::{Launch, succeeds};
use crate::report;

/// The app any caller may launch, which asks only `volume:wedged`, a
/// volume no spawner here holds.
const NESTED: &str = "test.seraph.nested";

/// The launches whose child checks its variables and spawns, in order.
const SPAWNS: [Launch; 10] = [
    Launch {
        identifier: "test.seraph.asks.none",
        ceiling: &[],
        paths: &[],
        cwd: None,
        checks: &[
            "late:PATH=/commands",
            "reads:/apps/test.seraph.asks.none/bin/none",
            "reads:/self/bundle/bin/none",
            "exe:/apps/test.seraph.asks.none/bin/none",
            "env:PATH=/commands",
            "env:TMPDIR=/scratch",
            "env:HOME=/scratch",
            "env:XDG_RUNTIME_DIR",
            "env:XDG_CONFIG_HOME=/scratch/config",
            "env:XDG_DATA_HOME=/scratch",
            "env:XDG_CACHE_HOME=/scratch",
            "env:PKG_CONFIG_PATH",
            "env:CMAKE_PREFIX_PATH",
            "env:CPATH",
            "env:LIBRARY_PATH",
            "spawn:ok:/self/bundle:/self/bundle/bin/none",
            "view",
            "pwd:/apps/test.seraph.asks.none",
            "lists:/:apps,scratch,self",
            "exe:/apps/test.seraph.asks.none/bin/none",
            "env:HOME=/scratch",
            ";",
            "spawn:notfound:/files:/apps/test.seraph.asks.none/bin/none",
            "view",
            ";",
            "spawn:ok:-:/self/bundle/bin/none",
            "view",
            "clock:timed",
            "unregistered:timed",
            "descriptor:/self/bundle/bin/none:/self/bundle/bin/none",
        ],
        again: false,
    },
    Launch {
        identifier: "test.seraph.asks.files",
        ceiling: &["/files"],
        paths: &["/files", "/apps/test.seraph.nested.files"],
        cwd: None,
        checks: &[
            "env:HOME=/files",
            "env:XDG_CONFIG_HOME=/scratch/config",
            "env:PKG_CONFIG_PATH=/apps/test.seraph.nested.files/lib/pkgconfig",
            "env:CMAKE_PREFIX_PATH=/apps/test.seraph.nested.files",
            "env:CPATH=/apps/test.seraph.nested.files/include",
            "env:LIBRARY_PATH=/apps/test.seraph.nested.files/lib",
            "spawn:ok:-:/apps/test.seraph.nested.files/bin/nested-files",
            "view",
            "lists:/:apps,files,scratch,self",
            "lists:/apps:test.seraph.nested.files",
            "writable:/files",
            "env:HOME=/files",
            "env:PKG_CONFIG_PATH",
            "exe:/apps/test.seraph.nested.files/bin/nested-files",
            ";",
            "spawn:ok:/apps/test.seraph.nested.files:/apps/test.seraph.nested.files/bin/nested-files",
            "view",
            "pwd:/apps/test.seraph.nested.files",
            ";",
            "spawn:both:/apps/test.seraph.nested.files:/apps/test.seraph.nested.files/bin/nested-files",
            "view",
            "pwd:/apps/test.seraph.nested.files",
        ],
        again: false,
    },
    Launch {
        identifier: "test.seraph.asks.files",
        ceiling: &["/files"],
        paths: &["/files", "/apps/test.seraph.nested"],
        cwd: None,
        checks: &[
            "env:CPATH=/apps/test.seraph.nested/include",
            "spawn:ok:-:/apps/test.seraph.nested/bin/nested",
            "view",
            "lists:/:apps,scratch,self",
            "lists:/apps:test.seraph.nested",
            "absent:/files",
            "env:HOME=/scratch",
            "env:CPATH",
            "exe:/apps/test.seraph.nested/bin/nested",
            ";",
            "spawn:notfound:/files:/apps/test.seraph.nested/bin/nested",
            "view",
            ";",
            "spawn:ok:-:/self/bundle/bin/files",
            "view",
            "env:HOME=/files",
            "env:CPATH=/apps/test.seraph.nested/include",
            "spawn:ok:-:/apps/test.seraph.nested/bin/nested",
            "view",
            "absent:/files",
            "env:HOME=/scratch",
            "env:CPATH",
        ],
        again: false,
    },
    Launch {
        identifier: "test.seraph.asks.none",
        ceiling: &[],
        paths: &["/apps/test.seraph.nested.files"],
        cwd: None,
        checks: &[
            "spawn:ok:-:/apps/test.seraph.nested.files/bin/nested-files",
            "view",
            "lists:/:apps,scratch,self",
            "absent:/files",
        ],
        again: false,
    },
    Launch {
        identifier: "test.seraph.asks.commands",
        ceiling: &["/commands", "/runtime"],
        paths: &["/commands", "/runtime"],
        cwd: None,
        checks: &[
            "env:XDG_RUNTIME_DIR=/runtime",
            "env:HOME=/scratch",
            "spawn:ok:-:/commands/nested",
            "view",
            "lists:/:apps,scratch,self",
            "env:XDG_RUNTIME_DIR",
            "exe:/apps/test.seraph.nested/bin/nested",
            ";",
            "spawn:ok:-:nested",
            "view",
            "exe:/apps/test.seraph.nested/bin/nested",
            ";",
            "spawn:denied:-:/commands/files",
            "view",
            ";",
            "spawn:notfound:-:absent",
            "view",
        ],
        again: false,
    },
    Launch {
        identifier: "test.seraph.asks.home",
        ceiling: &["/settings/common"],
        paths: &["/settings/common"],
        cwd: None,
        checks: &[
            "env:XDG_CONFIG_HOME=/settings/common",
            "env:HOME=/scratch",
            "env:XDG_RUNTIME_DIR",
        ],
        again: false,
    },
    Launch {
        identifier: "test.seraph.asks.namespace-read",
        ceiling: &["/files", "/runtime", "/settings/common"],
        paths: &["/files", "/runtime", "/settings/common"],
        cwd: None,
        checks: &[
            "env:HOME=/files",
            "env:XDG_RUNTIME_DIR=/runtime",
            "env:XDG_CONFIG_HOME=/settings/common",
        ],
        again: false,
    },
    Launch {
        identifier: "test.seraph.declares.storage",
        ceiling: &[],
        paths: &[
            "/settings/test.seraph.declares.storage",
            "/containers/test.seraph.declares.storage",
        ],
        cwd: None,
        checks: &[
            "env:HOME=/self/state",
            "env:XDG_CONFIG_HOME=/self/settings",
            "env:XDG_DATA_HOME=/self/state",
            "env:XDG_CACHE_HOME=/self/cache",
            "spawn:ok:/self/state:/self/bundle/bin/storage",
            "view",
            "pwd:/containers/test.seraph.declares.storage/state",
        ],
        again: false,
    },
    Launch {
        identifier: "test.seraph.asks.temp",
        ceiling: &["/temp"],
        paths: &["/temp"],
        cwd: None,
        checks: &["spawn:denied:-:/temp/usertest-agent"],
        again: false,
    },
    Launch {
        identifier: "test.seraph.declares.settings",
        ceiling: &[],
        paths: &[],
        cwd: None,
        checks: &[
            "env:XDG_CONFIG_HOME=/self/settings",
            "env:HOME=/scratch",
            "env:XDG_DATA_HOME=/scratch",
            "env:XDG_CACHE_HOME=/scratch",
        ],
        again: false,
    },
];

/// Run the spawn cases and log each verdict; the count of failed cases is
/// returned.
pub fn check(resolver: u64) -> usize
{
    let mut failed = 0usize;
    if let Err(why) = copy_agent()
    {
        failed = failed.saturating_add(report("spawn: the agent's file copied", Err(why)));
    }
    for launch in &SPAWNS
    {
        let what = format!(
            "spawn: from {} {}",
            launch.identifier,
            launch.paths.join(",")
        );
        let mut extra = 0usize;
        let verdict = succeeds(resolver, launch, &mut extra);
        failed = failed
            .saturating_add(extra)
            .saturating_add(report(&what, verdict));
    }
    for path in [
        format!("/apps/{NESTED}/bin/nested"),
        "/commands/nested".to_string(),
    ]
    {
        let verdict = leader_unsupported(&path);
        failed = failed.saturating_add(report(
            &format!("spawn refused: the leader's spawn of {path}"),
            verdict,
        ));
    }
    failed = failed.saturating_add(report(
        "spawn: the leader's spawn of /commands/temp on a job badge, ceiling /files,/temp",
        leader_on_badge(resolver),
    ));
    failed = failed.saturating_add(report(
        "spawn: the leader's badge, a refused launch, then one launch",
        leader_badge_once(resolver),
    ));
    let what = format!("spawn: the leader's spawn of {AGENT_FILE} on a job badge, by the runner");
    let failed = failed.saturating_add(report(&what, leader_runs_file(resolver)));
    let _ = std::fs::remove_file(AGENT_FILE);
    failed
}

/// The executable usertest copies to [`AGENT_FILE`]: the runner's tester,
/// whose `agent` mode checks the process it runs in (apps/run/README.md
/// § Tester).
const AGENT_SOURCE: &str = "/self/bundle/testers/run";

/// A file no seal names, in the session's `/temp`: a child of an app whose
/// entry carries no `runs-unsealed` is refused it, and the leader's spawn
/// of it on a job badge runs it by the runner.
const AGENT_FILE: &str = "/temp/usertest-agent";

/// Copy [`AGENT_SOURCE`] to [`AGENT_FILE`].
fn copy_agent() -> Result<(), String>
{
    let body = std::fs::read(AGENT_SOURCE).map_err(|e| format!("reading {AGENT_SOURCE}: {e}"))?;
    std::fs::write(AGENT_FILE, body).map_err(|e| format!("writing {AGENT_FILE}: {e}"))
}

/// usertest, the leader, starts a job and spawns [`AGENT_FILE`] on its badge:
/// std launches the runner, `seraph.run`'s entry `run`, which creates the
/// file as its agent. The agent is recorded as an agent of that entry,
/// created from the file's path, and runs under the runner's view: `/files`,
/// which the image grants give the runner, is present, `/settings` absent,
/// and `/apps` lists the runner's app alone. The runner exits with the
/// agent's status.
fn leader_runs_file(resolver: u64) -> Result<(), String>
{
    let badge = job(resolver, &[b"/files", b"/temp", b"/runtime", b"/commands"])?;
    let outcome = std::process::Command::new(AGENT_FILE)
        .job_badge(badge)
        .args(["agent", "seraph.run", "run", AGENT_FILE])
        .args([
            "present:/files",
            "absent:/settings",
            "lists:/apps=seraph.run",
        ])
        .status();
    let _ = syscall::cap_delete(badge);
    match outcome
    {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!("the runner exited {status}")),
        Err(e) => Err(format!("the runner not launched: {e}")),
    }
}

/// The command of `test.seraph.asks.temp`, whose entry asks `temp` alone.
const TEMP_COMMAND: &str = "/commands/temp";

/// Start a job whose ceiling is `ceiling`, its `/scratch` charged to
/// usertest's jobs node: the job badge, which the caller deletes.
fn job(resolver: u64, ceiling: &[&[u8]]) -> Result<u64, String>
{
    let paths = ipc::viewd_labels::Paths::new(ceiling)
        .ok_or_else(|| format!("the ceiling {ceiling:?} does not encode"))?;
    crate::launch::job_badge(resolver, &paths)?
        .map_err(|code| format!("JOB_BADGE replied {code:#x}"))
}

/// Spawn `TEMP_COMMAND` on `badge` with the `program-modes view` checks
/// `checks`, in the working directory `cwd` when given: the child's exit
/// status, or the spawn's error.
fn spawn_on(
    badge: u64,
    cwd: Option<&str>,
    checks: &[&str],
) -> std::io::Result<std::process::ExitStatus>
{
    let mut command = std::process::Command::new(TEMP_COMMAND);
    command.job_badge(badge).arg("view").args(checks);
    if let Some(cwd) = cwd
    {
        command.current_dir(cwd);
    }
    command.status()
}

/// usertest, the leader, starts a job whose ceiling holds `/files` and
/// `/temp` and spawns `TEMP_COMMAND` on its badge with
/// `std::process::Command`: the child's launch view holds its entry's one
/// ask, `/temp`, writable, and not `/files`, which the ceiling holds and
/// the entry does not ask, nor `/commands`.
fn leader_on_badge(resolver: u64) -> Result<(), String>
{
    let badge = job(resolver, &[b"/files", b"/temp"])?;
    let outcome = spawn_on(
        badge,
        None,
        &[
            "lists:/:apps,temp,scratch,self",
            "writable:/temp",
            "absent:/files",
            "absent:/commands",
        ],
    );
    let _ = syscall::cap_delete(badge);
    match outcome
    {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!("{TEMP_COMMAND} exited {status}")),
        Err(e) => Err(format!("{TEMP_COMMAND} not spawned: {e}")),
    }
}

/// On a job whose ceiling is `/temp`, a spawn of `TEMP_COMMAND` in
/// `/files`, which the child's view does not hold, fails `NotFound` and
/// starts nothing, and leaves the job unlaunched: the next spawn on the same
/// badge launches the job's first process, and a third on it is refused.
fn leader_badge_once(resolver: u64) -> Result<(), String>
{
    let badge = job(resolver, &[b"/temp"])?;
    let outcome = badge_once(badge);
    let _ = syscall::cap_delete(badge);
    outcome
}

/// The spawns of [`leader_badge_once`] on the job badge `badge`.
fn badge_once(badge: u64) -> Result<(), String>
{
    match spawn_on(badge, Some("/files"), &[])
    {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound =>
        {}
        Err(e) => return Err(format!("the spawn in /files refused {e}, not NotFound")),
        Ok(status) => return Err(format!("the spawn in /files ran ({status})")),
    }
    match spawn_on(badge, None, &["lists:/:apps,temp,scratch,self"])
    {
        Ok(status) if status.success() =>
        {}
        Ok(status) => return Err(format!("the second spawn exited {status}")),
        Err(e) => return Err(format!("the second spawn not spawned: {e}")),
    }
    match spawn_on(badge, None, &[])
    {
        Ok(status) => Err(format!("a second launch on the job's badge ran ({status})")),
        Err(_) => Ok(()),
    }
}

/// usertest, a leader, holds no `viewd.job`: its spawn of the app path
/// `path`, naming no job badge, is refused `Unsupported` and starts nothing,
/// since a leader chooses each job's ceiling and names the job's badge.
fn leader_unsupported(path: &str) -> Result<(), String>
{
    match std::process::Command::new(path).arg("view").status()
    {
        Err(e) if e.kind() == std::io::ErrorKind::Unsupported => Ok(()),
        Err(e) => Err(format!("refused {e}, not Unsupported")),
        Ok(status) => Err(format!("ran ({status})")),
    }
}
