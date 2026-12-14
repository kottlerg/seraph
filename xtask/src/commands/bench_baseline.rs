// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/bench_baseline.rs

//! bench-baseline command: rewrite the benchmark baselines, icount mode's
//! from the bench cell's artifacts of a CI run, host mode's, and with
//! `--bands` its bands, from saved logs of this host.
//!
//! Which files a rewrite touches is `crate::benchmark::regenerate`'s rule;
//! the readers are `bench-check`'s.

use std::path::{Path, PathBuf};

use crate::error::{Context as _, Result, bail};

use crate::benchmark::{
    BANDS_FILE, BenchMode, ENV_FILE, Rewrite, calibrate_bands, gather, regenerate, write_env,
};
use crate::cli::BenchBaselineArgs;
use crate::commands::bench_check::{
    host_env, mode_dir, read_bands, read_baselines, read_runs, write_file,
};
use crate::context::Context as BuildContext;

/// The architectures the bench cell runs, each uploading `bench-<arch>`.
const CELL_ARCHES: [&str; 2] = ["x86_64", "riscv64"];

/// Entry point for `cargo xtask bench-baseline`.
pub fn run(ctx: &BuildContext, args: &BenchBaselineArgs) -> Result<()>
{
    match (args.from_run, args.host)
    {
        (Some(id), false) => from_run(ctx, args, id),
        (None, true) => apply(&plan(ctx, args, BenchMode::Host, &args.logs, None)?),
        _ => bail!("give --from-run ID, or --host LOG..."),
    }
}

/// Download each architecture's bench artifact of CI run `id` and rewrite
/// that architecture's icount baselines from its logs. Both architectures
/// are planned before either is written, so a refusal of one (a `--bench`
/// name its logs do not measure, among others) writes nothing.
fn from_run(ctx: &BuildContext, args: &BenchBaselineArgs, id: u64) -> Result<()>
{
    let root = ctx
        .target_dir
        .join("xtask")
        .join("bench-baseline")
        .join(id.to_string());
    let mut plans = Vec::new();
    for arch in CELL_ARCHES
    {
        let dir = root.join(arch);
        if dir.exists()
        {
            std::fs::remove_dir_all(&dir).with_context(|| format!("removing {}", dir.display()))?;
        }
        let dir_text = dir.to_string_lossy().into_owned();
        let name = format!("bench-{arch}");
        crate::gh::run(
            &ctx.root,
            &[
                "run",
                "download",
                &id.to_string(),
                "-n",
                &name,
                "-D",
                &dir_text,
            ],
        )
        .with_context(|| format!("downloading artifact {name} of run {id}"))?;
        let logs = logs_in(&dir)?;
        if logs.is_empty()
        {
            bail!("artifact {name} of run {id} holds no run log");
        }
        let env = dir.join(ENV_FILE);
        plans.push(plan(ctx, args, BenchMode::Icount, &logs, Some(&env))?);
    }
    plans.iter().try_for_each(apply)
}

/// The `.log` files in `dir` and in each directory directly in it, sorted:
/// the cell saves its ktest boots' logs in its log directory and its ubench
/// boots' in `ubench/` there, since both name a log by its architecture, CPU
/// count and run.
fn logs_in(dir: &Path) -> Result<Vec<PathBuf>>
{
    let entries = |d: &Path| -> Result<Vec<PathBuf>> {
        Ok(std::fs::read_dir(d)
            .with_context(|| format!("reading {}", d.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect())
    };
    let is_log = |p: &Path| p.is_file() && p.extension().is_some_and(|x| x == "log");
    let mut logs = Vec::new();
    for path in entries(dir)?
    {
        if path.is_dir()
        {
            logs.extend(entries(&path)?.into_iter().filter(|p| is_log(p)));
        }
        else if is_log(&path)
        {
            logs.push(path);
        }
    }
    logs.sort();
    Ok(logs)
}

/// The stored bands of `dir` in `mode`: none when `calibrating` (`--bands`)
/// and `dir` holds no band file yet, since the run then writes the first,
/// calibrating every measurement; [`read_bands`]'s otherwise.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "`calibrating` is `--bands`, the one flag that decides whether a missing band file is \
              an error"
)]
fn stored_bands(
    dir: &Path,
    mode: BenchMode,
    calibrating: bool,
) -> Result<std::collections::BTreeMap<crate::benchmark::Key, u64>>
{
    if calibrating && !dir.join(BANDS_FILE).exists()
    {
        return Ok(std::collections::BTreeMap::new());
    }
    read_bands(dir, mode)
}

/// The files one rewrite writes, worked out before any is written.
struct Plan
{
    /// The baselines directory of the mode and architecture.
    dir: PathBuf,
    /// Each benchmark file's new content; `None` for a file to remove.
    files: std::collections::BTreeMap<String, Option<String>>,
    /// The ENV file's content, when it is to be written.
    env: Option<String>,
    /// The BANDS file's content, when `--bands` calibrated it.
    bands: Option<String>,
}

/// Plan the rewrite of the baselines of one mode and architecture from
/// `logs`; the ENV file from `env` (the cell's), or from this host when
/// `None`, when `--all` is given or the file does not exist yet.
fn plan(
    ctx: &BuildContext,
    args: &BenchBaselineArgs,
    mode: BenchMode,
    logs: &[PathBuf],
    env: Option<&Path>,
) -> Result<Plan>
{
    let runs = read_runs(logs)?;
    let set = gather(mode, &runs)?;
    let dir = mode_dir(ctx, &args.baselines, mode, &set.arch);
    let stored = read_baselines(&dir)?;
    let bands = stored_bands(&dir, mode, args.bands)?;
    let which = if args.all
    {
        Rewrite::All
    }
    else if args.bands
    {
        Rewrite::MovedOrUnbanded
    }
    else
    {
        Rewrite::Moved
    };
    let files = regenerate(mode, &set, &stored, &bands, which, &args.bench)?;
    let calibrated = if args.bands
    {
        Some(calibrate_bands(&runs, &bands, which)?)
    }
    else
    {
        None
    };
    let env = if args.all || !dir.join(ENV_FILE).exists()
    {
        Some(match env
        {
            Some(env) => std::fs::read_to_string(env)
                .with_context(|| format!("reading {} (the cell's environment)", env.display()))?,
            None => write_env(&host_env(ctx, mode, &set, &runs)?),
        })
    }
    else
    {
        None
    };
    Ok(Plan {
        dir,
        files,
        env,
        bands: calibrated,
    })
}

/// Write the files of `plan`.
fn apply(plan: &Plan) -> Result<()>
{
    let dir = &plan.dir;
    for (bench, content) in &plan.files
    {
        let path = dir.join(bench);
        if let Some(content) = content
        {
            write_file(&path, content)?;
            println!("wrote {}", path.display());
        }
        else
        {
            std::fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
            println!("removed {}", path.display());
        }
    }
    if plan.files.is_empty()
    {
        println!("{}: every baseline holds", dir.display());
    }
    for (name, content) in [(ENV_FILE, &plan.env), (BANDS_FILE, &plan.bands)]
    {
        if let Some(content) = content
        {
            let path = dir.join(name);
            write_file(&path, content)?;
            println!("wrote {}", path.display());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: `--host --bands` refusing a baselines root with no
    // band file, so the first calibration cannot run; or a missing band file
    // read as no bands where nothing calibrates them.
    #[test]
    fn a_calibration_starts_from_no_band_file()
    {
        let dir = std::env::temp_dir().join(format!(
            "xtask-bench-bands-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(
            stored_bands(&dir, BenchMode::Host, true)
                .unwrap()
                .is_empty()
        );
        let refused = stored_bands(&dir, BenchMode::Host, false);
        std::fs::remove_dir_all(&dir).unwrap();
        refused.unwrap_err();
    }

    #[test]
    fn the_logs_of_an_artifact_are_those_at_its_top_and_one_directory_down()
    {
        let root = std::env::temp_dir().join(format!(
            "xtask-bench-logs-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let ubench = root.join("ubench");
        let deeper = ubench.join("deeper");
        std::fs::create_dir_all(&deeper).unwrap();
        for path in [
            root.join("x86_64-1cpu-1.log"),
            root.join("ENV"),
            ubench.join("x86_64-1cpu-1.log"),
            deeper.join("x86_64-1cpu-2.log"),
        ]
        {
            std::fs::write(path, "").unwrap();
        }
        let logs = logs_in(&root).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(
            logs,
            [
                root.join("ubench/x86_64-1cpu-1.log"),
                root.join("x86_64-1cpu-1.log")
            ]
        );
    }
}
