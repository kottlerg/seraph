// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2027 George Kottler <mail@kottlerg.com>

// xtask/src/commands/kani_build.rs

//! `cargo xtask kani --build-only`: build crates that hold a proof harness
//! under Kani and list their harnesses, proving none (docs/testing.md
//! § Bounded verification), and the crates whose build a change owes, which
//! `cargo xtask cells` reports and `build-test.yml`'s `kani-build` job
//! makes before a pull request merges (docs/conventions.md § CI Gating).
//!
//! The build is the listing a shard's run starts with
//! ([`kani::listed_harnesses`]): Kani compiles the crate's whole test build to
//! list its harnesses, so a compile error of the crate and an internal error of
//! Kani's compiler both fail it. This module decides no verdict, so it is no
//! input of a stored pass (`KANI_INPUTS` in `xtask/src/commands/kani.rs`).

use std::path::Path;
use std::time::Instant;

use crate::affected::{self, Workspace};
use crate::cli::KaniArgs;
use crate::commands::{cells, kani};
use crate::context::Context as BuildContext;
use crate::error::{Result, bail};
use crate::util::step;

/// Where the workflows lie. No crate's build reads one, so a change to one
/// owes no build, though it can owe a proof (`kani.yml`).
const WORKFLOWS: &str = ".github";

/// A crate a change owes the build of, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Owed
{
    /// Its package name.
    pub package: String,
    /// Why the change owes it.
    pub why: String,
}

/// Entry point for `cargo xtask kani --build-only`.
pub fn run(ctx: &BuildContext, args: &KaniArgs) -> Result<()>
{
    let root = &ctx.root;
    let packages: Vec<String> = if let Some(base) = args.since.as_deref()
    {
        let changed = affected::changed_files(root, base)?;
        let owed = owed(
            root,
            &Workspace::load(root)?,
            base,
            &cells::code_changed(root, base, &changed)?,
        )?;
        step(&format!(
            "Kani: crates the change since {base} owes a build of: {}",
            owed.len()
        ));
        for crate_ in &owed
        {
            println!("  {}: {}", crate_.package, crate_.why);
        }
        owed.into_iter().map(|o| o.package).collect()
    }
    else
    {
        kani::selected(kani::harnessed(root)?, args.component.as_deref())?
            .into_iter()
            .map(|h| h.package)
            .collect()
    };
    if packages.is_empty()
    {
        return Ok(());
    }
    // Kani's compiler is held to the limit a proof's processes are, so the
    // host admits the build as it admits a proof run.
    let _host = crate::host_lock::admit_kani(ctx, &args.host, kani::MEMORY_LIMIT_GIB)?;
    kani::check_version(root)?;
    let failed = build(&packages, |package| kani::listed_harnesses(root, package));
    if !failed.is_empty()
    {
        bail!("Kani: build failed\n  {}", failed.join("\n  "));
    }
    Ok(())
}

/// Build each of `packages` with `list`, which gives the harnesses Kani lists
/// for its build, and print them. Goes on past a crate that fails, so a run
/// names every one. Returns each failure, a crate whose build lists no harness
/// among them, since its proofs would prove nothing.
fn build(packages: &[String], list: impl Fn(&str) -> Result<Vec<String>>) -> Vec<String>
{
    let mut failed = Vec::new();
    for package in packages
    {
        step(&format!("Kani: building {package}"));
        let started = Instant::now();
        match list(package)
        {
            Ok(names) if names.is_empty() =>
            {
                failed.push(format!("{package}: its build lists no harness"));
            }
            Ok(names) =>
            {
                for name in &names
                {
                    println!("  {name}");
                }
                step(&format!(
                    "Kani: built {package}, harnesses={} proved=0 secs={}",
                    names.len(),
                    started.elapsed().as_secs()
                ));
            }
            Err(e) => failed.push(format!("{package}: {e:#}")),
        }
    }
    failed
}

/// The crates holding a harness whose build under Kani the change of the files
/// `changed`, from `base` to the working tree, owes: those it can affect, as
/// a `--since` proof run selects them ([`kani::affected_by`]), a workflow
/// aside. `changed` is the change less the files it alters in comments alone
/// ([`cells::code_changed`]).
pub fn owed(root: &Path, workspace: &Workspace, base: &str, changed: &[String])
-> Result<Vec<Owed>>
{
    let picked = kani::affected_by(
        root,
        kani::harnessed(root)?,
        workspace,
        base,
        &build_inputs(changed),
    )?;
    Ok(picked
        .into_iter()
        .map(|(harnessed, reason)| Owed {
            why: reason.describe(&harnessed.package),
            package: harnessed.package,
        })
        .collect())
}

/// The files of `changed` a build can read: all but the workflows.
fn build_inputs(changed: &[String]) -> Vec<String>
{
    changed
        .iter()
        .filter(|file| !affected::under(file, WORKFLOWS))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::error::err;

    fn strings(names: &[&str]) -> Vec<String>
    {
        names.iter().map(|n| (*n).to_owned()).collect()
    }

    // Defect caught: a crate Kani cannot compile, or whose build lists no
    // harness, reported as built; or the first failure hiding the next.
    #[test]
    fn a_crate_that_builds_no_harness_fails_and_the_rest_are_built()
    {
        let asked = std::cell::RefCell::new(Vec::new());
        let failed = build(&strings(&["broken", "empty", "good"]), |package| {
            asked.borrow_mut().push(package.to_owned());
            match package
            {
                "broken" => Err(err!("E0433")),
                "empty" => Ok(Vec::new()),
                _ => Ok(strings(&["proofs::holds"])),
            }
        });
        assert_eq!(*asked.borrow(), ["broken", "empty", "good"]);
        assert_eq!(
            failed,
            ["broken: E0433", "empty: its build lists no harness"]
        );
    }

    // Defect caught: a change to a crate, or to one it depends on, that owes
    // no build of the crate; or one to a crate no proof crate reaches that owes
    // one.
    #[test]
    fn a_change_owes_the_builds_of_the_proof_crates_it_reaches()
    {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let workspace = Workspace::load(&root).unwrap();
        let packages = |file: &str| -> Vec<String> {
            owed(&root, &workspace, "HEAD", &strings(&[file]))
                .unwrap()
                .into_iter()
                .map(|o| o.package)
                .collect()
        };
        assert_eq!(packages("core/kernel/src/main.rs"), ["kernel"]);
        let reached = packages("abi/boot-protocol/src/lib.rs");
        assert!(reached.contains(&"boot-protocol".to_owned()), "{reached:?}");
        assert!(reached.contains(&"kernel".to_owned()), "{reached:?}");
        assert_eq!(packages("xtask/src/main.rs"), Vec::<String>::new());
        assert_eq!(packages("core/kernel/README.md"), Vec::<String>::new());
    }

    // Defect caught: a pull request that changes only a workflow charged a
    // build of every crate, since `kani.yml` is an input of every proof.
    #[test]
    fn a_workflow_owes_no_build()
    {
        assert_eq!(
            build_inputs(&strings(&[
                ".github/workflows/kani.yml",
                ".github/workflows/kani-fuzz.yml",
                "core/kernel/src/main.rs",
            ])),
            ["core/kernel/src/main.rs"]
        );
    }
}
