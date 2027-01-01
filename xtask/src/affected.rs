// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/affected.rs

//! The workspace's package graph and what a change can affect: the
//! workspace packages as `cargo metadata` gives them, each by its name and
//! directory, the package a path lies in, the dependency and dependent
//! closures of each, the files a change from a base commit touches, and which
//! of them are inputs of a package's build. A command that verifies or
//! builds only what a change can affect selects from them.
//!
//! The inputs of a package's build are its own directory, the directories of
//! the workspace packages in its dependency closure, as `cargo metadata`
//! gives the path dependencies, Markdown in them aside, the files those
//! packages name in an `include!`, `include_str!`, `include_bytes!` or
//! `#[path]` string literal, Markdown included, and the inputs of every
//! build ([`WORKSPACE_WIDE`]). A package's
//! build script, features and `cfg` settings lie in its directory or the
//! workspace manifest. A caller adds the inputs of its own command.

use std::path::Path;
use std::process::Command;

use json::Value;

use crate::error::{Context, Result, bail, err};

/// The inputs of every package's build, each a file or, ending in `/`, a
/// directory: a change to one can change any package's build.
pub const WORKSPACE_WIDE: &[&str] = &[
    // The workspace manifest: its members, its workspace dependencies, and
    // the profiles, features and lints every package inherits.
    "Cargo.toml",
    // The version of every external crate a package builds with.
    "Cargo.lock",
    // The toolchain pin.
    "rust-toolchain.toml",
    // Cargo's configuration: flags and environment of every build.
    ".cargo/config.toml",
];

/// The `git grep -E` pattern of a line that names a file a crate reads from
/// its source: an `include!`, `include_str!` or `include_bytes!`, or a
/// `#[path]` module.
const READ_PATTERN: &str = r"include(_str|_bytes)?!|#\[path";

/// A workspace package, by its directory and the directories of the path
/// dependencies it declares, all relative to the workspace root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Package
{
    pub name: String,
    pub dir: String,
    pub deps: Vec<String>,
}

/// A changed file that is an input of a package's build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Input
{
    /// The changed file, relative to the root.
    pub file: String,
    /// The package whose input it is: the one asked of, or a package in its
    /// dependency closure.
    pub package: String,
}

/// The workspace's packages and the files their sources read: the one reader
/// of the workspace's package graph.
#[derive(Clone, Debug, Default)]
pub struct Workspace
{
    packages: Vec<Package>,
    /// Each source that names a file it reads, with that file, both relative
    /// to the root.
    reads: Vec<(String, String)>,
}

impl Workspace
{
    /// The workspace of the checkout at `root`, from `cargo metadata
    /// --no-deps` and the tracked Rust sources.
    pub fn load(root: &Path) -> Result<Self>
    {
        Ok(Self {
            packages: workspace_packages(root)?,
            reads: source_reads(root)?,
        })
    }

    /// The workspace of `packages`, whose sources read `reads`.
    #[cfg(test)]
    pub fn new(packages: Vec<Package>, reads: &[(&str, &str)]) -> Self
    {
        Self {
            packages,
            reads: reads
                .iter()
                .map(|(s, r)| ((*s).to_owned(), (*r).to_owned()))
                .collect(),
        }
    }

    /// The workspace's packages, in `cargo metadata`'s order.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "only the tests of the graph and of the layer record (xtask/src/layers.rs) \
                      read every package"
        )
    )]
    pub fn packages(&self) -> &[Package]
    {
        &self.packages
    }

    /// The package named `name`; its `dir` is its manifest's directory.
    pub fn package(&self, name: &str) -> Option<&Package>
    {
        self.packages.iter().find(|p| p.name == name)
    }

    /// The package `path` (relative to the root) lies in: the one whose
    /// directory holds it most deeply, so a package nested in another's
    /// directory owns its own files; `None` when no package's does.
    pub fn package_of(&self, path: &str) -> Option<&Package>
    {
        self.packages
            .iter()
            .filter(|p| under(path, &p.dir))
            .max_by_key(|p| p.dir.len())
    }

    /// The package named `name` and every workspace package its path
    /// dependencies reach, of every kind and on every target, the package
    /// itself first; `None` when no package has that name.
    pub fn dependencies(&self, name: &str) -> Option<Vec<&Package>>
    {
        let root = self.package(name)?;
        Some(reach(root, |package| {
            self.packages
                .iter()
                .filter(|p| package.deps.contains(&p.dir))
                .collect()
        }))
    }

    /// The package named `name` and every workspace package whose path
    /// dependencies reach it, of every kind and on every target, the package
    /// itself first; `None` when no package has that name.
    pub fn dependents(&self, name: &str) -> Option<Vec<&Package>>
    {
        let root = self.package(name)?;
        Some(reach(root, |package| {
            self.packages
                .iter()
                .filter(|p| p.deps.contains(&package.dir))
                .collect()
        }))
    }

    /// The tracked sources that name `path` (relative to the root) as a file
    /// they read, in an `include!`, `include_str!`, `include_bytes!` or
    /// `#[path]` string literal.
    pub fn readers_of<'a>(&'a self, path: &'a str) -> impl Iterator<Item = &'a str> + 'a
    {
        self.reads
            .iter()
            .filter(move |(_, read)| read == path)
            .map(|(source, _)| source.as_str())
    }

    /// The first file of `changed` (paths relative to the root) that is an
    /// input of the build of the package in `dir`, other than the inputs of
    /// every build, which the caller checks with [`first_under`]; `None` when
    /// none is. Markdown in a package's directory is an input only when a
    /// source of the closure reads it, as the layer record places Markdown
    /// (`crate::layers`). Fails when no workspace package lies in `dir`,
    /// whose closure cannot be known.
    pub fn first_input(&self, dir: &str, changed: &[String]) -> Result<Option<Input>>
    {
        let built: Vec<String> = changed
            .iter()
            .filter(|f| !is_markdown(f))
            .cloned()
            .collect();
        let closure = self
            .packages
            .iter()
            .find(|p| p.dir == dir)
            .and_then(|p| self.dependencies(&p.name))
            .ok_or_else(|| err!("no workspace package lies in {dir}"))?;
        for package in closure
        {
            let read = self
                .reads
                .iter()
                .filter(|(source, _)| under(source, &package.dir))
                .map(|(_, read)| read.as_str());
            let read: Vec<&str> = read.collect();
            let found = first_under(&built, &[package.dir.as_str()])
                .or_else(|| first_under(changed, &read));
            if let Some(file) = found
            {
                return Ok(Some(Input {
                    file: file.clone(),
                    package: package.name.clone(),
                }));
            }
        }
        Ok(None)
    }
}

/// Whether `file` is Markdown, which no build compiles unless a source
/// reads it.
pub fn is_markdown(file: &str) -> bool
{
    Path::new(file)
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("md"))
}

/// The first file of `changed` that is one of `inputs` or lies under one,
/// each a file or a directory, with or without its closing `/`.
pub fn first_under<'a>(changed: &'a [String], inputs: &[&str]) -> Option<&'a String>
{
    changed.iter().find(|f| inputs.iter().any(|i| under(f, i)))
}

/// Whether `file` is `input` or lies under it, `input` being a file or a
/// directory, with or without its closing `/`.
pub fn under(file: &str, input: &str) -> bool
{
    let dir = input.trim_end_matches('/');
    file == dir
        || file
            .strip_prefix(dir)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// `root` and every package `edges` reaches from it, each once, `root`
/// first, in the order they are reached.
fn reach<'a>(root: &'a Package, edges: impl Fn(&Package) -> Vec<&'a Package>) -> Vec<&'a Package>
{
    let mut reached = vec![root];
    let mut next = 0;
    while let Some(package) = reached.get(next).copied()
    {
        next = next.saturating_add(1);
        for found in edges(package)
        {
            if !reached.iter().any(|r| r.dir == found.dir)
            {
                reached.push(found);
            }
        }
    }
    reached
}

// ── What the repository gives ────────────────────────────────────────────────

/// The files the change on this side of `base` touches, relative to the
/// root: `git diff --name-only` from the merge base of `base` and `HEAD` to
/// the working tree, a rename as both its paths. A branch behind `base` is
/// thus charged its own change alone, not `base`'s later commits undone;
/// when `base` is an ancestor of `HEAD`, as every base CI gives is, the
/// merge base is `base` itself. Fails when `base` names no commit of the
/// checkout, or shares no history with `HEAD`.
pub fn changed_files(root: &Path, base: &str) -> Result<Vec<String>>
{
    let merge_base = merge_base(root, base)?;
    let diff = git(
        root,
        &["diff", "--name-only", "--no-renames", &merge_base, "--"],
    )?;
    Ok(diff
        .lines()
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect())
}

/// The merge base of `base` and `HEAD`, the commit [`changed_files`] takes
/// the change from. Fails when `base` names no commit of the checkout, or
/// shares no history with `HEAD`.
pub fn merge_base(root: &Path, base: &str) -> Result<String>
{
    let verified = git(
        root,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{base}^{{commit}}"),
        ],
    )
    .with_context(|| {
        format!(
            "{base} names no commit of this checkout (a shallow clone lacks the base's \
                 history)"
        )
    })?;
    let commit = verified.trim();
    let merge_base = git(root, &["merge-base", commit, "HEAD"])
        .with_context(|| format!("{base} shares no history with HEAD"))?;
    Ok(merge_base.trim().to_owned())
}

/// The workspace's packages, from `cargo metadata --no-deps`.
fn workspace_packages(root: &Path) -> Result<Vec<Package>>
{
    let output = Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--no-deps"])
        .current_dir(root)
        .output()
        .context("failed to launch cargo metadata")?;
    if !output.status.success()
    {
        bail!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let metadata = json::parse(&text).map_err(|e| err!("cargo metadata's output: {e}"))?;
    packages_of(&metadata)
}

/// The packages of `cargo metadata`'s output, their directories relative to
/// its `workspace_root`.
fn packages_of(metadata: &Value) -> Result<Vec<Package>>
{
    let root = metadata
        .get("workspace_root")
        .and_then(Value::as_str)
        .ok_or_else(|| err!("cargo metadata names no workspace_root"))?;
    let Some(Value::Array(packages)) = metadata.get("packages")
    else
    {
        bail!("cargo metadata lists no packages");
    };
    let mut out = Vec::new();
    for package in packages
    {
        let name = package.get("name").and_then(Value::as_str);
        let manifest = package.get("manifest_path").and_then(Value::as_str);
        let (Some(name), Some(manifest)) = (name, manifest)
        else
        {
            bail!("cargo metadata gives a package without a name or a manifest path");
        };
        let dir = relative(
            root,
            manifest.strip_suffix("/Cargo.toml").unwrap_or(manifest),
        )
        .ok_or_else(|| err!("package {name} lies outside the workspace root"))?;
        let deps = match package.get("dependencies")
        {
            Some(Value::Array(deps)) => deps
                .iter()
                .filter_map(|d| d.get("path").and_then(Value::as_str))
                .filter_map(|path| relative(root, path))
                .collect(),
            _ => Vec::new(),
        };
        out.push(Package {
            name: name.to_owned(),
            dir,
            deps,
        });
    }
    Ok(out)
}

/// `path` relative to `root`, both absolute; `None` when it lies outside.
fn relative(root: &str, path: &str) -> Option<String>
{
    let root = root.trim_end_matches('/');
    let rest = path.strip_prefix(root)?.strip_prefix('/')?;
    Some(rest.trim_end_matches('/').to_owned())
}

/// Each tracked Rust source that names a file it reads, with that file,
/// both relative to the root: `git grep` finds the sources that may, and
/// each one's reads are taken from its tokens ([`crate::embeds::read_by`]),
/// so a macro's argument that rustfmt moved to a later line is one and a
/// mention in a comment is none.
fn source_reads(root: &Path) -> Result<Vec<(String, String)>>
{
    let output = Command::new("git")
        .args(["grep", "-l", "-E", READ_PATTERN, "--", "*.rs"])
        .current_dir(root)
        .output()
        .context("failed to launch git grep")?;
    let hits = match output.status.code()
    {
        Some(0) => String::from_utf8_lossy(&output.stdout).into_owned(),
        // `git grep` exits 1 when nothing matches.
        Some(1) => String::new(),
        _ => bail!(
            "git grep failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ),
    };
    let mut out = Vec::new();
    for source in hits.lines()
    {
        let path = root.join(source);
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        out.extend(reads_of(source, &text));
    }
    Ok(out)
}

/// The source and each file it reads, of `text`, the source at the
/// repository path `source`, each file resolved against the source's
/// directory as `include!` and an outer `#[path]` resolve it.
fn reads_of(source: &str, text: &str) -> Vec<(String, String)>
{
    crate::embeds::read_by(source, text)
        .into_iter()
        .map(|read| (source.to_owned(), read))
        .collect()
}

/// Run `git` with `args` in `root` and return its output; fails on a
/// non-zero exit, naming git's error.
pub fn git(root: &Path, args: &[&str]) -> Result<String>
{
    let output = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .context("failed to launch git")?;
    if !output.status.success()
    {
        bail!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// The files the tracked Rust sources at `head` embed, each a repository
/// path, read from each source that names an embedding macro. `git grep`
/// exits 1 when nothing matches, which is an empty result, not a failure.
pub fn embedded_at(root: &Path, head: &str) -> Result<Vec<String>>
{
    let output = Command::new("git")
        .args([
            "grep",
            "-l",
            "-E",
            "include_(str|bytes)",
            head,
            "--",
            "*.rs",
        ])
        .current_dir(root)
        .output()
        .context("failed to launch git grep")?;
    let sources = match output.status.code()
    {
        Some(0) => String::from_utf8_lossy(&output.stdout).into_owned(),
        Some(1) => String::new(),
        _ => bail!(
            "git grep failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ),
    };
    let mut embedded = Vec::new();
    for line in sources.lines()
    {
        // `git grep` over a tree names each file `<tree>:<path>`.
        let path = line
            .strip_prefix(head)
            .and_then(|l| l.strip_prefix(':'))
            .unwrap_or(line);
        let text = git(root, &["show", &format!("{head}:{path}")])?;
        embedded.extend(crate::embeds::embedded_by(path, &text));
    }
    Ok(embedded)
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn package(name: &str, dir: &str, deps: &[&str]) -> Package
    {
        Package {
            name: name.to_owned(),
            dir: dir.to_owned(),
            deps: deps.iter().map(|d| (*d).to_owned()).collect(),
        }
    }

    /// `proto` depends on `abi`, which depends on `util`; `other` depends on
    /// `util` and nothing depends on it.
    fn workspace(reads: &[(&str, &str)]) -> Workspace
    {
        Workspace::new(
            vec![
                package("proto", "shared/proto", &["abi/abi"]),
                package("abi", "abi/abi", &["shared/util"]),
                package("util", "shared/util", &[]),
                package("other", "services/other", &["shared/util"]),
            ],
            reads,
        )
    }

    fn first(reads: &[(&str, &str)], changed: &[&str]) -> Option<Input>
    {
        let changed: Vec<String> = changed.iter().map(|c| (*c).to_owned()).collect();
        workspace(reads)
            .first_input("shared/proto", &changed)
            .unwrap()
    }

    fn input(file: &str, package: &str) -> Input
    {
        Input {
            file: file.to_owned(),
            package: package.to_owned(),
        }
    }

    // Defect caught: a package's own file, or one of a dependency it reaches
    // directly or through another, not taken as its input; or a file of a
    // package outside its closure, or of a sibling whose name extends its
    // directory's, taken as one.
    #[test]
    fn a_package_s_inputs_are_its_closure_s_directories()
    {
        assert_eq!(
            first(&[], &["shared/proto/src/lib.rs"]),
            Some(input("shared/proto/src/lib.rs", "proto"))
        );
        assert_eq!(
            first(&[], &["abi/abi/src/lib.rs"]),
            Some(input("abi/abi/src/lib.rs", "abi"))
        );
        assert_eq!(
            first(&[], &["shared/util/Cargo.toml"]),
            Some(input("shared/util/Cargo.toml", "util"))
        );
        assert_eq!(
            first(
                &[],
                &[
                    "services/other/src/main.rs",
                    "shared/proto-tool/x.rs",
                    "docs/a.md"
                ]
            ),
            None
        );
    }

    // Defect caught: a document in a package's directory (its README, a
    // design note under its docs/) taken as an input of its build, so a
    // documentation change proves or fuzzes the crate; or a document its
    // source reads (`include_str!`) left out.
    #[test]
    fn markdown_is_an_input_only_when_a_source_reads_it()
    {
        assert_eq!(
            first(&[], &["shared/proto/README.md", "abi/abi/docs/x.MD"]),
            None
        );
        let reads = [("shared/util/src/lib.rs", "shared/util/table.md")];
        assert_eq!(
            first(&reads, &["shared/proto/README.md", "shared/util/table.md"]),
            Some(input("shared/util/table.md", "util"))
        );
    }

    // Defect caught: a file a package's source reads from outside its
    // directory (`include_str!` of a shared table, say) changing with no
    // input found.
    #[test]
    fn a_file_a_package_reads_from_outside_its_directory_is_its_input()
    {
        let reads = [("shared/util/src/lib.rs", "rootfs/system/config/table.conf")];
        assert_eq!(
            first(&reads, &["rootfs/system/config/table.conf"]),
            Some(input("rootfs/system/config/table.conf", "util"))
        );
        // A read by a package outside the closure is not its input.
        let reads = [(
            "services/other/src/main.rs",
            "rootfs/system/config/table.conf",
        )];
        assert_eq!(first(&reads, &["rootfs/system/config/table.conf"]), None);
    }

    fn names(packages: &[&Package]) -> Vec<String>
    {
        packages.iter().map(|p| p.name.clone()).collect()
    }

    // Defect caught: a crate's directory, or the crate a path lies in,
    // answered wrongly: a file of a sibling whose directory's name extends
    // another's taken as that one's, or a package nested in another's
    // directory losing its files to the outer one.
    #[test]
    fn the_graph_maps_crates_to_directories_and_paths_to_crates()
    {
        let mut ws = workspace(&[]);
        ws.packages
            .push(package("inner", "shared/proto/inner", &[]));
        assert_eq!(ws.package("abi").map(|p| p.dir.as_str()), Some("abi/abi"));
        assert_eq!(ws.package("absent"), None);
        let of = |path: &str| ws.package_of(path).map(|p| p.name.clone());
        assert_eq!(of("shared/proto/src/lib.rs").as_deref(), Some("proto"));
        assert_eq!(of("shared/proto/Cargo.toml").as_deref(), Some("proto"));
        assert_eq!(
            of("shared/proto/inner/src/lib.rs").as_deref(),
            Some("inner")
        );
        assert_eq!(of("shared/proto-tool/src/lib.rs"), None);
        assert_eq!(of("docs/a.md"), None);
        assert_eq!(ws.packages().len(), 5);
    }

    // Defect caught: a closure that stops at the first edge, visits a
    // package twice through two paths, or follows the edges the wrong way.
    #[test]
    fn the_graph_gives_each_crate_s_dependency_and_dependent_closures()
    {
        let ws = workspace(&[]);
        assert_eq!(
            names(&ws.dependencies("proto").unwrap()),
            ["proto", "abi", "util"]
        );
        assert_eq!(names(&ws.dependencies("util").unwrap()), ["util"]);
        assert_eq!(
            names(&ws.dependents("util").unwrap()),
            ["util", "abi", "other", "proto"]
        );
        assert_eq!(names(&ws.dependents("proto").unwrap()), ["proto"]);
        assert!(ws.dependencies("absent").is_none());
        assert!(ws.dependents("absent").is_none());
    }

    // Defect caught: a directory no package lies in answered as having no
    // changed input, so its caller skips what it cannot judge.
    #[test]
    fn a_directory_with_no_package_fails()
    {
        let refused = workspace(&[])
            .first_input("loose", &["loose/src/lib.rs".to_owned()])
            .unwrap_err()
            .to_string();
        assert!(
            refused.contains("no workspace package lies in loose"),
            "{refused}"
        );
    }

    // Defect caught: a read resolved against another directory than its
    // source's, so the selection watches the wrong file.
    #[test]
    fn a_read_resolves_against_its_sources_directory()
    {
        assert_eq!(
            reads_of(
                "shared/policy/src/lib.rs",
                r#"    include_str!("../../../rootfs/x.conf");"#
            ),
            [(
                "shared/policy/src/lib.rs".to_owned(),
                "rootfs/x.conf".to_owned()
            )]
        );
        assert_eq!(
            reads_of(
                "core/kernel/src/arch/mod.rs",
                r#"#[path = "x86_64/mod.rs"]"#
            ),
            [(
                "core/kernel/src/arch/mod.rs".to_owned(),
                "core/kernel/src/arch/x86_64/mod.rs".to_owned()
            )]
        );
        // A mention with no string literal, or one that leaves the
        // repository, names no file.
        assert_eq!(
            reads_of("a/src/lib.rs", "//! uses include_str! for its table"),
            Vec::<(String, String)>::new()
        );
        assert_eq!(
            reads_of("a.rs", r#"include_str!("../../x")"#),
            Vec::<(String, String)>::new()
        );
    }

    // Defect caught: a read whose literal rustfmt moved to the line after
    // the macro's name dropped, so the file it embeds or includes leaves the
    // crate's inputs (Kani's key and selection, the cells' fuzz selection).
    #[test]
    fn a_read_whose_literal_starts_on_a_later_line_is_one()
    {
        let text = "let x = foo(\n    bar,\n    include_str!(\n        \"../x.conf\"\n    ),\n);\n\
                    include!(\n    \"gen.rs\"\n);\n#[path =\n    \"y/mod.rs\"]\nmod y;\n";
        let reads: Vec<String> = reads_of("a/src/lib.rs", text)
            .into_iter()
            .map(|(_, read)| read)
            .collect();
        assert_eq!(reads, ["a/x.conf", "a/src/gen.rs", "a/src/y/mod.rs"]);
    }

    // Defect caught: a branch behind its base charged the base's later
    // commits, undone, as its own change (a local `--since origin/master`
    // on a branch cut before master's last merge proved what that merge
    // touched); or the working tree's edits left out.
    #[test]
    fn the_change_is_taken_from_the_merge_base_with_the_base()
    {
        let root =
            std::env::temp_dir().join(format!("seraph-affected-merge-base-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let run = |args: &[&str]| git(&root, args).unwrap();
        let commit = |file: &str| {
            std::fs::write(root.join(file), file).unwrap();
            run(&["add", file]);
            run(&["commit", "-q", "-m", file]);
        };
        run(&["init", "-q", "-b", "master"]);
        run(&["config", "user.name", "Test"]);
        run(&["config", "user.email", "test@example.com"]);
        run(&["config", "commit.gpgsign", "false"]);
        commit("a.rs");
        let fork = run(&["rev-parse", "HEAD"]).trim().to_owned();
        run(&["checkout", "-q", "-b", "pr"]);
        commit("p.rs");
        run(&["checkout", "-q", "master"]);
        commit("m.rs");
        run(&["checkout", "-q", "pr"]);
        std::fs::write(root.join("a.rs"), "edited").unwrap();
        assert_eq!(changed_files(&root, "master").unwrap(), ["a.rs", "p.rs"]);
        assert_eq!(changed_files(&root, &fork).unwrap(), ["a.rs", "p.rs"]);
        let refused = changed_files(&root, "absent").unwrap_err().to_string();
        assert!(refused.contains("names no commit"), "{refused}");
        let _ = std::fs::remove_dir_all(&root);
    }

    // Defect caught: a package's directory or its path dependencies taken
    // as absolute, or a dependency from the registry taken as a package,
    // so no changed path, which git gives relative, matches them.
    #[test]
    fn cargo_metadata_gives_each_package_its_directory_and_path_dependencies()
    {
        let metadata = json::parse(
            r#"{"workspace_root": "/w", "packages": [
                {"name": "proto", "manifest_path": "/w/shared/proto/Cargo.toml",
                 "dependencies": [{"name": "abi", "path": "/w/abi/abi"},
                                  {"name": "serde"}]},
                {"name": "abi", "manifest_path": "/w/abi/abi/Cargo.toml", "dependencies": []}
            ]}"#,
        )
        .unwrap();
        assert_eq!(
            packages_of(&metadata).unwrap(),
            [
                package("proto", "shared/proto", &["abi/abi"]),
                package("abi", "abi/abi", &[]),
            ]
        );
    }
}
