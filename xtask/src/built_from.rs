// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/built_from.rs

//! Which commit a run is evidence for.
//!
//! A run counts at a commit when what ran was built from that commit's tracked
//! files. [`tree_at`] answers for a command that compiles what it runs (a fuzz
//! target, a proof), [`image_at`] for a boot, whose image an earlier `build` and
//! `mkdisk` made: those leave a stamp in the sysroot ([`STAMP_FILE`]) with the
//! commit and their command lines.
//!
//! Markdown that no build embeds changes nothing an image or a test binary
//! holds, so neither an uncommitted edit of it nor a commit of it between a
//! build and its boot keeps a run from counting. Every other difference does.
//!
//! No failure here fails a build: a tree git cannot read gives a stamp that
//! says so, and a run of its image counts at no commit.

use std::fs;
use std::path::Path;

use json::{Value, json};

use crate::affected::{embedded_at, git, is_markdown};
use crate::context::Context as BuildContext;
use crate::error::{Context as _, Result};

/// The sysroot's record of what it was built from, top-level build metadata no
/// image holds (`crate::disk`) and no image comparison reads
/// (`crate::commands::compare_images`).
pub const STAMP_FILE: &str = ".built-from";

/// The files a reason names before it counts the rest.
const FILES_NAMED: usize = 3;

/// Where a run counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum At
{
    /// At this commit.
    Commit(String),
    /// At none, for this reason.
    Nowhere(String),
}

impl At
{
    /// The commit, if the run counts at one.
    pub fn commit(&self) -> Option<&str>
    {
        match self
        {
            Self::Commit(commit) => Some(commit),
            Self::Nowhere(_) => None,
        }
    }

    /// Why the run counts at no commit, if it does not.
    pub fn reason(&self) -> Option<&str>
    {
        match self
        {
            Self::Commit(_) => None,
            Self::Nowhere(reason) => Some(reason),
        }
    }

    /// The pair [`At::reason`] and [`At::commit`] were written as.
    pub fn from_parts(commit: Option<&str>, reason: Option<&str>) -> Self
    {
        commit.map_or_else(
            || Self::Nowhere(reason.unwrap_or("its record gives no reason").to_owned()),
            |commit| Self::Commit(commit.to_owned()),
        )
    }
}

/// The first digits of a commit, as a reason or a report gives it.
pub fn short(commit: &str) -> &str
{
    commit.get(..12).unwrap_or(commit)
}

/// The files of `names`, a NUL-separated list, that a build at one of
/// `revs` can read: all but the Markdown no source there embeds.
fn built_files(root: &Path, names: &str, revs: &[&str]) -> Result<Vec<String>>
{
    let (markdown, mut files): (Vec<String>, Vec<String>) = names
        .split('\0')
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .partition(|name| is_markdown(name));
    // Reading what the sources embed reads each that embeds something, so it
    // is done only for a change that holds Markdown.
    if !markdown.is_empty()
    {
        let mut embedded = Vec::new();
        for rev in revs
        {
            embedded.extend(embedded_at(root, rev)?);
        }
        files.extend(markdown.into_iter().filter(|name| embedded.contains(name)));
    }
    Ok(files)
}

/// Where a run of what the checkout at `root` holds now counts: at `HEAD`,
/// when no tracked file a build reads differs from it.
pub fn tree_at(root: &Path) -> At
{
    let read = || -> Result<At> {
        let head = git(root, &["rev-parse", "--verify", "HEAD^{commit}"])?
            .trim()
            .to_owned();
        let changed = git(
            root,
            &["diff", "--name-only", "--no-renames", "-z", "HEAD", "--"],
        )?;
        let files = built_files(root, &changed, &["HEAD"])?;
        Ok(
            if files.is_empty()
            {
                At::Commit(head)
            }
            else
            {
                At::Nowhere(format!(
                    "the tree differed from {} in {}",
                    short(&head),
                    named(&files)
                ))
            },
        )
    };
    read().unwrap_or_else(|e| At::Nowhere(format!("git could not read the tree: {e:#}")))
}

/// `files` for a reason: the first [`FILES_NAMED`], and how many more.
fn named(files: &[String]) -> String
{
    let first: Vec<&str> = files.iter().take(FILES_NAMED).map(String::as_str).collect();
    let rest = files.len().saturating_sub(first.len());
    let first = first.join(", ");
    if rest == 0
    {
        first
    }
    else
    {
        format!("{first} and {rest} more")
    }
}

/// Whether the commits `a` and `b` are the same, or differ only in Markdown
/// that no build of either embeds.
pub fn same_build(root: &Path, a: &str, b: &str) -> bool
{
    a == b
        || git(
            root,
            &["diff", "--name-only", "--no-renames", "-z", a, b, "--"],
        )
        .and_then(|names| built_files(root, &names, &[a, b]))
        .is_ok_and(|files| files.is_empty())
}

/// Where the work of two steps counts, the first done at `earlier` and the
/// second at `later`: at the first's commit when the second's files are the
/// same, else nowhere.
pub fn join(root: &Path, earlier: &At, later: &At, what: &str) -> At
{
    match (earlier, later)
    {
        (At::Nowhere(_), _) => earlier.clone(),
        (At::Commit(_), At::Nowhere(reason)) => At::Nowhere(format!("{what}: {reason}")),
        (At::Commit(a), At::Commit(b)) if same_build(root, a, b) => earlier.clone(),
        (At::Commit(a), At::Commit(b)) =>
        {
            At::Nowhere(format!("{what}: {} became {}", short(a), short(b)))
        }
    }
}

/// What a sysroot and its images were built from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stamp
{
    pub at: At,
    /// The command lines of the builds: the full one, then each
    /// `--component` build over it.
    pub builds: Vec<String>,
    /// The command lines that staged and packed the images since: the last
    /// `mkdisk` that mirrored `rootfs/`, then each pack over it.
    pub packs: Vec<String>,
}

impl Stamp
{
    fn to_json(&self) -> Value
    {
        json!({
            "commit": self.at.commit(),
            "reason": self.at.reason(),
            "builds": self.builds,
            "packs": self.packs,
        })
    }

    fn from_json(value: &Value) -> Self
    {
        Self {
            at: At::from_parts(value["commit"].as_str(), value["reason"].as_str()),
            builds: strings(&value["builds"]),
            packs: strings(&value["packs"]),
        }
    }

    fn write(&self, sysroot: &Path) -> Result<()>
    {
        let path = sysroot.join(STAMP_FILE);
        fs::write(&path, self.to_json().to_string_pretty())
            .with_context(|| format!("writing {}", path.display()))
    }
}

/// The strings of a JSON array.
pub fn strings(value: &Value) -> Vec<String>
{
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

/// The stamp of `sysroot`; `None` when it has none that reads.
pub fn stamp(sysroot: &Path) -> Option<Stamp>
{
    let text = fs::read_to_string(sysroot.join(STAMP_FILE)).ok()?;
    Some(Stamp::from_json(&json::parse(&text).ok()?))
}

/// Remove `sysroot`'s stamp.
fn forget(sysroot: &Path) -> Result<()>
{
    let path = sysroot.join(STAMP_FILE);
    match fs::remove_file(&path)
    {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound =>
        {
            Err(e).with_context(|| format!("removing {}", path.display()))
        }
        _ => Ok(()),
    }
}

/// A build in progress: what its stamp says once it ends. The sysroot has no
/// stamp until then, so a build that fails leaves none.
#[derive(Debug)]
pub struct Building
{
    /// What the stamp becomes; `None` for a partial build of a sysroot that
    /// had none.
    stamp: Option<Stamp>,
}

/// What a build installs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Installs
{
    /// Every file of the sysroot.
    Every,
    /// Those of one component, which join the ones the sysroot has.
    Component,
}

/// What a pack does to the `rootfs/` tree it copies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rootfs
{
    /// It mirrors the tree again, which undoes what earlier packs staged.
    Mirrored,
    /// It packs the tree as the earlier packs left it.
    Kept,
}

/// Start a build by the command line `command`.
///
/// # Errors
/// When the stamp cannot be removed.
pub fn begin_build(ctx: &BuildContext, installs: Installs, command: String) -> Result<Building>
{
    let tree = tree_at(&ctx.root);
    let stamp = if installs == Installs::Every
    {
        Some(Stamp {
            at: tree,
            builds: vec![command],
            packs: Vec::new(),
        })
    }
    else
    {
        stamp(&ctx.sysroot).map(|mut stamp| {
            stamp.at = join(&ctx.root, &stamp.at, &tree, "a component was built over it");
            push_new(&mut stamp.builds, command);
            stamp
        })
    };
    forget(&ctx.sysroot)?;
    Ok(Building { stamp })
}

/// End the build `building` started, which succeeded: write its stamp.
///
/// # Errors
/// When the stamp cannot be written.
pub fn end_build(ctx: &BuildContext, building: Building) -> Result<()>
{
    let Some(mut stamp) = building.stamp
    else
    {
        return Ok(());
    };
    stamp.at = join(
        &ctx.root,
        &stamp.at,
        &tree_at(&ctx.root),
        "the tree changed while it was built",
    );
    stamp.write(&ctx.sysroot)
}

/// Join a pack by the command line `command` to the sysroot's stamp, if it
/// has one: the pack copies `rootfs/` and the repository's data files as they
/// are now.
///
/// # Errors
/// When the stamp cannot be written.
pub fn join_pack(ctx: &BuildContext, rootfs: Rootfs, command: String) -> Result<()>
{
    let Some(mut stamp) = stamp(&ctx.sysroot)
    else
    {
        return Ok(());
    };
    stamp.at = join(
        &ctx.root,
        &stamp.at,
        &tree_at(&ctx.root),
        "it was packed from another tree",
    );
    if rootfs == Rootfs::Mirrored
    {
        stamp.packs.clear();
    }
    push_new(&mut stamp.packs, command);
    stamp.write(&ctx.sysroot)
}

/// Add `command` to `commands`, unless it is the last one again.
fn push_new(commands: &mut Vec<String>, command: String)
{
    if commands.last() != Some(&command)
    {
        commands.push(command);
    }
}

/// Whether the sysroot's image is the one `first` describes when its stamp is
/// `now`, for the command line `own`, whose own packs change nothing another
/// run of it would not. A build under way leaves no stamp, and no stamp says
/// what an image is.
pub fn same_image(first: Option<&Stamp>, now: Option<&Stamp>, own: &str) -> bool
{
    let packs = |stamp: &Stamp| -> Vec<String> {
        let packs = stamp.packs.iter();
        packs.filter(|pack| *pack != own).cloned().collect()
    };
    first.zip(now).is_some_and(|(first, now)| {
        (&first.at, &first.builds) == (&now.at, &now.builds) && packs(first) == packs(now)
    })
}

/// Where a boot of the sysroot's images counts, `stamp` being the sysroot's:
/// at the commit they were built from, when the tree of the command that boots
/// them is the same build.
pub fn image_at(ctx: &BuildContext, stamp: Option<&Stamp>) -> At
{
    stamp.map_or_else(
        || At::Nowhere("its sysroot has no build stamp; build it again".to_owned()),
        |stamp| {
            join(
                &ctx.root,
                &stamp.at,
                &tree_at(&ctx.root),
                "the command that booted it ran in another tree",
            )
        },
    )
}

#[cfg(test)]
pub(crate) mod tests
{
    use super::*;
    use std::path::PathBuf;

    /// A scratch repository with one commit: a source that embeds
    /// `embedded.md`, and `notes.md`, which nothing embeds.
    pub(crate) struct Repo(pub PathBuf);

    impl Repo
    {
        pub(crate) fn new(name: &str) -> Self
        {
            let root = std::env::temp_dir()
                .join(format!("seraph-built-from-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(&root).unwrap();
            let repo = Self(root);
            repo.git(&["init", "-q", "-b", "master"]);
            repo.git(&["config", "user.name", "Test"]);
            repo.git(&["config", "user.email", "test@example.com"]);
            repo.git(&["config", "commit.gpgsign", "false"]);
            repo.put("lib.rs", "const T: &str = include_str!(\"embedded.md\");\n");
            repo.put("embedded.md", "one\n");
            repo.put("notes.md", "one\n");
            repo.commit();
            repo
        }

        pub(crate) fn git(&self, args: &[&str]) -> String
        {
            git(&self.0, args).unwrap().trim().to_owned()
        }

        pub(crate) fn put(&self, file: &str, text: &str)
        {
            let path = self.0.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }

        /// Commit every file; the commit.
        pub(crate) fn commit(&self) -> String
        {
            self.git(&["add", "-A"]);
            self.git(&["commit", "-q", "--allow-empty", "-m", "test: change"]);
            self.git(&["rev-parse", "HEAD"])
        }

        pub(crate) fn ctx(&self) -> BuildContext
        {
            let ctx = BuildContext::at(self.0.clone());
            fs::create_dir_all(&ctx.sysroot).unwrap();
            fs::write(self.0.join(".gitignore"), "sysroot/\ntarget/\n").unwrap();
            ctx
        }
    }

    impl Drop for Repo
    {
        fn drop(&mut self)
        {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Where a boot of `ctx`'s sysroot counts as it is now.
    fn boots_at(ctx: &BuildContext) -> At
    {
        image_at(ctx, stamp(&ctx.sysroot).as_ref())
    }

    /// Build `ctx`'s sysroot, as `xtask build` stamps it.
    fn build(ctx: &BuildContext, installs: Installs, command: &str)
    {
        let building = begin_build(ctx, installs, command.to_owned()).unwrap();
        end_build(ctx, building).unwrap();
    }

    // Defect caught: an uncommitted source edit whose run counts at the
    // commit, and an edit of Markdown that keeps a run from counting.
    #[test]
    fn only_a_file_a_build_reads_makes_a_tree_count_nowhere()
    {
        let repo = Repo::new("tree");
        let head = At::Commit(repo.git(&["rev-parse", "HEAD"]));
        assert_eq!(tree_at(&repo.0), head);
        repo.put("notes.md", "two\n");
        repo.put("untracked.rs", "x\n");
        assert_eq!(tree_at(&repo.0), head);
        repo.put("embedded.md", "two\n");
        let reason = tree_at(&repo.0);
        assert!(
            reason.reason().unwrap().contains("embedded.md"),
            "{reason:?}"
        );
        repo.put("embedded.md", "one\n");
        repo.put("lib.rs", "// edited\n");
        assert!(tree_at(&repo.0).reason().unwrap().contains("lib.rs"));
        assert!(
            tree_at(Path::new("/"))
                .reason()
                .unwrap()
                .contains("git could not")
        );
    }

    // Defect caught: an image that counts at the commit its boot ran at,
    // though it was built at another.
    #[test]
    fn a_boot_counts_at_the_commit_its_image_was_built_from()
    {
        let repo = Repo::new("image");
        let ctx = repo.ctx();
        let built = repo.commit();
        assert!(boots_at(&ctx).reason().unwrap().contains("no build stamp"));
        build(&ctx, Installs::Every, "build");
        assert_eq!(boots_at(&ctx), At::Commit(built.clone()));
        // Markdown committed since: the image's commit still.
        repo.put("notes.md", "two\n");
        repo.commit();
        assert_eq!(boots_at(&ctx), At::Commit(built));
        repo.put("lib.rs", "// edited\n");
        let edited = repo.commit();
        let reason = boots_at(&ctx);
        assert!(
            reason.reason().unwrap().contains(short(&edited)),
            "{reason:?}"
        );
    }

    // Defect caught: an image another command built or packed while a run
    // waited to copy it, taken for the one the run was admitted with; a build
    // under way at both reads among them.
    #[test]
    fn an_image_is_the_same_by_its_stamp_but_for_the_runs_own_packs()
    {
        let image = |builds: &[&str], packs: &[&str]| Stamp {
            at: At::Commit("abc".to_owned()),
            builds: builds.iter().map(|b| (*b).to_owned()).collect(),
            packs: packs.iter().map(|p| (*p).to_owned()).collect(),
        };
        let first = image(&["build"], &["mkdisk"]);
        let same = |now: Option<&Stamp>| same_image(Some(&first), now, "run");
        assert!(same(Some(&first)));
        assert!(same(Some(&image(&["build"], &["mkdisk", "run"]))));
        assert!(!same(Some(&image(
            &["build"],
            &["mkdisk", "mkdisk --ubench"]
        ))));
        assert!(!same(Some(&image(&["build --release"], &["mkdisk"]))));
        let mut moved = first.clone();
        moved.at = At::Commit("def".to_owned());
        assert!(!same(Some(&moved)));
        assert!(!same(None));
        assert!(!same_image(None, None, "run"));
    }

    // Defect caught: a stamp a failed build leaves, which would count a run of
    // half-installed files.
    #[test]
    fn a_build_that_does_not_end_leaves_no_stamp()
    {
        let repo = Repo::new("failed");
        let ctx = repo.ctx();
        repo.commit();
        for installs in [Installs::Every, Installs::Component]
        {
            build(&ctx, Installs::Every, "build");
            let _unfinished = begin_build(&ctx, installs, "build".to_owned()).unwrap();
            assert_eq!(stamp(&ctx.sysroot), None);
        }
        // A partial build of a sysroot without a stamp gives it none.
        build(&ctx, Installs::Component, "build --component init");
        assert_eq!(stamp(&ctx.sysroot), None);
    }

    // Defect caught: a build during which the tree changed counted at the
    // commit it started from, and one during which Markdown was committed
    // counted nowhere.
    #[test]
    fn a_build_counts_when_no_file_it_reads_changed_meanwhile()
    {
        let repo = Repo::new("meanwhile");
        let ctx = repo.ctx();
        let first = repo.commit();
        for (file, counts) in [("notes.md", true), ("lib.rs", false)]
        {
            let building = begin_build(&ctx, Installs::Every, "build".to_owned()).unwrap();
            repo.put(file, "// changed\n");
            repo.commit();
            end_build(&ctx, building).unwrap();
            let at = stamp(&ctx.sysroot).unwrap().at;
            assert_eq!(at == At::Commit(first.clone()), counts, "{file}: {at:?}");
        }
    }

    // Defect caught: a component of one commit built over a sysroot of
    // another, counted at either.
    #[test]
    fn a_step_from_another_commit_makes_the_image_count_nowhere()
    {
        let repo = Repo::new("joined");
        let ctx = repo.ctx();
        let first = repo.commit();
        build(&ctx, Installs::Every, "build");
        build(&ctx, Installs::Component, "build --component init");
        join_pack(&ctx, Rootfs::Mirrored, "mkdisk --svctest".to_owned()).unwrap();
        join_pack(&ctx, Rootfs::Kept, "mkdisk --repack-only".to_owned()).unwrap();
        join_pack(&ctx, Rootfs::Kept, "mkdisk --repack-only".to_owned()).unwrap();
        let joined = stamp(&ctx.sysroot).unwrap();
        assert_eq!(joined.at, At::Commit(first));
        assert_eq!(joined.builds, ["build", "build --component init"]);
        assert_eq!(joined.packs, ["mkdisk --svctest", "mkdisk --repack-only"]);
        join_pack(&ctx, Rootfs::Mirrored, "mkdisk --ubench".to_owned()).unwrap();
        assert_eq!(stamp(&ctx.sysroot).unwrap().packs, ["mkdisk --ubench"]);
        repo.put("lib.rs", "// edited\n");
        let second = repo.commit();
        build(&ctx, Installs::Component, "build --component init");
        let at = stamp(&ctx.sysroot).unwrap().at;
        assert!(at.reason().unwrap().contains("a component"), "{at:?}");
        // Only a full build makes it count again.
        join_pack(&ctx, Rootfs::Mirrored, "mkdisk".to_owned()).unwrap();
        assert_eq!(stamp(&ctx.sysroot).unwrap().at, at);
        build(&ctx, Installs::Every, "build");
        assert_eq!(stamp(&ctx.sysroot).unwrap().at, At::Commit(second));
    }
}
