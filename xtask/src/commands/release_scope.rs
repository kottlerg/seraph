// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/release_scope.rs

//! `release-scope`: the scope of a release review, read from git and `gh`.
//!
//! The `release-review` workflow (`.claude/workflows/release-review.js`) has
//! no file or process access of its own. Its one read of a file is the
//! runtime's `workflow({scriptPath})`, which runs another script file and
//! returns the value that script returns. This command produces the scope's
//! facts, so no agent derives them, and writes them as such a data script, so
//! no agent reproduces them either: the agent the workflow asks returns only
//! the file's path. The scope carries an FNV-1a 64 digest of its own fields
//! and of each of its lists, which the workflow recomputes before it trusts
//! the file (xtask/README.md § `cargo xtask release-scope` states the
//! encoding).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::{Context, Result, bail};
use json::{Value, json};

use crate::cli::ReleaseScopeArgs;
use crate::context::Context as BuildContext;
use crate::gh;
use crate::util::run_cmd_capture;

/// The most open Issues the command reads; a list that reaches it may be
/// truncated, and the command refuses it.
const ISSUE_LIMIT: usize = 1000;

/// The file names, outside the documents and instruction files, that no build
/// reads: repository metadata. Every other file is code for the review.
const OTHER_FILE_NAMES: &[&str] = &[
    "LICENSE",
    ".gitignore",
    ".gitattributes",
    ".gitkeep",
    ".editorconfig",
    ".clang-format",
];

// ── Digest ────────────────────────────────────────────────────────────────────

/// FNV-1a 64 over a sequence of fields, each the field's UTF-8 bytes followed
/// by a NUL byte. The workflow script computes the same function; the test
/// `the_digest_of_the_shared_vector_is_pinned` pins the value the script's
/// self-test also pins. `threat-scope` digests with it too.
pub(super) struct Digest(u64);

impl Digest
{
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;

    pub(super) fn new() -> Self
    {
        Digest(Self::OFFSET)
    }

    fn byte(&mut self, b: u8)
    {
        self.0 = (self.0 ^ u64::from(b)).wrapping_mul(Self::PRIME);
    }

    pub(super) fn field(&mut self, value: &str) -> &mut Self
    {
        for b in value.bytes()
        {
            self.byte(b);
        }
        self.byte(0);
        self
    }

    pub(super) fn hex(&self) -> String
    {
        format!("{:016x}", self.0)
    }
}

// ── The scope's lists ─────────────────────────────────────────────────────────

/// One path of the range diff `<from>..<head>`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RangeFile
{
    path: String,
    /// Added plus deleted lines; 0 for a binary file.
    changed: u64,
    at_head: bool,
    kind: &'static str,
}

/// One unit of the range (`read_units`): a first-parent commit of `master`,
/// or a branch's own change, with the files its diff names, each as its path
/// at the head (`head_paths`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Unit
{
    sha: String,
    /// N when the subject is `Merge pull request #N ...`, else 0.
    pr: u64,
    title: String,
    files: Vec<String>,
    /// The files whose path in the unit's own diff is not their path at the
    /// head, each as `(path at the head, path in the unit)`, so a reader finds
    /// the unit's change under the name it made it.
    own_paths: Vec<(String, String)>,
}

/// One open Issue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Issue
{
    pub(super) number: u64,
    pub(super) title: String,
}

/// The review kind of a range path: `rules` under `.claude/` or `.github/`,
/// `markdown` for any other `.md` file, `other` for repository metadata, and
/// `code` for everything else (Rust, assembly, linker scripts, build inputs,
/// anything a build embeds).
fn kind_of(path: &str) -> &'static str
{
    let name = path.rsplit('/').next().unwrap_or(path);
    if path.starts_with(".claude/") || path.starts_with(".github/")
    {
        "rules"
    }
    else if name.to_ascii_lowercase().ends_with(".md")
    {
        "markdown"
    }
    else if OTHER_FILE_NAMES.contains(&name)
    {
        "other"
    }
    else
    {
        "code"
    }
}

/// The pull request a first-parent subject `Merge pull request #N ...` names.
fn pr_of(subject: &str) -> Option<u64>
{
    let rest = subject.strip_prefix("Merge pull request #")?;
    let after = rest.trim_start_matches(|c: char| c.is_ascii_digit());
    let digits = rest.strip_suffix(after)?;
    if digits.is_empty() || !(after.is_empty() || after.starts_with(' '))
    {
        return None;
    }
    digits.parse().ok()
}

/// A unit's PR number and title from its subject and body: a pull request's
/// merge takes its title from the body's first non-empty line (the subject
/// when the body has none); any other commit is titled by its subject.
fn title_of(subject: &str, body: &str) -> (u64, String)
{
    match pr_of(subject)
    {
        Some(pr) =>
        {
            let title = body
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or(subject);
            (pr, title.to_owned())
        }
        None => (0, subject.to_owned()),
    }
}

/// `[workspace.package] version` of a root `Cargo.toml`.
fn workspace_version(manifest: &str) -> Option<String>
{
    let mut in_section = false;
    for line in manifest.lines().map(str::trim)
    {
        if line.starts_with('[')
        {
            in_section = line == "[workspace.package]";
            continue;
        }
        if !in_section
        {
            continue;
        }
        let Some((key, value)) = line.split_once('=')
        else
        {
            continue;
        };
        if key.trim() == "version"
        {
            return Some(value.trim().trim_matches('"').to_owned());
        }
    }
    None
}

/// The paths of `git diff --name-only -z` (or `ls-tree --name-only -z`).
fn nul_paths(out: &str) -> Vec<String>
{
    out.split('\0')
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect()
}

/// One entry of `git diff -M --name-status -z`: a rename, a deletion, or any
/// other change, which names one path that exists after the commit.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Change
{
    Renamed
    {
        from: String,
        to: String,
    },
    Deleted(String),
    Other(String),
}

/// The entries of `git diff -M --name-status -z`: each a status field and its
/// path, or for a rename or a copy (`R<score>`, `C<score>`) its source and its
/// destination. A copy leaves its source unchanged, so it counts as a change
/// of its destination only.
fn name_status(out: &str) -> Result<Vec<Change>>
{
    let mut fields = out.split('\0').filter(|f| !f.is_empty());
    let mut changes = Vec::new();
    while let Some(status) = fields.next()
    {
        let Some(path) = fields.next()
        else
        {
            bail!("name-status record {status:?} without its path");
        };
        let mut second = || {
            fields
                .next()
                .map(str::to_owned)
                .with_context(|| format!("name-status record {status:?} without its destination"))
        };
        changes.push(match status.as_bytes().first()
        {
            Some(b'R') => Change::Renamed {
                from: path.to_owned(),
                to: second()?,
            },
            Some(b'C') => Change::Other(second()?),
            Some(b'D') => Change::Deleted(path.to_owned()),
            _ => Change::Other(path.to_owned()),
        });
    }
    Ok(changes)
}

/// A unit's files at the head and its `(path at the head, path in the unit)`
/// pairs (`Unit::files`, `Unit::own_paths`).
type UnitFiles = (Vec<String>, Vec<(String, String)>);

/// Each unit's files as paths at the head, from the units' changes in range
/// order (oldest first). A path a later unit renames, once or several times,
/// becomes the path the last rename gives it, so a file renamed during the
/// range counts every unit that touched it under any of its names. A path a
/// later unit deletes, and the path a unit deletes itself, keep their own
/// name, which the head does not hold. A unit's rename names its destination
/// only. Each list is sorted and holds a path once. Beside each list are the
/// pairs `(path at the head, path in the unit)` of its files whose two paths
/// differ, sorted by the path at the head.
fn head_paths(units: &[Vec<Change>]) -> Vec<UnitFiles>
{
    // A path as it stands right after the unit being read: its path at the
    // head, or `None` when a later unit deletes it. A path absent from the
    // map is its own path at the head.
    let mut later: HashMap<String, Option<String>> = HashMap::new();
    let resolve = |later: &HashMap<String, Option<String>>, p: &str| -> Option<String> {
        later.get(p).cloned().unwrap_or_else(|| Some(p.to_owned()))
    };
    let mut lists = vec![(Vec::new(), Vec::new()); units.len()];
    for (changes, list) in units.iter().zip(lists.iter_mut()).rev()
    {
        let mut files = BTreeSet::new();
        let mut own_paths = BTreeSet::new();
        let mut updates = Vec::new();
        let mut name = |own: &String, at_head: Option<String>| {
            let path = at_head.unwrap_or_else(|| own.clone());
            if &path != own
            {
                own_paths.insert((path.clone(), own.clone()));
            }
            files.insert(path);
        };
        for change in changes
        {
            match change
            {
                Change::Renamed { from, to } =>
                {
                    let at_head = resolve(&later, to);
                    name(to, at_head.clone());
                    updates.push((from.clone(), at_head));
                }
                Change::Deleted(p) =>
                {
                    name(p, None);
                    updates.push((p.clone(), None));
                }
                Change::Other(p) =>
                {
                    name(p, resolve(&later, p));
                }
            }
        }
        // Applied after the unit's own reads, so two renames that swap two
        // paths each resolve against the state after the unit.
        later.extend(updates);
        *list = (files.into_iter().collect(), own_paths.into_iter().collect());
    }
    lists
}

/// The `(path, changed)` pairs of `git diff --numstat --no-renames -z`: each
/// record `<added>\t<deleted>\t<path>\0`, where a binary file prints `-` for
/// both counts and counts 0.
fn numstat(out: &str) -> Result<Vec<(String, u64)>>
{
    let mut entries = Vec::new();
    for record in out.split('\0').filter(|r| !r.is_empty())
    {
        let mut parts = record.splitn(3, '\t');
        let (Some(added), Some(deleted), Some(path)) = (parts.next(), parts.next(), parts.next())
        else
        {
            bail!("unexpected numstat record {record:?}");
        };
        let count = |n: &str| -> Result<u64> {
            if n == "-"
            {
                Ok(0)
            }
            else
            {
                n.parse()
                    .with_context(|| format!("unexpected numstat count in {record:?}"))
            }
        };
        let changed = count(added)?
            .checked_add(count(deleted)?)
            .context("numstat count overflows")?;
        entries.push((path.to_owned(), changed));
    }
    Ok(entries)
}

// ── Encoding ──────────────────────────────────────────────────────────────────

fn file_fields(d: &mut Digest, f: &RangeFile)
{
    d.field(&f.path)
        .field(&f.changed.to_string())
        .field(if f.at_head { "true" } else { "false" })
        .field(f.kind);
}

fn unit_fields(d: &mut Digest, u: &Unit)
{
    d.field(&u.sha)
        .field(&u.pr.to_string())
        .field(&u.title)
        .field(&u.files.len().to_string());
    for f in &u.files
    {
        d.field(f);
    }
    d.field(&u.own_paths.len().to_string());
    for (at_head, own) in &u.own_paths
    {
        d.field(at_head).field(own);
    }
}

fn issue_fields(d: &mut Digest, i: &Issue)
{
    d.field(&i.number.to_string()).field(&i.title);
}

/// The digest of a whole list: its name, then each entry's fields.
fn list_digest<T>(name: &str, items: &[T], fields: fn(&mut Digest, &T)) -> String
{
    let mut d = Digest::new();
    d.field(name);
    for item in items
    {
        fields(&mut d, item);
    }
    d.hex()
}

/// The digest of the whole open-Issue list.
pub(super) fn issues_digest(issues: &[Issue]) -> String
{
    list_digest("issues", issues, issue_fields)
}

fn file_json(f: &RangeFile) -> Value
{
    json!({ "path": f.path, "changed": f.changed, "at_head": f.at_head, "kind": f.kind })
}

fn unit_json(u: &Unit) -> Value
{
    let own_paths: Vec<[&str; 2]> = u
        .own_paths
        .iter()
        .map(|(at_head, own)| [at_head.as_str(), own.as_str()])
        .collect();
    json!({ "sha": u.sha, "pr": u.pr, "title": u.title, "files": u.files, "own_paths": own_paths })
}

fn issue_json(i: &Issue) -> Value
{
    json!({ "number": i.number, "title": i.title })
}

/// The scope as read: the range's ends and state, the three lists, the
/// versions, and the open milestones.
struct Scope
{
    /// `--from` as the command was given it, which the workflow compares with
    /// the tag it was called for.
    from: String,
    head: String,
    from_sha: String,
    repo_root: String,
    tree_at_head: bool,
    from_ancestor: bool,
    version_at_head: String,
    version_at_from: String,
    milestones: Vec<String>,
    files: Vec<RangeFile>,
    units: Vec<Unit>,
    issues: Vec<Issue>,
}

impl Scope
{
    /// The scope as the data script returns it: every field, each list's
    /// count and digest, the three lists whole, and the digest of the fields
    /// in the order xtask/README.md states.
    fn data(&self) -> Value
    {
        let files_digest = list_digest("files", &self.files, file_fields);
        let units_digest = list_digest("units", &self.units, unit_fields);
        let issues = issues_digest(&self.issues);
        let unit_file_entries: usize = self.units.iter().map(|u| u.files.len()).sum();
        let mut d = Digest::new();
        d.field("summary")
            .field(&self.from)
            .field(&self.head)
            .field(&self.from_sha)
            .field(&self.repo_root)
            .field(&self.tree_at_head.to_string())
            .field(&self.from_ancestor.to_string())
            .field(&self.version_at_head)
            .field(&self.version_at_from);
        for (count, digest) in [
            (self.files.len(), &files_digest),
            (self.units.len(), &units_digest),
            (self.issues.len(), &issues),
        ]
        {
            d.field(&count.to_string()).field(digest);
        }
        d.field(&unit_file_entries.to_string())
            .field(&self.milestones.len().to_string());
        for m in &self.milestones
        {
            d.field(m);
        }
        json!({
            "from": self.from,
            "head": self.head,
            "from_sha": self.from_sha,
            "repo_root": self.repo_root,
            "tree_at_head": self.tree_at_head,
            "from_ancestor": self.from_ancestor,
            "version_at_head": self.version_at_head,
            "version_at_from": self.version_at_from,
            "range_file_count": self.files.len(),
            "range_files_digest": files_digest,
            "unit_count": self.units.len(),
            "units_digest": units_digest,
            "open_issue_count": self.issues.len(),
            "open_issues_digest": issues,
            "unit_file_entries": unit_file_entries,
            "milestones": self.milestones,
            "digest": d.hex(),
            "range_files": self.files.iter().map(file_json).collect::<Vec<_>>(),
            "units": self.units.iter().map(unit_json).collect::<Vec<_>>(),
            "open_issues": self.issues.iter().map(issue_json).collect::<Vec<_>>(),
        })
    }
}

// ── The data scripts ──────────────────────────────────────────────────────────

/// The most bytes the workflow runtime reads from one script file: it refuses
/// a larger one.
const SCRIPT_LIMIT: usize = 524_288;

/// The most bytes a part's text takes as a JSON string literal, so a part's
/// whole file, its frame included, stays under `SCRIPT_LIMIT`.
const PART_LITERAL_BYTES: usize = 480_000;

/// The text of a workflow data script: `export const meta`, a pure literal as
/// the runtime requires, then `return (<value as JSON>)`. JSON is a subset of
/// JavaScript, so `workflow({scriptPath})` returns `value` unchanged. `name`
/// is this crate's constant, written between single quotes.
fn data_script(name: &str, value: &Value) -> String
{
    format!(
        "export const meta = {{ name: '{name}', description: 'Scope data for a workflow' }}\n\n\
         return ({value})\n"
    )
}

/// The most bytes `c` can take inside a JSON string literal: a quote or a
/// backslash is escaped to two, an ASCII control character to six, and any
/// other character outside ASCII is counted as two `\u` escapes.
fn literal_cost(c: char) -> usize
{
    match c
    {
        '"' | '\\' => 2,
        c if c.is_ascii_control() => 6,
        c if c.is_ascii() => 1,
        _ => 12,
    }
}

/// Cut `text` into pieces, at character boundaries, each of which takes at
/// most `bound` bytes as a JSON string literal (its two quotes included).
fn pieces(text: &str, bound: usize) -> Vec<&str>
{
    let mut out = Vec::new();
    let mut rest = text;
    while !rest.is_empty()
    {
        let mut size: usize = 2;
        let mut end = rest.len();
        for (i, c) in rest.char_indices()
        {
            size = size.saturating_add(literal_cost(c));
            if size > bound && i > 0
            {
                end = i;
                break;
            }
        }
        let (piece, tail) = rest.split_at_checked(end).unwrap_or((rest, ""));
        out.push(piece);
        rest = tail;
    }
    out
}

/// Write `text` to `path` beside it and rename it onto `path`, so a reader
/// never sees part of it; refuse a text over `SCRIPT_LIMIT`.
fn write_whole(path: &Path, text: &str) -> Result<()>
{
    if text.len() > SCRIPT_LIMIT
    {
        bail!(
            "{} would hold {} bytes, over the workflow runtime's {SCRIPT_LIMIT}",
            path.display(),
            text.len()
        );
    }
    let mut partial = path.as_os_str().to_owned();
    partial.push(format!(".{}.partial", std::process::id()));
    let partial = PathBuf::from(partial);
    std::fs::write(&partial, text).with_context(|| format!("writing {}", partial.display()))?;
    std::fs::rename(&partial, path)
        .with_context(|| format!("renaming {} to {}", partial.display(), path.display()))
}

/// Write `data`, the scope whose `digest` field names it, as workflow data
/// scripts under `<root>/<dir>`, and return what the command prints: the
/// index's path, the digest, and the part count. Each part
/// `scope-<digest>.<k>.js` (1-based) returns `{ part, text }`, and the parts'
/// texts joined in order are `data` as JSON; the index `scope-<digest>.js`
/// returns `{ digest, parts }` and is written last, so it names only parts
/// already whole. Every file stays under `SCRIPT_LIMIT`, however large the
/// scope. The files of every other scope in the directory are then removed.
pub(super) fn write_scope(root: &Path, dir: &str, name: &str, data: &Value) -> Result<Value>
{
    let digest = data
        .get("digest")
        .and_then(Value::as_str)
        .context("the scope has no digest")?;
    let dir = root.join(dir);
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let text = data.to_string();
    let parts = pieces(&text, PART_LITERAL_BYTES);
    for (k, piece) in (1usize..).zip(&parts)
    {
        let part = json!({ "part": k, "text": *piece });
        write_whole(
            &dir.join(format!("scope-{digest}.{k}.js")),
            &data_script(name, &part),
        )?;
    }
    let index = dir.join(format!("scope-{digest}.js"));
    write_whole(
        &index,
        &data_script(name, &json!({ "digest": digest, "parts": parts.len() })),
    )?;
    remove_other_scopes(&dir, digest)?;
    Ok(json!({
        "path": index.display().to_string(),
        "digest": digest,
        "parts": parts.len(),
    }))
}

/// The digest a scope file `scope-<digest>.js` or `scope-<digest>.<k>.js` is
/// named by; `None` for any other name, a partial write's among them.
fn scope_file_digest(name: &str) -> Option<&str>
{
    let rest = name.strip_prefix("scope-")?;
    let (digest, tail) = rest.split_at_checked(16)?;
    let part = tail.strip_prefix('.')?.strip_suffix("js")?;
    let part_ok = part.is_empty()
        || part
            .strip_suffix('.')
            .is_some_and(|k| !k.is_empty() && k.bytes().all(|b| b.is_ascii_digit()));
    (digest.bytes().all(|b| b.is_ascii_hexdigit()) && part_ok).then_some(digest)
}

/// Remove every scope file in `dir` that another digest names, so the
/// directory holds only the scope just written and an index an earlier call
/// left cannot be returned in place of this call's.
fn remove_other_scopes(dir: &Path, digest: &str) -> Result<()>
{
    for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))?
    {
        let entry = entry.with_context(|| format!("reading {}", dir.display()))?;
        let name = entry.file_name();
        if name
            .to_str()
            .and_then(scope_file_digest)
            .is_some_and(|d| d != digest)
        {
            std::fs::remove_file(entry.path())
                .with_context(|| format!("removing {}", entry.path().display()))?;
        }
    }
    Ok(())
}

// ── Reading the scope ─────────────────────────────────────────────────────────

fn git(root: &Path, args: &[&str]) -> Result<String>
{
    run_cmd_capture(Command::new("git").args(args).current_dir(root))
        .with_context(|| format!("git {}", args.join(" ")))
}

fn commit(root: &Path, rev: &str) -> Result<String>
{
    Ok(git(
        root,
        &["rev-parse", "--verify", &format!("{rev}^{{commit}}")],
    )?
    .trim()
    .to_owned())
}

fn version_at(root: &Path, sha: &str) -> Result<String>
{
    let manifest = git(root, &["show", &format!("{sha}:Cargo.toml")])?;
    workspace_version(&manifest)
        .with_context(|| format!("no [workspace.package] version in Cargo.toml at {sha}"))
}

/// The title of the unit that holds a branch's own change.
const BRANCH_UNIT: &str = "the branch's own change, not on master yet";

/// The units of `from_sha..head`, the newest first. The first-parent walk
/// starts at the merge base of the head and `origin/master`: a branch's own
/// first-parent history hides each merge a sync of `master` brought in, so
/// the branch's change is one unit of its own above that walk.
fn read_units(root: &Path, from_sha: &str, head: &str) -> Result<Vec<Unit>>
{
    let base = git(root, &["merge-base", head, "origin/master"])?;
    let base = base.trim();
    let shas = git(
        root,
        &[
            "log",
            "--first-parent",
            "--format=%H",
            &format!("{from_sha}..{base}"),
        ],
    )?;
    // Each unit's commit and the commit its change is taken from. `git log`
    // lists the newest first; `head_paths` reads the units oldest first.
    let mut spans: Vec<(&str, String)> = shas
        .lines()
        .filter(|l| !l.is_empty())
        .map(|sha| (sha, format!("{sha}^1")))
        .collect();
    spans.reverse();
    if base != head
    {
        spans.push((head, base.to_owned()));
    }
    let mut metas = Vec::new();
    let mut changes = Vec::new();
    for (sha, before) in spans
    {
        let (pr, title) = if before == base
        {
            (0, BRANCH_UNIT.to_owned())
        }
        else
        {
            let message = git(root, &["log", "-1", "--format=%s%x00%b", sha])?;
            let (subject, body) = message.split_once('\0').unwrap_or((message.trim(), ""));
            title_of(subject, body)
        };
        // `-l0` lifts the rename limit, so a rename of a whole tree is found
        // whatever its size.
        changes.push(name_status(&git(
            root,
            &["diff", "--name-status", "-M", "-l0", "-z", &before, sha],
        )?)?);
        metas.push((sha.to_owned(), pr, title));
    }
    let mut units: Vec<Unit> = metas
        .into_iter()
        .zip(head_paths(&changes))
        .map(|((sha, pr, title), (files, own_paths))| Unit {
            sha,
            pr,
            title,
            files,
            own_paths,
        })
        .collect();
    units.reverse();
    Ok(units)
}

fn read_files(root: &Path, from_sha: &str, head: &str) -> Result<Vec<RangeFile>>
{
    let at_head: HashSet<String> =
        nul_paths(&git(root, &["ls-tree", "-r", "-z", "--name-only", head])?)
            .into_iter()
            .collect();
    let stats = numstat(&git(
        root,
        &["diff", "--numstat", "--no-renames", "-z", from_sha, head],
    )?)?;
    Ok(stats
        .into_iter()
        .map(|(path, changed)| RangeFile {
            at_head: at_head.contains(&path),
            kind: kind_of(&path),
            path,
            changed,
        })
        .collect())
}

/// Every open Issue, in ascending number.
pub(super) fn read_issues(root: &Path) -> Result<Vec<Issue>>
{
    let limit = ISSUE_LIMIT.to_string();
    let list = gh::json(
        root,
        &[
            "issue",
            "list",
            "--state",
            "open",
            "--limit",
            &limit,
            "--json",
            "number,title",
        ],
    )?;
    let mut issues: Vec<Issue> = list
        .as_array()
        .context("gh issue list returned no list")?
        .iter()
        .map(|i| {
            Ok(Issue {
                number: i["number"].as_u64().context("an Issue without a number")?,
                title: i["title"].as_str().unwrap_or_default().to_owned(),
            })
        })
        .collect::<Result<_>>()?;
    if issues.len() >= ISSUE_LIMIT
    {
        bail!("{ISSUE_LIMIT} or more open Issues: the list may be truncated");
    }
    issues.sort_by_key(|i| i.number);
    Ok(issues)
}

fn read_scope(root: &Path, from: &str, head: &str) -> Result<Scope>
{
    let head = commit(root, head)?;
    let from_sha = commit(root, from)?;
    let checked_out = commit(root, "HEAD")?;
    let clean = git(root, &["status", "--porcelain"])?.trim().is_empty();
    let from_ancestor = Command::new("git")
        .args(["merge-base", "--is-ancestor", &from_sha, &head])
        .current_dir(root)
        .status()
        .context("failed to launch git merge-base")?
        .success();
    Ok(Scope {
        from: from.to_owned(),
        repo_root: git(root, &["rev-parse", "--show-toplevel"])?
            .trim()
            .to_owned(),
        tree_at_head: clean && checked_out == head,
        from_ancestor,
        version_at_head: version_at(root, &head)?,
        version_at_from: version_at(root, &from_sha)?,
        milestones: gh::open_milestones(root)?,
        files: read_files(root, &from_sha, &head)?,
        units: read_units(root, &from_sha, &head)?,
        issues: read_issues(root)?,
        head,
        from_sha,
    })
}

/// Where the command writes its data scripts, under the repository root.
const DATA_DIR: &str = "target/xtask/release-scope";

/// Entry point for `cargo xtask release-scope`.
pub fn run(ctx: &BuildContext, args: &ReleaseScopeArgs) -> Result<()>
{
    let scope = read_scope(&ctx.root, &args.from, &args.head)?;
    let printed = write_scope(
        Path::new(&scope.repo_root),
        DATA_DIR,
        "release-scope-data",
        &scope.data(),
    )?;
    println!("{}", printed.to_string_pretty());
    Ok(())
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn unit(sha: &str, files: usize) -> Unit
    {
        Unit {
            sha: sha.to_owned(),
            pr: 1,
            title: format!("unit {sha}"),
            files: (0..files).map(|i| format!("{sha}/f{i}.rs")).collect(),
            own_paths: Vec::new(),
        }
    }

    #[test]
    fn the_digest_of_the_shared_vector_is_pinned()
    {
        // The workflow script's self-test digests the same fields and pins
        // the same value; a change to either encoding breaks one of them.
        let mut d = Digest::new();
        d.field("seraph").field("").field("é→1");
        assert_eq!(d.hex(), "cd2f6e72302ab053");
    }

    fn renamed(from: &str, to: &str) -> Change
    {
        Change::Renamed {
            from: from.to_owned(),
            to: to.to_owned(),
        }
    }

    fn other(p: &str) -> Change
    {
        Change::Other(p.to_owned())
    }

    #[test]
    fn name_status_reads_renames_copies_and_deletions()
    {
        let out = "M\0a.rs\0R087\0old/b.rs\0new/b.rs\0D\0c.rs\0C100\0d.rs\0e.rs\0A\0f.rs\0";
        assert_eq!(
            name_status(out).unwrap(),
            vec![
                other("a.rs"),
                renamed("old/b.rs", "new/b.rs"),
                Change::Deleted("c.rs".to_owned()),
                other("e.rs"),
                other("f.rs"),
            ]
        );
        name_status("R100\0only-source.rs\0").unwrap_err();
    }

    // Defect caught: the units of a branch that merged `master` read from the
    // branch's own first-parent history, which hides each pull request the
    // sync brought in.
    #[test]
    fn a_synced_branch_keeps_each_merge_of_master_and_adds_its_own_change()
    {
        let root =
            std::env::temp_dir().join(format!("seraph-release-units-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let run = |args: &[&str]| git(&root, args).unwrap().trim().to_owned();
        let commit = |file: &str| {
            std::fs::write(root.join(file), file).unwrap();
            run(&["add", file]);
            run(&["commit", "-q", "-m", file]);
        };
        let merge_pr = |n: u32| {
            run(&["checkout", "-q", "-b", &format!("pr{n}"), "master"]);
            commit(&format!("p{n}.rs"));
            run(&["checkout", "-q", "master"]);
            let subject = format!("Merge pull request #{n} from b");
            let body = format!("title {n}");
            let branch = format!("pr{n}");
            run(&[
                "merge", "-q", "--no-ff", "-m", &subject, "-m", &body, &branch,
            ]);
        };
        run(&["init", "-q", "-b", "master"]);
        run(&["config", "user.name", "Test"]);
        run(&["config", "user.email", "test@example.com"]);
        run(&["config", "commit.gpgsign", "false"]);
        commit("a.rs");
        let from = run(&["rev-parse", "HEAD"]);
        merge_pr(1);
        run(&["checkout", "-q", "-b", "release"]);
        commit("notes.md");
        run(&["checkout", "-q", "master"]);
        merge_pr(2);
        run(&["update-ref", "refs/remotes/origin/master", "master"]);
        let units = |head: &str| -> Vec<(u64, String, Vec<String>)> {
            let head = run(&["rev-parse", head]);
            read_units(&root, &from, &head)
                .unwrap()
                .into_iter()
                .map(|u| (u.pr, u.title, u.files))
                .collect()
        };
        let pr = |n: u64| (n, format!("title {n}"), vec![format!("p{n}.rs")]);
        let own = (0, BRANCH_UNIT.to_owned(), vec!["notes.md".to_owned()]);
        assert_eq!(units("master"), vec![pr(2), pr(1)]);
        assert_eq!(units("release"), vec![own.clone(), pr(1)]);
        run(&["checkout", "-q", "release"]);
        run(&["merge", "-q", "-m", "sync", "master"]);
        assert_eq!(units("release"), vec![own, pr(2), pr(1)]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_unit_s_files_are_their_paths_at_the_head()
    {
        // Oldest first: a tree rename that a later unit edits, a path renamed
        // twice, a path renamed and then deleted.
        let range = vec![
            vec![
                other("programs/a.rs"),
                other("programs/b.rs"),
                other("programs/d.rs"),
            ],
            vec![
                renamed("programs/a.rs", "apps/a.rs"),
                renamed("programs/b.rs", "apps/b.rs"),
                renamed("programs/d.rs", "apps/d.rs"),
            ],
            vec![other("apps/a.rs"), Change::Deleted("apps/d.rs".to_owned())],
            vec![renamed("apps/b.rs", "apps/c.rs")],
        ];
        let pair = |h: &str, o: &str| (h.to_owned(), o.to_owned());
        let paths = |ps: &[&str]| ps.iter().map(|p| (*p).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            head_paths(&range),
            vec![
                (
                    paths(&["apps/a.rs", "apps/c.rs", "programs/d.rs"]),
                    vec![
                        pair("apps/a.rs", "programs/a.rs"),
                        pair("apps/c.rs", "programs/b.rs")
                    ]
                ),
                (
                    paths(&["apps/a.rs", "apps/c.rs", "apps/d.rs"]),
                    vec![pair("apps/c.rs", "apps/b.rs")]
                ),
                (paths(&["apps/a.rs", "apps/d.rs"]), vec![]),
                (paths(&["apps/c.rs"]), vec![]),
            ]
        );
    }

    #[test]
    fn two_renames_that_swap_paths_resolve_after_the_unit()
    {
        let range = vec![
            vec![other("x.rs"), other("y.rs")],
            vec![renamed("x.rs", "y.rs"), renamed("y.rs", "x.rs")],
        ];
        let both = vec!["x.rs".to_owned(), "y.rs".to_owned()];
        assert_eq!(
            head_paths(&range),
            vec![
                (
                    both.clone(),
                    vec![
                        ("x.rs".to_owned(), "y.rs".to_owned()),
                        ("y.rs".to_owned(), "x.rs".to_owned())
                    ]
                ),
                (both, vec![]),
            ]
        );
    }

    #[test]
    fn the_digest_separates_fields()
    {
        let mut a = Digest::new();
        a.field("ab").field("c");
        let mut b = Digest::new();
        b.field("a").field("bc");
        assert_ne!(a.hex(), b.hex());
    }

    #[test]
    fn paths_are_classified_by_their_place_and_extension()
    {
        assert_eq!(kind_of(".claude/workflows/release-review.js"), "rules");
        assert_eq!(kind_of(".github/pull_request_template.md"), "rules");
        assert_eq!(kind_of("docs/conventions.md"), "markdown");
        assert_eq!(kind_of("core/kernel/README.MD"), "markdown");
        assert_eq!(kind_of("LICENSE"), "other");
        assert_eq!(kind_of("rootfs/.gitkeep"), "other");
        assert_eq!(kind_of("core/kernel/src/main.rs"), "code");
        assert_eq!(
            kind_of("xtask/baselines/ktest-timing/x86_64-16cpu.txt"),
            "code"
        );
        assert_eq!(kind_of("Cargo.lock"), "code");
    }

    #[test]
    fn a_merge_is_titled_by_its_body_and_another_commit_by_its_subject()
    {
        assert_eq!(
            title_of(
                "Merge pull request #1034 from kottlerg/chore/x",
                "\nclaude: allow issue-edit\n\nmore\n"
            ),
            (1034, "claude: allow issue-edit".to_owned())
        );
        assert_eq!(
            title_of("Merge pull request #7 from a/b", ""),
            (7, "Merge pull request #7 from a/b".to_owned())
        );
        assert_eq!(
            title_of("docs: fix a typo", "body"),
            (0, "docs: fix a typo".to_owned())
        );
        assert_eq!(pr_of("Merge pull request #12x from a"), None);
        assert_eq!(pr_of("Merge pull request # from a"), None);
        assert_eq!(pr_of("Merge pull request #12"), Some(12));
    }

    #[test]
    fn the_workspace_version_is_read_from_its_section_only()
    {
        let manifest = "[package]\nversion = \"9.9.9\"\n\n[workspace.package]\nedition = \
                        \"2024\"\nversion = \"0.1.4\"\n\n[workspace]\nversion = \"1.0.0\"\n";
        assert_eq!(workspace_version(manifest), Some("0.1.4".to_owned()));
        assert_eq!(workspace_version("[package]\nversion = \"1.0.0\"\n"), None);
    }

    #[test]
    fn numstat_records_count_binary_files_as_zero_and_keep_tabs_in_paths()
    {
        let out = concat!(
            "3\t4\tsrc/a.rs\0",
            "-\t-\timg.bin\0",
            "0\t1\tdir/with\ttab\0"
        );
        assert_eq!(
            numstat(out).unwrap(),
            vec![
                ("src/a.rs".to_owned(), 7),
                ("img.bin".to_owned(), 0),
                ("dir/with\ttab".to_owned(), 1),
            ]
        );
        numstat("3\tsrc/a.rs\0").unwrap_err();
        numstat("x\t1\tsrc/a.rs\0").unwrap_err();
    }

    fn scope() -> Scope
    {
        Scope {
            from: "v0.1.2".to_owned(),
            head: "h".repeat(40),
            from_sha: "f".repeat(40),
            repo_root: "/repo".to_owned(),
            tree_at_head: true,
            from_ancestor: true,
            version_at_head: "0.1.3".to_owned(),
            version_at_from: "0.1.3".to_owned(),
            milestones: vec!["v0.1.4".to_owned()],
            files: (0..5)
                .map(|i| RangeFile {
                    path: format!("f{i}.rs"),
                    changed: i,
                    at_head: true,
                    kind: "code",
                })
                .collect(),
            units: vec![unit("a", 3), unit("b", 0)],
            issues: vec![Issue {
                number: 1,
                title: "t".to_owned(),
            }],
        }
    }

    // Defect caught: a list or a field the digest does not cover, so a stale
    // or altered scope file passes the workflow's check.
    #[test]
    fn the_scope_digest_covers_every_list()
    {
        let base = scope().data();
        assert_eq!(base["range_file_count"], 5);
        assert_eq!(base["unit_count"], 2);
        assert_eq!(base["unit_file_entries"], 3);
        assert_eq!(base["open_issue_count"], 1);
        assert_eq!(
            base["units"][0]["files"],
            json!(["a/f0.rs", "a/f1.rs", "a/f2.rs"])
        );
        let mut s = scope();
        s.units[0].files[1] = "a/other.rs".to_owned();
        let unit_changed = s.data();
        assert_ne!(unit_changed["units_digest"], base["units_digest"]);
        assert_ne!(unit_changed["digest"], base["digest"]);
        let mut s = scope();
        s.issues[0].title = "u".to_owned();
        assert_ne!(s.data()["digest"], base["digest"]);
        let mut s = scope();
        s.files[4].changed = 9;
        assert_ne!(s.data()["digest"], base["digest"]);
    }

    /// The value a data script `name` returns.
    fn returned(text: &str, name: &str) -> Value
    {
        let frame = format!(
            "export const meta = {{ name: '{name}', description: 'Scope data for a workflow' }}\n\n\
             return ("
        );
        let body = text
            .strip_prefix(frame.as_str())
            .and_then(|rest| rest.strip_suffix(")\n"))
            .expect("the data script's frame");
        json::parse(body).unwrap()
    }

    // Defect caught: a piece over its bound, a piece split inside a character,
    // or pieces that do not rejoin into the text.
    #[test]
    fn pieces_stay_within_their_bound_and_rejoin()
    {
        let text = "ab\"c\\dé→😀".repeat(50);
        for bound in [3, 7, 40, 1000]
        {
            let parts = pieces(&text, bound);
            assert_eq!(parts.concat(), text);
            for p in &parts
            {
                let cost: usize = 2 + p.chars().map(literal_cost).sum::<usize>();
                assert!(cost <= bound || p.chars().count() == 1, "{p:?} at {bound}");
                assert!(json!(*p).to_string().len() <= cost);
            }
        }
        assert_eq!(pieces("", 10), Vec::<&str>::new());
    }

    // Defect caught: a scope too large for one script file (the runtime refuses
    // a file over its limit), parts that do not rejoin into the scope, an index
    // that names the wrong parts, or a file left half-written.
    #[test]
    fn a_large_scope_is_written_as_parts_under_the_limit()
    {
        let mut s = scope();
        s.files = (0..6000)
            .map(|i| RangeFile {
                path: format!("core/kernel/src/a/deeply/nested/path/for/file_{i}.rs"),
                changed: i,
                at_head: i % 2 == 0,
                kind: "code",
            })
            .collect();
        s.issues[0].title = "quote ' \" backslash \\ é→   😀 </script>".to_owned();
        let data = s.data();
        let root =
            std::env::temp_dir().join(format!("seraph-release-scope-{}", std::process::id()));
        let printed = write_scope(&root, "out", "release-scope-data", &data).unwrap();
        let digest = data["digest"].as_str().unwrap();
        let dir = root.join("out");
        assert_eq!(
            printed["path"],
            json!(dir.join(format!("scope-{digest}.js")).display().to_string())
        );
        let index = returned(
            &std::fs::read_to_string(dir.join(format!("scope-{digest}.js"))).unwrap(),
            "release-scope-data",
        );
        assert_eq!(index["digest"], json!(digest));
        let parts = index["parts"].as_u64().unwrap();
        assert!(parts > 1, "{parts} part(s)");
        assert_eq!(printed["parts"], json!(parts));
        let mut joined = String::new();
        for k in 1..=parts
        {
            let text = std::fs::read_to_string(dir.join(format!("scope-{digest}.{k}.js"))).unwrap();
            assert!(
                text.len() <= SCRIPT_LIMIT,
                "part {k} holds {} bytes",
                text.len()
            );
            let part = returned(&text, "release-scope-data");
            assert_eq!(part["part"], json!(k));
            joined.push_str(part["text"].as_str().unwrap());
        }
        assert_eq!(json::parse(&joined).unwrap(), data);
        let files = std::fs::read_dir(&dir).unwrap().count();
        assert_eq!(
            files,
            usize::try_from(parts).unwrap() + 1,
            "a file other than the scope's"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    // Defect caught: an index an earlier call left beside this call's, which
    // an agent could return in place of the one just written.
    #[test]
    fn writing_a_scope_removes_every_other_scope()
    {
        let root =
            std::env::temp_dir().join(format!("seraph-release-scope-old-{}", std::process::id()));
        let dir = root.join("out");
        std::fs::create_dir_all(&dir).unwrap();
        for name in [
            "scope-00000000000000aa.js",
            "scope-00000000000000aa.1.js",
            "scope-00000000000000aa.12.js",
            "scope-00000000000000aa.js.77.partial",
            "notes.txt",
        ]
        {
            std::fs::write(dir.join(name), "old").unwrap();
        }
        let data = scope().data();
        let digest = data["digest"].as_str().unwrap().to_owned();
        write_scope(&root, "out", "release-scope-data", &data).unwrap();
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec![
                "notes.txt".to_owned(),
                "scope-00000000000000aa.js.77.partial".to_owned(),
                format!("scope-{digest}.1.js"),
                format!("scope-{digest}.js"),
            ]
        );
        assert_eq!(
            scope_file_digest("scope-0123456789abcdef.js"),
            Some("0123456789abcdef")
        );
        assert_eq!(
            scope_file_digest("scope-0123456789abcdef.3.js"),
            Some("0123456789abcdef")
        );
        assert_eq!(scope_file_digest("scope-0123456789abcdef..js"), None);
        assert_eq!(scope_file_digest("scope-0123456789abcdeg.js"), None);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
