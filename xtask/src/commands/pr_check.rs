// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/pr_check.rs

//! `commit-check` and `pr-check`: the rules of `docs/conventions.md` that a
//! script can decide about a branch's commits and a pull request.
//!
//! `commit-check` reads the commits of a range and checks § Commit Messages
//! and § Commit and PR cross-references (the subject's form and width, Issue
//! references and planning labels in it, closing keywords, and attribution)
//! and the signed-commit requirement of § Branch protection. The "No emojis"
//! rule of § Style stays with the reader: it needs no precise definition to
//! be followed, and a script would need one.
//! `pr-check` adds the pull request: § PR-body checklist discipline (unticked
//! boxes, the validated head and its delta, the report of the recorded local
//! runs, and the local proof and fuzz runs the change owes), § Milestones, tool output in the
//! body (§ Style), the Issues the body closes or references, and, with
//! `--gate`, the merge gate (check rollup, merge state, `master` included or
//! its change disjoint from the PR's files, a tip whose batch admits the
//! merge, and a passing review record for the head). The gate also names the
//! newest verdict of `kani-fuzz.yml` on `master`, which refuses nothing.
//!
//! What needs judgment stays with the pre-merge review: whether the body's
//! claims match the diff, whether an acceptance item is delivered, and which
//! local host runs a change owes.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::{Context, Result, bail};
use json::Value;

use crate::affected::embedded_at;
use crate::cli::{CommitCheckArgs, PrCheckArgs};
use crate::commands::cells::FuzzSelector;
use crate::commands::runs_report::{self, Report};
use crate::commands::{fuzz, review};
use crate::context::Context as BuildContext;
use crate::diag::{Diag, Strictness, report};
use crate::gh;
use crate::markdown::marked_lines;
use crate::proof_runs::{self, Tree};
use crate::regex::Regex;
use crate::run_record::{Kind, PASS, Record};
use crate::tasklist::{TaskItem, task_item};
use crate::util::{run_cmd_capture, step};

/// Subject width limit (docs/conventions.md § Commit Messages, Title).
const SUBJECT_COLUMNS: usize = 72;

/// Body wrap column (docs/conventions.md § Commit Messages, Body).
const BODY_COLUMNS: usize = 72;

/// Title suffix of a rolling follow-up Issue (docs/conventions.md
/// § Follow-up Issues): a PR references one with `Refs` and never closes it.
pub const ROLLING_TITLE_SUFFIX: &str = ": defects found by review";

// ── Patterns ──────────────────────────────────────────────────────────────────

/// The compiled patterns of the checks.
pub struct Patterns
{
    issue_ref: Regex,
    closing_ref: Regex,
    refs_ref: Regex,
    refs_number: Regex,
    attribution: Regex,
    planning_label: Regex,
    subject_form: Regex,
    hex: Regex,
    compare_images: Regex,
    delta_statement: Regex,
    negation: Regex,
    placeholder: Regex,
    release_notes: Regex,
}

impl Patterns
{
    pub fn new() -> Result<Self>
    {
        // An Issue reference: `#N`, `<owner>/<repo>#N`, or the Issue's URL,
        // each form capturing its repository (none for `#N`) and its number.
        let reference =
            r"(?:([\w.-]+/[\w.-]+))?#(\d+)|https://github\.com/([\w.-]+/[\w.-]+)/issues/(\d+)";
        // What a statement that the delta is documentation or comments only
        // says of it: `only` paired with those words, before or after them.
        let kind = r"(?:comments?|markdown|documentation|rustdoc|doc comments?)";
        Ok(Patterns {
            issue_ref: Regex::new(reference)?,
            // A closing keyword directly before a reference, with at most a
            // colon and whitespace between (§ Commit and PR cross-references).
            closing_ref: Regex::new(&format!(
                r"(?i)\b(close[sd]?|fix(?:e[sd])?|resolve[sd]?)\s*:?\s*(?:{reference})"
            ))?,
            // `Refs` takes the `#N` form only: the Issues it names are looked
            // up in this repository, and a reference into another repository
            // names an Issue these checks cannot read. One keyword may name a
            // list (`Refs #12, #34`, `Refs #12 and #34`): every `#N` joined to
            // the one before it on the same line by a comma, `and`, or spaces.
            // Anything else ends the list.
            refs_ref: Regex::new(
                r"(?i)\brefs\s*:?\s*#\d+(?:(?:[ \t]*,[ \t]*(?:and[ \t]+)?|[ \t]+(?:and[ \t]+)?)#\d+)*",
            )?,
            refs_number: Regex::new(r"#(\d+)")?,
            attribution: Regex::new(
                r"(?i)claude\.ai/|claude-session|co-authored-by:\s*claude|generated with \[?claude",
            )?,
            planning_label: Regex::new(r"(?i)\b(step|phase|tier|stage|round)\s+\d+\b")?,
            subject_form: Regex::new(r"^[^\s:][^:]*: \S")?,
            hex: Regex::new(r"\b[0-9a-f]{7,40}\b")?,
            // What a body quotes of `cargo xtask compare-images`
            // (docs/conventions.md § PR-body checklist discipline): its
            // verdict line and its report's path, each naming the base
            // commit before the head, over line breaks when wrapped.
            compare_images: Regex::new(
                r"compare-images:\s+(?:IDENTICAL|DIFFERENT\s+\(\d+\))\s+base\s+[0-9a-f]+\s+head\s+[0-9a-f]+|compare-images/report-[0-9a-f]+-[0-9a-f]+\.txt",
            )?,
            // `comment-only`, `documentation and comments only`, `Markdown
            // only`, `only in comments`, `only a rustdoc comment`.
            delta_statement: Regex::new(&format!(
                r"(?i)\b{kind}(?:[- ]+(?:and|or)[- ]+{kind})?[- ]only\b|\bonly\s+(?:in\s+|an?\s+|the\s+)?{kind}\b"
            ))?,
            // A `not` among the three words before a statement turns it
            // around: `the delta is not comment-only`.
            negation: Regex::new(r"(?i)(?:\bnot|n't)\W+(?:\w+\W+){0,2}$")?,
            // A template placeholder, `<…>`, which may span lines.
            placeholder: Regex::new(r"<[^<>]*>")?,
            release_notes: Regex::new(r"^docs/releases/v\d+\.\d+\.\d+\.md$")?,
        })
    }
}

// ── Commits ───────────────────────────────────────────────────────────────────

/// One commit of the checked range.
#[derive(Clone, Debug, Default)]
pub struct Commit
{
    pub sha: String,
    pub subject: String,
    pub body: String,
    /// More than one parent. A merge commit is exempt from the Title rules.
    pub merge: bool,
    /// The commit object carries a signature (a `gpgsig` header). Whether the
    /// signature verifies is the branch protection rule's to decide; a clone
    /// without the signer's key cannot.
    pub signed: bool,
}

/// An Issue a text closes or references: the repository the reference names
/// (`None` for `#N`), the Issue's number, and the 1-based line of the
/// reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssueRef
{
    pub repo: Option<String>,
    pub issue: u64,
    pub line: usize,
}

impl IssueRef
{
    /// The reference as `#N` or `<owner>/<repo>#N`.
    pub fn label(&self) -> String
    {
        match &self.repo
        {
            Some(repo) => format!("{repo}#{}", self.issue),
            None => format!("#{}", self.issue),
        }
    }
}

/// The references `pattern` finds in `text`. `forms` gives, for each form of
/// reference the pattern holds, the capture group of its repository (if the
/// form has one) and that of its number.
fn refs_in(pattern: &Regex, text: &str, forms: &[(Option<usize>, usize)]) -> Vec<IssueRef>
{
    let mut out = Vec::new();
    for found in pattern.captures_iter(text)
    {
        let Some((repo, number)) = forms.iter().find_map(|(repo, number)| {
            let number = found.get(*number)?.as_str().parse::<u64>().ok()?;
            let repo = repo
                .and_then(|group| found.get(group))
                .map(|m| m.as_str().to_owned());
            Some((repo, number))
        })
        else
        {
            continue;
        };
        let Some(whole) = found.get(0)
        else
        {
            continue;
        };
        out.push(IssueRef {
            repo,
            issue: number,
            line: line_at(text, whole.start()),
        });
    }
    out
}

/// The 1-based line of `text` that byte offset `at` stands on.
fn line_at(text: &str, at: usize) -> usize
{
    text.get(..at)
        .unwrap_or("")
        .matches('\n')
        .count()
        .saturating_add(1)
}

/// Every closing reference in `text`: the Issues GitHub closes when the text
/// reaches the default branch.
pub fn closing_refs(pat: &Patterns, text: &str) -> Vec<IssueRef>
{
    refs_in(&pat.closing_ref, text, &[(Some(2), 3), (Some(4), 5)])
}

/// Every Issue a `Refs` keyword names in `text`: `Refs #N`, and each `#N` of
/// a list after one keyword (`Refs #N, #M`), each with the line it is on.
pub fn refs_refs(pat: &Patterns, text: &str) -> Vec<IssueRef>
{
    let mut out = Vec::new();
    for list in pat.refs_ref.find_iter(text)
    {
        for found in pat.refs_number.captures_iter(list.as_str())
        {
            let (Some(whole), Some(issue)) = (
                found.get(0),
                found.get(1).and_then(|n| n.as_str().parse::<u64>().ok()),
            )
            else
            {
                continue;
            };
            out.push(IssueRef {
                repo: None,
                issue,
                line: line_at(text, list.start().saturating_add(whole.start())),
            });
        }
    }
    out
}

/// `line` without what may open it before its text: quote markers (`>`),
/// list markers (`-`, `*`, `+`, or digits and `.` or `)`), and a task box
/// (`[ ]`, `[x]`), so that `- [x] Fixes #N` reads as the closing line it is.
fn unmarked(line: &str) -> &str
{
    let mut rest = line.trim_start();
    loop
    {
        let numbered = rest
            .strip_prefix(|c: char| c.is_ascii_digit())
            .map(|r| r.trim_start_matches(|c: char| c.is_ascii_digit()))
            .and_then(|r| r.strip_prefix(". ").or_else(|| r.strip_prefix(") ")));
        let inner = [">", "- ", "* ", "+ ", "[ ] ", "[x] ", "[X] "]
            .iter()
            .find_map(|marker| rest.strip_prefix(marker))
            .or(numbered);
        match inner
        {
            Some(inner) => rest = inner.trim_start(),
            None => return rest,
        }
    }
}

/// The closing references of `text` that stand inside prose: on a line that
/// holds anything besides closing references and the punctuation joining
/// them. GitHub closes the Issue for these exactly as for a `Fixes #N` line,
/// which is how a sentence about another PR closes an Issue by accident.
pub fn prose_closing_refs(pat: &Patterns, text: &str) -> Vec<IssueRef>
{
    let lines: Vec<&str> = text.lines().collect();
    closing_refs(pat, text)
        .into_iter()
        .filter(|found| {
            let line = found
                .line
                .checked_sub(1)
                .and_then(|index| lines.get(index))
                .copied()
                .unwrap_or("");
            let rest = pat.closing_ref.replace_all(unmarked(line), "");
            rest.split(|c: char| c.is_whitespace() || matches!(c, ',' | '.' | ';'))
                .any(|word| !word.is_empty() && word != "and")
        })
        .collect()
}

fn short(sha: &str) -> &str
{
    sha.get(..8).unwrap_or(sha)
}

/// A body line over the wrap column that wrapping could shorten: it has a
/// space to break at and is not an indented block (a command, a quotation of
/// output).
fn overlong_body_line(line: &str) -> bool
{
    line.chars().count() > BODY_COLUMNS
        && !line.starts_with("    ")
        && !line.starts_with('\t')
        && line.trim().contains(' ')
}

/// The Title rules of § Commit Messages, which a merge commit is exempt from.
fn check_subject(pat: &Patterns, at: &str, subject: &str) -> Vec<Diag>
{
    let mut out = Vec::new();
    if !pat.subject_form.is_match(subject)
    {
        out.push(Diag::error(
            "commit-subject-form",
            at,
            "the subject is not `<scope>: <summary>`",
        ));
    }
    let width = subject.chars().count();
    if width > SUBJECT_COLUMNS
    {
        out.push(Diag::warning(
            "commit-subject-columns",
            at,
            format!("the subject is {width} columns; the limit is {SUBJECT_COLUMNS}"),
        ));
    }
    if let Some(found) = pat.issue_ref.find(subject)
    {
        out.push(Diag::error(
            "commit-subject-ref",
            at,
            format!(
                "the subject carries the Issue reference `{}`; references go in the body",
                found.as_str()
            ),
        ));
    }
    if let Some(found) = pat.planning_label.find(subject)
    {
        out.push(Diag::warning(
            "commit-planning-label",
            at,
            format!(
                "`{}` reads as a planning label; keep it only if it names a step a document \
                 defines permanently",
                found.as_str()
            ),
        ));
    }
    out
}

/// Check one commit against § Commit Messages, § Commit and PR
/// cross-references, and the signed-commit requirement.
pub fn check_commit(pat: &Patterns, commit: &Commit) -> Vec<Diag>
{
    let at = format!("{} ({})", short(&commit.sha), commit.subject);
    let mut out = if commit.merge
    {
        Vec::new()
    }
    else
    {
        check_subject(pat, &at, &commit.subject)
    };
    if let Some(line) = commit.body.lines().find(|l| overlong_body_line(l))
    {
        out.push(Diag::warning(
            "commit-body-columns",
            &at,
            format!(
                "a body line is {} columns; wrap at about {BODY_COLUMNS}",
                line.chars().count()
            ),
        ));
    }
    out.extend(check_message(pat, &at, commit));
    if !commit.signed
    {
        out.push(Diag::error(
            "commit-unsigned",
            &at,
            "the commit is not signed",
        ));
    }
    out
}

/// The rules on the whole message, subject and body together: closing
/// keywords and attribution.
fn check_message(pat: &Patterns, at: &str, commit: &Commit) -> Vec<Diag>
{
    let message = format!("{}\n\n{}", commit.subject, commit.body);
    let mut out = Vec::new();
    for found in closing_refs(pat, &message)
    {
        out.push(Diag::error(
            "commit-closing-keyword",
            at,
            format!(
                "the message closes {}; a closing keyword goes in the PR description only, \
                 since a commit's cannot be withdrawn",
                found.label()
            ),
        ));
    }
    if pat.attribution.is_match(&message)
    {
        out.push(Diag::error(
            "commit-attribution",
            at,
            "the message carries a tool attribution line or a session link",
        ));
    }
    out
}

/// Parse the output of `git log` in the format `LOG_FORMAT`. `signed` is
/// left false; `commits_in` fills it from each commit object.
pub fn parse_log(log: &str) -> Vec<Commit>
{
    log.split('\x1e')
        .filter_map(|record| {
            let mut fields = record.trim_start_matches('\n').split('\x1f');
            let sha = fields.next()?.trim().to_owned();
            if sha.is_empty()
            {
                return None;
            }
            let parents = fields.next()?;
            let subject = fields.next()?.to_owned();
            let body = fields.next().unwrap_or("").trim_end().to_owned();
            Some(Commit {
                sha,
                subject,
                body,
                merge: parents.split_whitespace().count() > 1,
                signed: false,
            })
        })
        .collect()
}

/// Whether the raw commit object `object` (`git cat-file commit`) carries a
/// signature: a `gpgsig` header before the blank line that ends the headers.
/// Both `OpenPGP` and SSH signatures are stored under that header.
pub fn has_signature(object: &str) -> bool
{
    object
        .lines()
        .take_while(|line| !line.is_empty())
        .any(|line| line.starts_with("gpgsig"))
}

/// Fields separated by U+001F, records by U+001E.
const LOG_FORMAT: &str = "--format=%H%x1f%P%x1f%s%x1f%b%x1e";

fn git(root: &Path, args: &[&str]) -> Result<String>
{
    run_cmd_capture(Command::new("git").args(args).current_dir(root))
}

fn git_ok(root: &Path, args: &[&str]) -> bool
{
    Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .is_ok_and(|out| out.status.success())
}

fn commits_in(root: &Path, base: &str, head: &str) -> Result<Vec<Commit>>
{
    let range = format!("{base}..{head}");
    let log = git(root, &["log", LOG_FORMAT, &range])
        .with_context(|| format!("cannot read the commits of {range}; run `git fetch origin`"))?;
    let mut commits = parse_log(&log);
    for commit in &mut commits
    {
        commit.signed = has_signature(&git(root, &["cat-file", "commit", &commit.sha])?);
    }
    Ok(commits)
}

fn check_commits(pat: &Patterns, commits: &[Commit]) -> Vec<Diag>
{
    commits.iter().flat_map(|c| check_commit(pat, c)).collect()
}

/// Entry point for `cargo xtask commit-check`.
pub fn run_commit_check(ctx: &BuildContext, args: &CommitCheckArgs) -> Result<()>
{
    step(&format!(
        "Checking the commits of {}..{}",
        args.base, args.head
    ));
    let pat = Patterns::new()?;
    let commits = commits_in(&ctx.root, &args.base, &args.head)?;
    report(
        "commit-check",
        &check_commits(&pat, &commits),
        Strictness::from_flag(args.strict),
    )
}

// ── Tool output ───────────────────────────────────────────────────────────────

/// A line of tool output that a body carries: what a command prints on
/// stderr for its user, which an author did not write and which reaches a
/// body when a read merges stderr into the text written back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolOutput
{
    /// An advice line: `hint:` at column 0, the prefix `gh` and `git` print
    /// their advice under.
    Hint,
    /// A `gh event listen` command on its own line, as the hint block `gh`
    /// prints after reading a pull request suggests it.
    EventListen,
    /// A line of a hint block: an indented, non-blank line after a `hint:`
    /// line, a `gh event listen` line, or another line of its block, as `gh`
    /// indents the lines of its advice under the `hint:` line.
    HintBlock,
    /// A cargo status line: one of [`CARGO_STATUS_VERBS`], indented so that
    /// it ends at column [`CARGO_STATUS_COLUMN`], then a space
    /// (`    Finished `, `     Running `).
    CargoStatus,
}

/// The column at which cargo's status lines end their verb.
const CARGO_STATUS_COLUMN: usize = 12;

/// The verbs cargo's status lines open with, of those a build, a run, or a
/// test prints.
const CARGO_STATUS_VERBS: &[&str] = &[
    "Adding",
    "Blocking",
    "Building",
    "Checking",
    "Compiling",
    "Documenting",
    "Downloaded",
    "Downloading",
    "Finished",
    "Fresh",
    "Installing",
    "Locking",
    "Removing",
    "Running",
    "Updating",
    "Waiting",
];

impl ToolOutput
{
    /// What the line is, for a diagnostic.
    pub fn describe(self) -> &'static str
    {
        match self
        {
            ToolOutput::Hint => "a `hint:` advice line, as `gh` and `git` print on stderr",
            ToolOutput::EventListen =>
            {
                "the `gh event listen` command of the hint block `gh` prints on stderr"
            }
            ToolOutput::HintBlock =>
            {
                "a line of the advice block a `hint:` line opens, as `gh` prints on stderr"
            }
            ToolOutput::CargoStatus => "a cargo status line, as cargo prints on stderr",
        }
    }

    /// The kind of tool output `line` is, if it is one.
    fn of(line: &str) -> Option<ToolOutput>
    {
        if line.starts_with("hint:")
        {
            return Some(ToolOutput::Hint);
        }
        let text = line.trim_start();
        if text
            .strip_prefix("gh event listen")
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
        {
            return Some(ToolOutput::EventListen);
        }
        let indent = line.len().saturating_sub(text.len());
        let (word, _) = text.split_once(' ')?;
        let spaces = line
            .get(..indent)
            .is_some_and(|s| s.bytes().all(|b| b == b' '));
        (spaces
            && CARGO_STATUS_VERBS.contains(&word)
            && indent.saturating_add(word.len()) == CARGO_STATUS_COLUMN)
            .then_some(ToolOutput::CargoStatus)
    }
}

/// The lines of `text` that are tool output, each with its one-based number
/// and its kind. A `hint:` line or a `gh event listen` line counts with its
/// block: every indented, non-blank line after it up to a blank line or a
/// line at column 0, so that the diagnostics name every line of the advice
/// at once, and the block's lines stay named while either line remains. A
/// line inside a fenced code block is not counted: a body may quote tool
/// output there. An indented code block is read as prose, since the lines of
/// `gh`'s hint block are indented as one.
pub fn tool_output_lines(text: &str) -> Vec<(usize, ToolOutput)>
{
    let mut in_block = false;
    let mut out = Vec::new();
    for (index, line, prose) in marked_lines(text)
    {
        let continues = in_block && prose && line.starts_with(char::is_whitespace);
        let kind = if prose { ToolOutput::of(line) } else { None };
        let kind = match kind
        {
            Some(kind) => Some(kind),
            None if continues && !line.trim().is_empty() => Some(ToolOutput::HintBlock),
            None => None,
        };
        in_block = matches!(kind, Some(ToolOutput::Hint | ToolOutput::EventListen))
            || (continues && kind.is_some());
        if let Some(kind) = kind
        {
            out.push((index.saturating_add(1), kind));
        }
    }
    out
}

// ── PR body ───────────────────────────────────────────────────────────────────

/// The lines of the section `heading` opens (a `## ` line), up to the next
/// `## ` heading. `None` when the body has no such heading.
pub fn section<'a>(body: &'a str, heading: &str) -> Option<Vec<&'a str>>
{
    let mut lines = body.lines().skip_while(|l| l.trim() != heading);
    lines.next()?;
    Some(lines.take_while(|l| !l.starts_with("## ")).collect())
}

/// The words of the `## Validation` section that could be the validated
/// head: every hexadecimal word of commit-hash length, in order. A run id or
/// a count can be one too, so the caller takes the first that names a commit.
/// The words of a quoted `compare-images` verdict line or report path are
/// not offered: they name the base commit before the head the command ran
/// at, and the body states the validated head on its own. Nor are those of the
/// runs report (`runs_report`), which names the commit of each run.
pub fn validated_head_candidates(pat: &Patterns, body: &str) -> Vec<String>
{
    let body = runs_report::without_block(body);
    let text = section(&body, "## Validation")
        .unwrap_or_default()
        .join("\n");
    let text = pat.compare_images.replace_all(&text, " ");
    pat.hex
        .find_iter(&text)
        .map(|found| found.as_str().to_owned())
        .collect()
}

/// Check the PR body's own text: unticked boxes, attribution, tool output,
/// and that the `## Validation` section could name a validated head.
pub fn check_body(pat: &Patterns, body: &str) -> Vec<Diag>
{
    let mut out = Vec::new();
    for (index, line) in body.lines().enumerate()
    {
        if task_item(line) == Some(TaskItem::Open)
        {
            out.push(Diag::error(
                "pr-unticked-box",
                format!("body:{}", index.saturating_add(1)),
                format!(
                    "`{}` is unticked; tick it or remove it with a one-line rationale",
                    line.trim()
                ),
            ));
        }
    }
    if pat.attribution.is_match(body)
    {
        out.push(Diag::error(
            "pr-attribution",
            "body",
            "the body carries a tool attribution line or a session link",
        ));
    }
    for (line, kind) in tool_output_lines(body)
    {
        out.push(Diag::error(
            "pr-tool-output",
            format!("body:{line}"),
            format!(
                "this line is {}, which no author wrote; remove the tool output, or quote it in \
                 a fenced code block",
                kind.describe()
            ),
        ));
    }
    out.extend(check_body_closing(pat, body));
    out.extend(check_refs_unread(pat, body));
    if section(body, "## Validation").is_none()
    {
        out.push(Diag::error(
            "pr-validation",
            "body",
            "the body has no `## Validation` section",
        ));
    }
    else if validated_head_candidates(pat, body).is_empty()
    {
        out.push(Diag::error(
            "pr-validation",
            "body",
            "the `## Validation` section names no validated head",
        ));
    }
    out
}

/// The `Refs` lines of a PR body that hold an Issue number `refs_refs` does
/// not read, so that a list is never read in part without a message.
fn check_refs_unread(pat: &Patterns, body: &str) -> Vec<Diag>
{
    let read = refs_refs(pat, body);
    let mut out = Vec::new();
    for (index, line) in body.lines().enumerate()
    {
        let number = index.saturating_add(1);
        // Only a line that holds a `Refs` list: the word alone (a rule name
        // such as `pr-refs-rolling`, a `refs/heads/` path, `Refs` in prose)
        // starts none, and its numbers are prose.
        let Some(list) = pat.refs_ref.find(line)
        else
        {
            continue;
        };
        // A `#N` of this repository after the list's start that the list did
        // not take: the list ended before it, at text between the numbers. A
        // number before the list is prose, which no list could hold.
        let unread: Vec<String> = pat
            .issue_ref
            .captures_iter(line)
            .filter(|found| found.get(0).is_some_and(|all| all.start() >= list.start()))
            .filter(|found| found.get(1).is_none() && found.get(3).is_none())
            .filter_map(|found| found.get(2)?.as_str().parse::<u64>().ok())
            .filter(|issue| !read.iter().any(|r| r.line == number && r.issue == *issue))
            .map(|issue| format!("#{issue}"))
            .collect();
        if !unread.is_empty()
        {
            out.push(Diag::warning(
                "pr-refs-unread",
                format!("body:{number}"),
                format!(
                    "{} on this `Refs` line is not read as a referenced Issue: a `Refs` list \
                     ends at anything but a comma, `and`, or spaces; give it its own `Refs`, \
                     or reword the line",
                    unread.join(", ")
                ),
            ));
        }
    }
    out
}

/// The closing references of a PR body that contradict its own `Refs`, or
/// that stand inside a sentence.
fn check_body_closing(pat: &Patterns, body: &str) -> Vec<Diag>
{
    let mut out = Vec::new();
    let referenced: Vec<u64> = refs_refs(pat, body).iter().map(|r| r.issue).collect();
    // `Refs` names this repository's Issues only; a closing reference that
    // names a repository is not compared, since the body cannot say whether
    // that repository is this one.
    for found in closing_refs(pat, body)
    {
        if found.repo.is_none() && referenced.contains(&found.issue)
        {
            out.push(Diag::warning(
                "pr-closes-and-refs",
                format!("body:{}", found.line),
                format!(
                    "the body closes #{} here and also references it with `Refs`; confirm the \
                     PR means to close it",
                    found.issue
                ),
            ));
        }
    }
    for found in prose_closing_refs(pat, body)
    {
        out.push(Diag::warning(
            "pr-closing-in-prose",
            format!("body:{}", found.line),
            format!(
                "this sentence closes {0} when the PR merges; put `Fixes {0}` on its own line \
                 if that is meant, or reword it",
                found.label()
            ),
        ));
    }
    out
}

/// The comment marker of a file type, by extension. `None` for a type whose
/// comment syntax these checks do not know.
fn comment_marker(path: &str) -> Option<&'static str>
{
    match path.rsplit('.').next()
    {
        Some("rs") => Some("//"),
        Some("toml" | "yml" | "yaml" | "sh") => Some("#"),
        _ => None,
    }
}

/// A line of a unified diff outside any hunk: a file header names the path,
/// and a binary or mode line is a change with no hunk to show it, which goes
/// to `out` without its path.
fn read_header<'a>(line: &'a str, path: &mut &'a str, out: &mut Vec<String>)
{
    if let Some(rest) = line.strip_prefix("diff --git ")
    {
        // `a/<path> b/<path>`: a binary or mode-only change has no
        // `---`/`+++` header to name the file.
        *path = rest.rsplit_once(" b/").map_or(rest, |(_, new)| new);
    }
    else if let Some(rest) = line.strip_prefix("--- a/")
    {
        *path = rest;
    }
    else if let Some(rest) = line.strip_prefix("+++ b/")
    {
        *path = rest;
    }
    else if line.starts_with("Binary files ") || line.starts_with("GIT binary patch")
    {
        out.push("binary change".to_owned());
    }
    else if [
        "old mode ",
        "new mode ",
        "new file mode ",
        "deleted file mode ",
    ]
    .iter()
    .any(|header| line.starts_with(header))
    {
        // An added or deleted file states its mode on its own header line,
        // so a mode change to a file the PR adds shows only there;
        // `diff_changes` keeps that line out of `code` (see `FILE_MODE`).
        out.push(line.to_owned());
    }
}

/// The header lines that state the mode of an added or a deleted file. They
/// are not code of their own: adding or deleting a file is judged by its
/// lines (docs/testing.md § Coverage tiers), so a file of comments alone
/// stays comment-only.
const FILE_MODE: &[&str] = &["new file mode ", "deleted file mode "];

/// One change of a unified diff: its file, and either the changed line with
/// its sign (`+` or `-`) or a header line (a binary change, a mode change, or
/// the mode header of an added or a deleted file). `code` is set for every
/// change except a comment or blank line and the mode header of an added or a
/// deleted file (`FILE_MODE`); such a file is judged by its lines.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Change
{
    pub path: String,
    pub line: String,
    pub code: bool,
}

/// Every change of a unified diff, in order. A binary change, a mode change,
/// and any non-blank line of a file type whose comment syntax is unknown count
/// as code (a blank line never does); so does a non-blank line of a Markdown
/// file, which the callers exclude or judge
/// themselves. The diff must be made with `--no-renames`, so a rename shows
/// its lines.
pub fn diff_changes(diff: &str) -> Vec<Change>
{
    let mut out = Vec::new();
    let mut path = "";
    // The file's `index <old>..<new>` line: a binary change carries it, so
    // two binary changes to different contents differ.
    let mut index = "";
    // File headers (`---`, `+++`) appear between a `diff --git` line and the
    // file's first hunk. Inside a hunk the same prefixes are changed lines.
    let mut in_hunk = false;
    for line in diff.lines()
    {
        if line.starts_with("diff --git ")
        {
            in_hunk = false;
            index = "";
        }
        if line.starts_with("@@")
        {
            in_hunk = true;
            continue;
        }
        if !in_hunk
        {
            if line.starts_with("index ")
            {
                index = line;
            }
            let mut headers = Vec::new();
            read_header(line, &mut path, &mut headers);
            out.extend(headers.into_iter().map(|what| Change {
                path: path.to_owned(),
                line: if what == "binary change" && !index.is_empty()
                {
                    format!("{what} ({index})")
                }
                else
                {
                    what.clone()
                },
                code: !FILE_MODE.iter().any(|header| what.starts_with(header)),
            }));
            continue;
        }
        // `\ No newline at end of file` belongs to the line before it: a
        // change to the final newline alone changes no line's text.
        if line.starts_with('\\')
        {
            if let Some(last) = out.last_mut().filter(|c| c.path == path)
            {
                last.line.push_str(" (no newline at end of file)");
            }
            continue;
        }
        let Some(text) = line.strip_prefix('+').or_else(|| line.strip_prefix('-'))
        else
        {
            continue;
        };
        // The line keeps its whitespace, so an indentation change is a
        // change; only the comment test reads it trimmed.
        let trimmed = text.trim();
        let comment =
            trimmed.is_empty() || comment_marker(path).is_some_and(|m| trimmed.starts_with(m));
        out.push(Change {
            path: path.to_owned(),
            line: line.to_owned(),
            code: !comment,
        });
    }
    out
}

/// The changes of a unified diff that are not comment lines, as
/// `<path>: <what>`; empty when the diff alters only comments and blank
/// lines. A binary change, a mode change, and any non-blank line of a file
/// type whose comment syntax is unknown count as changes. The diff must be
/// made with `--no-renames`, so a rename shows its lines.
pub fn non_comment_changes(diff: &str) -> Vec<String>
{
    diff_changes(diff)
        .into_iter()
        .filter(|change| change.code)
        .map(|change| {
            // A header change is stated whole; a line drops its sign and
            // its surrounding whitespace.
            let what = change
                .line
                .strip_prefix(['+', '-'])
                .map_or(change.line.as_str(), str::trim)
                .to_owned();
            format!("{}: {what}", change.path)
        })
        .collect()
}

/// The changed paths (`names`, one per line) that a tracked source embeds
/// with `include_str!` or `include_bytes!` (`embedded`, the files the
/// tracked sources embed, `crate::embeds`): build input, not comment or
/// Markdown (docs/testing.md § Coverage tiers).
pub fn embedded_paths(names: &str, embedded: &[String]) -> Vec<String>
{
    names
        .lines()
        .filter(|name| !name.is_empty() && embedded.iter().any(|e| e == name))
        .map(str::to_owned)
        .collect()
}

/// Where the validated head a body states stands relative to the PR head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidatedHead
{
    /// The `## Validation` section holds no hash-like word outside a quoted
    /// `compare-images` verdict line or report path.
    Unstated,
    /// None of its hash-like words names a commit in the clone.
    Unknown,
    /// It is the PR head.
    Head,
    /// It is a commit of the branch: an ancestor of the PR head that the base
    /// branch does not hold.
    Earlier(String),
    /// It is a commit, but not on the branch.
    OffBranch(String),
}

/// Decide which word of `candidates` is the validated head and where it
/// stands: the first that `is_commit` accepts, which skips a run id or a
/// count of hash length; then whether it is `head`, or `on_branch`.
pub fn classify_validated_head(
    candidates: &[String],
    head: &str,
    is_commit: impl Fn(&str) -> bool,
    on_branch: impl Fn(&str) -> bool,
) -> ValidatedHead
{
    if candidates.is_empty()
    {
        return ValidatedHead::Unstated;
    }
    let Some(validated) = candidates.iter().find(|word| is_commit(word))
    else
    {
        return ValidatedHead::Unknown;
    };
    if head.starts_with(validated.as_str())
    {
        ValidatedHead::Head
    }
    else if on_branch(validated)
    {
        ValidatedHead::Earlier(validated.clone())
    }
    else
    {
        ValidatedHead::OffBranch(validated.clone())
    }
}

/// What the PR's branch changed between an earlier head and the PR head, what
/// its syncs brought in aside.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Delta
{
    /// The changes outside comments and Markdown, as `<path>: <what>`.
    pub changes: Vec<String>,
    /// The changed files a build embeds.
    pub embedded: Vec<String>,
    /// The files of `changes`, `embedded` and `conflicts`.
    pub files: BTreeSet<String>,
    /// The PR's own commits lie between the two heads, comments and Markdown
    /// included, so the body must say the delta is documentation or comments
    /// only.
    pub moved: bool,
    /// A sync, a merge of the base branch, lies between the two heads.
    pub synced: bool,
    /// The syncs that resolved a conflict in code, each with its files.
    pub conflicts: Vec<String>,
}

impl Delta
{
    /// Whether nothing but syncs without a conflict in code lies between the
    /// two heads.
    fn syncs_only(&self) -> bool
    {
        !self.moved
            && self.changes.is_empty()
            && self.embedded.is_empty()
            && self.conflicts.is_empty()
    }
}

/// Whether the `## Validation` section says that something is documentation
/// or comments only: a line pairs `only` with comments, Markdown, or
/// documentation (`comment-only`, `Markdown only`, `only in comments`), not
/// after a `not` within three words, and outside a template placeholder
/// (`<…>`). A sentence that names those words without `only`, such as the
/// statement that the PR's changes outside Markdown are inert, is not one.
/// Whether the statement is about the delta stays with the auditor. The runs
/// report's text is none of the body's statements.
pub fn states_documentation_only(pat: &Patterns, body: &str) -> bool
{
    let body = runs_report::without_block(body);
    let Some(lines) = section(&body, "## Validation")
    else
    {
        return false;
    };
    let text = lines.join("\n");
    let text = pat.placeholder.replace_all(&text, "");
    text.lines().any(|line| {
        pat.delta_statement.find_iter(line).any(|found| {
            line.get(..found.start())
                .is_some_and(|before| !pat.negation.is_match(before))
        })
    })
}

/// The findings about the delta from an earlier validated head to the PR
/// head: when the PR's own commits moved it, the body must say the delta is
/// documentation or comments only; `changes` and `embedded` must both be
/// empty; and no sync between the two heads may have resolved a conflict in
/// code, which owes the validation set again.
pub fn delta_diags(pat: &Patterns, body: &str, validated: &str, delta: &Delta) -> Vec<Diag>
{
    let at = format!("validated head {validated}");
    let mut out = Vec::new();
    if delta.moved && !states_documentation_only(pat, body)
    {
        out.push(Diag::error(
            "pr-validated-head",
            &at,
            "it is not the PR head, and the body does not say the delta since it is \
             documentation or comments only",
        ));
    }
    for change in &delta.changes
    {
        out.push(Diag::error(
            "pr-validated-head",
            &at,
            format!("the PR's own delta to its head is not comment-only: {change}"),
        ));
    }
    for path in &delta.embedded
    {
        out.push(Diag::error(
            "pr-validated-head",
            &at,
            format!("the PR's own delta to its head changes {path}, which a build embeds"),
        ));
    }
    for sync in &delta.conflicts
    {
        out.push(Diag::error(
            "pr-validated-sync",
            &at,
            format!(
                "a later sync resolved a conflict in code, {sync}; run the validation set again \
                 at the synced head"
            ),
        ));
    }
    out
}

/// The pathspec that excludes Markdown, matching `*.md` in any letter case
/// as `is_markdown` does.
const NOT_MARKDOWN: &str = ":(exclude,icase)*.md";

/// Whether `path` is a Markdown file, by its extension in any letter case.
fn is_markdown(path: &str) -> bool
{
    Path::new(path)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
}

/// `git diff -U0` between `from` and `to` with the options the checks read
/// it under: `--no-ext-diff` and `--no-textconv` keep a configured diff tool
/// from replacing the patch text; `--no-renames` makes a rename show its
/// lines; `--full-index` puts each blob's full hash on the `index` line,
/// which tells two binary changes apart; the `a/` and `b/` prefixes are those
/// the paths are read behind, whatever the host's `diff.noprefix` or
/// `diff.mnemonicPrefix`.
fn diff_u0(root: &Path, from: &str, to: &str, paths: &[&str]) -> Result<String>
{
    let mut args = vec![
        "diff",
        "-U0",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        "--full-index",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        from,
        to,
        "--",
    ];
    args.extend_from_slice(paths);
    git(root, &args)
}

/// Add to `delta` what changed between the trees `from` and `to` outside the
/// files `except`: the non-comment changes, Markdown aside, and the files a
/// build embeds.
fn add_changes(
    root: &Path,
    (from, to): (&str, &str),
    except: &[String],
    embedded: &[String],
    delta: &mut Delta,
) -> Result<()>
{
    let except: Vec<String> = except
        .iter()
        .map(|path| format!(":(exclude,literal){path}"))
        .collect();
    let mut paths = vec!["."];
    paths.extend(except.iter().map(String::as_str));
    let mut args = vec!["diff", "--name-only", "--no-renames", from, to, "--"];
    args.extend_from_slice(&paths);
    let names = git(root, &args)?;
    paths.push(NOT_MARKDOWN);
    let diff = diff_u0(root, from, to, &paths)?;
    delta.changes.extend(non_comment_changes(&diff));
    let code = diff_changes(&diff).into_iter().filter(|c| c.code);
    delta.files.extend(code.map(|change| change.path));
    let embedded = embedded_paths(&names, embedded);
    delta.files.extend(embedded.iter().cloned());
    delta.embedded.extend(embedded);
    Ok(())
}

/// Add to `delta` what the sync `merge`, of `theirs` into `ours`, did beyond
/// git's own merge of the two: the conflicts it resolved in code, and the
/// changes the merge commit itself makes to other files, which are the PR's
/// own. A conflict is in code when it is in any file but Markdown that no build
/// embeds; the resolution of one in such Markdown is the sync's.
fn add_sync(
    root: &Path,
    (ours, theirs, merge): (&str, &str, &str),
    embedded: &[String],
    delta: &mut Delta,
) -> Result<()>
{
    delta.synced = true;
    let trial = trial_merge(root, ours, theirs)?;
    let names = git(
        root,
        &["diff", "--name-only", "--no-renames", &trial.tree, merge],
    )?;
    delta.moved |= names
        .lines()
        .any(|path| !path.is_empty() && !trial.conflicts.iter().any(|c| c == path));
    let in_code: Vec<String> = trial
        .conflicts
        .into_iter()
        .filter(|path| !is_markdown(path) || embedded.contains(path))
        .collect();
    add_changes(root, (&trial.tree, merge), &in_code, embedded, delta)?;
    if !in_code.is_empty()
    {
        delta
            .conflicts
            .push(format!("{} ({})", short(merge), named_files(&in_code)));
        delta.files.extend(in_code);
    }
    Ok(())
}

/// What the PR's branch did from `from` to `head`, read along the branch's own
/// line (first parents): each run of its own commits by its net diff, and each
/// sync, a merge of a commit `base` holds, by `add_sync`, so that what a sync
/// brings in is not counted as the PR's. `None` when `from` is not on that
/// line.
fn read_own_line(root: &Path, base: &str, from: &str, head: &str) -> Result<Option<Delta>>
{
    let commit_of = |rev: &str| {
        git(root, &["rev-parse", &format!("{rev}^{{commit}}")]).map(|c| c.trim().to_owned())
    };
    let (from, head) = (commit_of(from)?, commit_of(head)?);
    let mut delta = Delta::default();
    if from == head
    {
        return Ok(Some(delta));
    }
    let line = git(
        root,
        &[
            "rev-list",
            "--first-parent",
            "--reverse",
            "--parents",
            &format!("{from}..{head}"),
        ],
    )?;
    let embedded = embedded_at(root, &head)?;
    // The end of the last sync, or `from`: where the run of own commits starts.
    let mut start = from.clone();
    let mut last = from;
    for entry in line.lines()
    {
        let mut words = entry.split_whitespace();
        let (Some(commit), Some(first)) = (words.next(), words.next())
        else
        {
            return Ok(None);
        };
        if first != last
        {
            return Ok(None);
        }
        let merged: Vec<&str> = words.collect();
        if let [theirs] = merged[..]
            && git_ok(root, &["merge-base", "--is-ancestor", theirs, base])
        {
            if start != first
            {
                delta.moved = true;
                add_changes(root, (&start, first), &[], &embedded, &mut delta)?;
            }
            add_sync(root, (first, theirs, commit), &embedded, &mut delta)?;
            commit.clone_into(&mut start);
        }
        commit.clone_into(&mut last);
    }
    if last != head
    {
        return Ok(None);
    }
    if start != last
    {
        delta.moved = true;
        add_changes(root, (&start, &last), &[], &embedded, &mut delta)?;
    }
    Ok(Some(delta))
}

/// Check that the validated head covers the PR head: it is the head, or it is
/// on the branch and the PR's change since it is documentation or comments
/// only, which the body must say (§ PR-body checklist discipline). A merge of
/// the base branch between the two leaves it standing unless the merge
/// resolved a conflict in code (§ Syncing with `master`).
fn check_validated_head(
    pat: &Patterns,
    root: &Path,
    body: &str,
    base: &str,
    head: &str,
) -> Result<Vec<Diag>>
{
    let is_commit = |word: &str| git_ok(root, &["cat-file", "-e", &format!("{word}^{{commit}}")]);
    // A commit of the branch: the head holds it and the base branch does
    // not. After a merge of the base branch the merge base is the merged
    // tip, which an earlier branch commit does not descend from.
    let on_branch = |word: &str| {
        git_ok(root, &["merge-base", "--is-ancestor", word, head])
            && !git_ok(root, &["merge-base", "--is-ancestor", word, base])
    };
    let candidates = validated_head_candidates(pat, body);
    Ok(
        match classify_validated_head(&candidates, head, is_commit, on_branch)
        {
            // `check_body` reports a section that states no head.
            ValidatedHead::Unstated | ValidatedHead::Head => Vec::new(),
            ValidatedHead::Unknown => vec![Diag::error(
                "pr-validated-head",
                "body",
                "no hash in the `## Validation` section names a commit in this clone",
            )],
            ValidatedHead::OffBranch(validated) => vec![Diag::error(
                "pr-validated-head",
                format!("validated head {validated}"),
                format!(
                    "it is neither the PR head {} nor a commit of the branch (an ancestor of \
                     the head that the base branch does not hold)",
                    short(head)
                ),
            )],
            ValidatedHead::Earlier(validated) =>
            {
                match read_own_line(root, base, &validated, head)?
                {
                    Some(delta) => delta_diags(pat, body, &validated, &delta),
                    None => vec![Diag::error(
                        "pr-validated-head",
                        format!("validated head {validated}"),
                        "it is not on the branch's own line, the first parents of the PR head",
                    )],
                }
            }
        },
    )
}

// ── Local runs ────────────────────────────────────────────────────────────────

/// Check that the body carries the runs report as the records give it now
/// (docs/conventions.md § PR-body checklist discipline), and name each listed
/// run that did not pass.
fn check_runs_report(report: &Report, body: &str) -> Vec<Diag>
{
    let refresh = "fetch the body into a file, run `cargo xtask runs-report --head <PR head> \
                   --body-file <file>`, and write it back with `gh pr edit`";
    let mut out = Vec::new();
    match runs_report::block_of(body)
    {
        None => out.push(Diag::error(
            "pr-runs-report",
            "body",
            format!("the body holds no one block of the recorded local runs; {refresh}"),
        )),
        Some(block) if block != report.block() => out.push(Diag::error(
            "pr-runs-report",
            "body",
            format!(
                "the runs report is not what the records give now: it was edited, or a run was \
                 recorded since; {refresh}"
            ),
        )),
        Some(_) =>
        {}
    }
    out.extend(report.standing_failures().into_iter().map(|record| {
        Diag::warning(
            "pr-runs-failed",
            record.command.as_str(),
            format!(
                "its run at {} ended {}, and no other run's outcome stands for it; confirm it \
                 blocks nothing the change owes",
                short(record.at.commit().unwrap_or_default()),
                record.outcome
            ),
        )
    }));
    out
}

/// The commits `runs` of `kind` count at, each once, the newest first.
fn commits_of(runs: &[Record], kind: Kind) -> Vec<&str>
{
    let mut commits: Vec<&str> = runs
        .iter()
        .filter(|record| record.kind == kind)
        .filter_map(|record| record.at.commit())
        .collect();
    commits.dedup();
    commits
}

/// Each harness of `owed`, the local proof runs the change owes, with no
/// passing run of `runs` that proved the harness as the head has it
/// (docs/conventions.md § PR-body checklist discipline). `changed_since`
/// gives the harnesses that differ between a commit and the head.
///
/// # Errors
/// As `changed_since`.
fn check_proof_runs(
    owed: &[proof_runs::Owed],
    runs: &[Record],
    changed_since: impl Fn(&str) -> Result<Vec<proof_runs::Owed>>,
) -> Result<Vec<Diag>>
{
    let same =
        |a: &proof_runs::Owed, b: &proof_runs::Owed| (&a.package, &a.path) == (&b.package, &b.path);
    let mut left: Vec<&proof_runs::Owed> = owed.iter().collect();
    for commit in commits_of(runs, Kind::Proof)
    {
        if left.is_empty()
        {
            break;
        }
        let changed = changed_since(commit)?;
        left.retain(|proof| {
            // Kani names a harness by its path in the crate; the selection
            // knows it from its source's module on. Harnesses that share the
            // selection's path are told apart by how many were proved.
            let proved: BTreeSet<&str> = runs
                .iter()
                .filter(|record| record.kind == Kind::Proof && record.at.commit() == Some(commit))
                .flat_map(|record| &record.parts)
                .filter(|part| part.outcome == PASS)
                .filter_map(|part| part.name.split_once(' '))
                .filter(|(package, _)| *package == proof.package)
                .map(|(_, path)| path)
                .filter(|path| {
                    path.strip_suffix(proof.path.as_str())
                        .is_some_and(|before| before.is_empty() || before.ends_with("::"))
                })
                .collect();
            proved.len() < proof.sharing || changed.iter().any(|other| same(other, proof))
        });
    }
    Ok(left
        .into_iter()
        .map(|proof| {
            Diag::error(
                "pr-proof-runs",
                format!("{} {}", proof.package, proof.path),
                format!(
                    "the change owes a local run of this harness ({}), and no recorded run at a \
                     commit of the branch that holds it as the head does passed it; run `{}` and \
                     refresh the runs report",
                    proof.why,
                    proof.command()
                ),
            )
        })
        .collect())
}

/// Each target of `owed`, the fuzz targets the change owes a local run of with
/// why, that no run of `runs` at the default count passed at a commit after
/// which the branch's own change reaches it no more (docs/testing.md
/// § Coverage tiers). `reached_since` gives the targets that change from a
/// commit to the head reaches. A target whose run failed is a warning once the
/// body's prose names an Issue beside it: the failure can be one the change
/// did not make, which the audit confirms.
///
/// # Errors
/// As `reached_since`.
fn check_fuzz_runs(
    pat: &Patterns,
    owed: &[(String, String)],
    runs: &[Record],
    body: &str,
    reached_since: impl Fn(&str) -> Result<Vec<String>>,
) -> Result<Vec<Diag>>
{
    let commits = commits_of(runs, Kind::Fuzz);
    let mut reached: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    if !owed.is_empty()
    {
        for commit in commits
        {
            reached.insert(commit, reached_since(commit)?);
        }
    }
    let prose = runs_report::without_block(body);
    let prose = section(&prose, "## Validation").unwrap_or_default();
    let mut out = Vec::new();
    for (target, why) in owed
    {
        // The target's runs at a count the rule accepts, where it is as the
        // head has it.
        let outcomes: Vec<&str> = runs
            .iter()
            .filter(|record| record.kind == Kind::Fuzz)
            .filter(|record| {
                record
                    .at
                    .commit()
                    .and_then(|commit| reached.get(commit))
                    .is_some_and(|reached| !reached.contains(target))
            })
            .flat_map(|record| &record.parts)
            .filter(|part| part.name == *target)
            .filter(|part| part.count.is_some_and(|count| count >= fuzz::DEFAULT_RUNS))
            .map(|part| part.outcome.as_str())
            .collect();
        if outcomes.contains(&PASS)
        {
            continue;
        }
        let excused = !outcomes.is_empty()
            && prose
                .iter()
                .any(|line| proof_runs::names(line, target) && pat.issue_ref.is_match(line));
        out.push(if excused
        {
            Diag::warning(
                "pr-fuzz-runs",
                target.as_str(),
                "its run failed, and the body names an Issue for it; confirm the failure is that \
                 Issue's and not the change's",
            )
        }
        else
        {
            Diag::error(
                "pr-fuzz-runs",
                target.as_str(),
                format!(
                    "the change owes a local run of this fuzz target ({why}), and no recorded run \
                     of {} executions at a commit that covers the head passed it; run `cargo \
                     xtask fuzz {target}` and refresh the runs report",
                    fuzz::DEFAULT_RUNS
                ),
            )
        });
    }
    Ok(out)
}

/// The checkout of `root`'s repository whose `HEAD` is `head`, `root` itself
/// first: the fuzz selection reads the workspace of a working tree.
fn checkout_at(root: &Path, head: &str) -> Option<PathBuf>
{
    if git(root, &["rev-parse", "HEAD"]).is_ok_and(|at| at.trim() == head)
    {
        return Some(root.to_path_buf());
    }
    let listed = git(root, &["worktree", "list", "--porcelain"]).ok()?;
    let mut path = None;
    for line in listed.lines()
    {
        if let Some(tree) = line.strip_prefix("worktree ")
        {
            path = Some(PathBuf::from(tree));
        }
        else if line.strip_prefix("HEAD ") == Some(head)
        {
            return path.filter(|path| path.is_dir());
        }
    }
    None
}

/// The fuzz runs the change from `merge_base` to `head` owes that `runs` does
/// not hold ([`check_fuzz_runs`]).
///
/// # Errors
/// When git or the workspace cannot be read.
fn fuzz_diags(
    pat: &Patterns,
    root: &Path,
    (base, merge_base, head): (&str, &str, &str),
    runs: &[Record],
    body: &str,
) -> Result<Vec<Diag>>
{
    let mut change = Delta::default();
    let embedded = embedded_at(root, head)?;
    add_changes(root, (merge_base, head), &[], &embedded, &mut change)?;
    if change.files.is_empty()
    {
        return Ok(Vec::new());
    }
    let Some(checkout) = checkout_at(root, head)
    else
    {
        return Ok(vec![Diag::error(
            "pr-fuzz-runs",
            short(head),
            "no worktree has the PR's head checked out, which the fuzz selection reads, so the \
             fuzz runs the change owes cannot be checked; check it out in one",
        )]);
    };
    let selector = FuzzSelector::load(&checkout)?;
    let owed = selector.owed(&Vec::from_iter(change.files))?;
    check_fuzz_runs(pat, &owed, runs, body, |commit| {
        // A commit off the branch's own line covers nothing.
        let files = match read_own_line(root, base, commit, head)?
        {
            Some(delta) => Vec::from_iter(delta.files),
            None => return Ok(owed.iter().map(|(target, _)| target.clone()).collect()),
        };
        let reached = selector.owed(&files)?;
        Ok(reached.into_iter().map(|(target, _)| target).collect())
    })
}

// ── Issues and milestones ─────────────────────────────────────────────────────

/// What the checks read of an Issue.
#[derive(Clone, Debug, Default)]
pub struct Issue
{
    pub number: u64,
    pub title: String,
    pub body: String,
    pub milestone: Option<String>,
    /// GitHub reports the Issue closed.
    pub closed: bool,
}

/// Whether `title` is a rolling follow-up Issue's (docs/conventions.md
/// § Follow-up Issues).
pub fn is_rolling(title: &str) -> bool
{
    title.trim_end().ends_with(ROLLING_TITLE_SUFFIX)
}

fn version_of(title: &str) -> Option<(u64, u64, u64)>
{
    let mut parts = title.trim().trim_start_matches('v').split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    parts.next().is_none().then_some((major, minor, patch))
}

/// The current milestone: the lowest-versioned open one (§ Milestones).
pub fn current_milestone(open_titles: &[String]) -> Option<String>
{
    open_titles
        .iter()
        .filter_map(|title| version_of(title).map(|version| (version, title)))
        .min()
        .map(|(_, title)| title.clone())
}

/// Check an Issue the PR closes: not a rolling follow-up Issue, every
/// acceptance box ticked, and the current milestone.
pub fn check_closed_issue(issue: &Issue, current: Option<&str>) -> Vec<Diag>
{
    let at = format!("#{}", issue.number);
    let mut out = Vec::new();
    if is_rolling(&issue.title)
    {
        out.push(Diag::error(
            "pr-closes-rolling",
            &at,
            "a rolling follow-up Issue is referenced with `Refs` and never closed by a PR",
        ));
    }
    let open = section(&issue.body, "## Acceptance").map_or(0, |lines| {
        lines
            .iter()
            .filter(|l| task_item(l) == Some(TaskItem::Open))
            .count()
    });
    if open > 0
    {
        out.push(Diag::error(
            "issue-acceptance",
            &at,
            format!(
                "the PR closes it and {open} acceptance box(es) are unticked on the Issue; tick \
                 each with its evidence, or drop it with a rationale"
            ),
        ));
    }
    if let Some(want) = current
        && issue.milestone.as_deref() != Some(want)
    {
        out.push(Diag::error(
            "issue-milestone",
            &at,
            format!(
                "the PR closes it under milestone {}; the current milestone is {want}",
                issue.milestone.as_deref().unwrap_or("none")
            ),
        ));
    }
    out
}

/// Check a rolling follow-up Issue the PR references with `Refs`: it is the
/// rolling Issue of its scope in the current milestone, open and carrying
/// that milestone. A rolling Issue belongs to one milestone and closes with
/// its release (docs/conventions.md § Follow-up Issues), so one of an
/// earlier milestone, which carries the same title, is not the one to name.
/// Empty for any other Issue, and for the milestone part when no versioned
/// milestone is open.
pub fn check_rolling_issue(issue: &Issue, current: Option<&str>) -> Vec<Diag>
{
    if !is_rolling(&issue.title)
    {
        return Vec::new();
    }
    let at = format!("#{}", issue.number);
    let held = issue.milestone.as_deref().unwrap_or("none");
    let mut out = Vec::new();
    if issue.closed
    {
        out.push(Diag::error(
            "pr-refs-rolling",
            &at,
            format!(
                "the rolling follow-up Issue is closed (milestone {held}); name the open rolling \
                 Issue of its scope in the current milestone, which holds its carried items"
            ),
        ));
    }
    else if let Some(want) = current
        && issue.milestone.as_deref() != Some(want)
    {
        out.push(Diag::error(
            "pr-refs-rolling",
            &at,
            format!(
                "the rolling follow-up Issue carries milestone {held}; the rolling Issue of a \
                 scope is the one of the current milestone, {want}"
            ),
        ));
    }
    out
}

/// Check an Issue the PR closes or references: every item carrying this PR's
/// `(fixed by PR #N)` marker is ticked.
pub fn check_referenced_issue(issue: &Issue, pr: u64) -> Vec<Diag>
{
    let marker = format!("(fixed by PR #{pr})");
    issue
        .body
        .lines()
        .filter(|line| line.contains(&marker) && task_item(line) == Some(TaskItem::Open))
        .map(|line| {
            Diag::error(
                "issue-marker-unticked",
                format!("#{}", issue.number),
                format!(
                    "an item carries `{marker}` and is unticked: {}",
                    line.trim()
                ),
            )
        })
        .collect()
}

/// Check the body of an Issue the PR closes or references: it carries no
/// tool output.
pub fn check_issue_body(issue: &Issue) -> Vec<Diag>
{
    tool_output_lines(&issue.body)
        .into_iter()
        .map(|(line, kind)| {
            Diag::error(
                "issue-tool-output",
                format!("#{}", issue.number),
                format!(
                    "line {line} of the body is {}, which no author wrote; remove it with \
                     `cargo xtask issue-edit`",
                    kind.describe()
                ),
            )
        })
        .collect()
}

fn issue_from(value: &Value) -> Issue
{
    Issue {
        number: value.get("number").and_then(Value::as_u64).unwrap_or(0),
        title: value
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        body: value
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        milestone: value
            .get("milestone")
            .and_then(|m| m.get("title"))
            .and_then(Value::as_str)
            .map(str::to_owned),
        closed: value.get("state").and_then(Value::as_str) == Some("CLOSED"),
    }
}

fn sorted_issues(refs: impl Iterator<Item = IssueRef>) -> Vec<u64>
{
    let mut issues: Vec<u64> = refs.map(|r| r.issue).collect();
    issues.sort_unstable();
    issues.dedup();
    issues
}

/// Split references into the Issues of this repository, `this_repo`
/// (`<owner>/<repo>`, in any letter case, as GitHub compares it), sorted, and
/// the references into another repository, whose Issues the checks cannot
/// read, as their labels. A `#N` is this repository's; with `this_repo`
/// unknown, a qualified reference counts as another repository's.
pub fn split_by_repository(refs: Vec<IssueRef>, this_repo: Option<&str>)
-> (Vec<u64>, Vec<String>)
{
    let (here, elsewhere): (Vec<IssueRef>, Vec<IssueRef>) = refs.into_iter().partition(|r| {
        r.repo
            .as_deref()
            .is_none_or(|repo| this_repo.is_some_and(|this| repo.eq_ignore_ascii_case(this)))
    });
    let mut elsewhere: Vec<String> = elsewhere.iter().map(IssueRef::label).collect();
    elsewhere.sort();
    elsewhere.dedup();
    (sorted_issues(here.into_iter()), elsewhere)
}

/// This repository as `<owner>/<repo>`, as `gh` resolves it from the clone.
fn this_repository(root: &Path) -> Result<String>
{
    Ok(gh::run(
        root,
        &[
            "repo",
            "view",
            "--json",
            "nameWithOwner",
            "--jq",
            ".nameWithOwner",
        ],
    )?
    .trim()
    .to_owned())
}

/// Check the Issues the PR closes, by its body or by a commit message, and
/// the ones its body references with `Refs`, the bodies of both included.
fn check_issues(
    pat: &Patterns,
    root: &Path,
    pr: u64,
    body: &str,
    commits: &[Commit],
) -> Result<Vec<Diag>>
{
    let commit_refs = commits
        .iter()
        .flat_map(|commit| closing_refs(pat, &format!("{}\n\n{}", commit.subject, commit.body)));
    let closing: Vec<IssueRef> = closing_refs(pat, body)
        .into_iter()
        .chain(commit_refs)
        .collect();
    // `gh` is asked for this repository's name only when a reference names
    // a repository.
    let this_repo = if closing.iter().any(|r| r.repo.is_some())
    {
        Some(this_repository(root)?)
    }
    else
    {
        None
    };
    let (closed, elsewhere) = split_by_repository(closing, this_repo.as_deref());
    let referenced = sorted_issues(refs_refs(pat, body).into_iter());
    println!(
        "    closes: {}; references: {}",
        list(&closed),
        list(&referenced)
    );
    if !elsewhere.is_empty()
    {
        println!(
            "    closes in another repository, not checked here: {}",
            elsewhere.join(", ")
        );
    }

    let closed_issues = closed
        .iter()
        .map(|number| Ok(issue_from(&gh::issue(root, *number)?)))
        .collect::<Result<Vec<Issue>>>()?;
    let referenced_issues = referenced
        .iter()
        .filter(|n| !closed.contains(n))
        .map(|number| Ok(issue_from(&gh::issue(root, *number)?)))
        .collect::<Result<Vec<Issue>>>()?;
    // The milestones are read only when an Issue needs the current one: one
    // the PR closes, or a rolling Issue it references.
    let current = if closed_issues.is_empty()
        && !referenced_issues
            .iter()
            .any(|issue| is_rolling(&issue.title))
    {
        None
    }
    else
    {
        current_milestone(&gh::open_milestones(root)?)
    };
    let mut out = Vec::new();
    for issue in &closed_issues
    {
        out.extend(check_closed_issue(issue, current.as_deref()));
        out.extend(check_referenced_issue(issue, pr));
        out.extend(check_issue_body(issue));
    }
    for issue in &referenced_issues
    {
        out.extend(check_rolling_issue(issue, current.as_deref()));
        out.extend(check_referenced_issue(issue, pr));
        out.extend(check_issue_body(issue));
    }
    Ok(out)
}

fn list(issues: &[u64]) -> String
{
    if issues.is_empty()
    {
        return "none".to_owned();
    }
    issues
        .iter()
        .map(|n| format!("#{n}"))
        .collect::<Vec<_>>()
        .join(", ")
}

// ── Gate ──────────────────────────────────────────────────────────────────────

/// Check the PR's merge state and its check rollup, as `gh pr view --json
/// mergeStateStatus,statusCheckRollup` returns them; a check of
/// `UNGATED_WORKFLOW_NAME` is not judged.
pub fn check_merge_state(pr: &Value) -> Vec<Diag>
{
    let mut out = Vec::new();
    let state = pr["mergeStateStatus"].as_str().unwrap_or("UNKNOWN");
    if state != "CLEAN"
    {
        out.push(Diag::error(
            "gate-merge-state",
            "pull request",
            format!("the merge state is {state}, not CLEAN"),
        ));
    }
    let checks = pr["statusCheckRollup"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    if checks.is_empty()
    {
        out.push(Diag::error(
            "gate-checks",
            "pull request",
            "no check has reported",
        ));
    }
    for check in checks
        .iter()
        .filter(|check| check["workflowName"].as_str() != Some(UNGATED_WORKFLOW_NAME))
    {
        let name = check["name"]
            .as_str()
            .or_else(|| check["context"].as_str())
            .unwrap_or("check");
        // A check run carries `status` and `conclusion`; a status context
        // carries `state`.
        let result = check["conclusion"]
            .as_str()
            .filter(|c| !c.is_empty())
            .or_else(|| check["state"].as_str())
            .or_else(|| check["status"].as_str())
            .unwrap_or("PENDING");
        if !matches!(result, "SUCCESS" | "NEUTRAL" | "SKIPPED")
        {
            out.push(Diag::error(
                "gate-checks",
                name,
                format!("the check is {result}"),
            ));
        }
    }
    out
}

/// Rule of the warning that names the release PR, which a caller reads to
/// know that the merge needs the maintainer's approval.
pub const RELEASE_APPROVAL_RULE: &str = "gate-release-approval";

/// The release notes files among `added`, the paths a PR adds: a PR that
/// adds `docs/releases/v<X>.<Y>.<Z>.md` is the release PR of
/// docs/conventions.md § Release Production, step 5.
fn added_release_notes<'a>(pat: &Patterns, added: &'a str) -> Vec<&'a str>
{
    added
        .lines()
        .filter(|path| pat.release_notes.is_match(path))
        .collect()
}

/// The warning for a release PR: its merge needs the maintainer's approval
/// (docs/conventions.md § Release Production, step 6), which no script can
/// read.
fn check_release_approval(pat: &Patterns, added: &str) -> Vec<Diag>
{
    added_release_notes(pat, added)
        .into_iter()
        .map(|path| {
            Diag::warning(
                RELEASE_APPROVAL_RULE,
                path,
                "the PR adds a release's notes, so it is the release PR: its merge needs the \
                 maintainer's approval",
            )
        })
        .collect()
}

/// The workflow whose runs on pushes to the base branch are that branch's
/// own CI (docs/conventions.md § CI Gating).
const BASE_WORKFLOW: &str = "build-test.yml";

/// The name of `BASE_WORKFLOW`, as a run's `workflowName` gives it. The
/// gate reads only runs of that name: `kani-fuzz.yml` runs on the same
/// pushes to the base branch and gates nothing (docs/conventions.md § CI
/// Gating), so its run, pending or failed, is not the base branch's CI.
const BASE_WORKFLOW_NAME: &str = "build-test";

/// The name of the workflow that proves and fuzzes on the base branch, as a
/// check's `workflowName` gives it. A check of it is not one of the pull
/// request's checks, whatever commit it ran on.
const UNGATED_WORKFLOW_NAME: &str = "kani-fuzz";

/// The job of `BASE_WORKFLOW` that finds a run's base and the cells it owes
/// (`cargo xtask cells`).
const SELECT_JOB: &str = "select";

/// How many of the shared files a gate error names.
const SHARED_FILES_NAMED: usize = 5;

/// How the PR head stands to the base branch's tip (docs/conventions.md
/// § Syncing with `master`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MasterCase
{
    /// The tip is an ancestor of the head.
    Contained,
    /// The tip is not, and the files the base branch changed since the one
    /// merge base share none with the PR's own change from it: `behind`
    /// commits the head lacks, which change `files` files.
    Disjoint
    {
        behind: usize, files: usize
    },
    /// The tip is not, the files the base branch changed since the one merge
    /// base share with the PR's own change only Markdown files no build
    /// embeds (`shared`), and a trial merge of the two is clean: `behind`
    /// commits the head lacks, which change `files` files.
    MarkdownOverlap
    {
        behind: usize,
        files: usize,
        shared: Vec<String>,
    },
    /// The base branch changed these files of the PR's own change since the
    /// merge base, and they hold a file other than Markdown or one a build
    /// embeds: only those are named.
    Overlap(Vec<String>),
    /// The base branch changed only these Markdown files of the PR's own
    /// change, and a trial merge of the two conflicts.
    MarkdownConflict(Vec<String>),
    /// The base branch changed only Markdown files no build embeds of the
    /// PR's own change (`shared`), but changed one of them before its
    /// previous release tag `tag`, so the composition check, which reads
    /// the merges since that tag, would not read the two edits together.
    MarkdownBeforeRelease
    {
        tag: String, shared: Vec<String>
    },
    /// The head and the tip have this many merge bases (a criss-cross
    /// history), so no one diff is the PR's own change.
    MergeBases(usize),
}

impl MasterCase
{
    /// The line the gate prints for the case.
    pub fn describe(&self, base: &str) -> String
    {
        match self
        {
            MasterCase::Contained => format!("contains {base}"),
            MasterCase::Disjoint { behind, files } => format!(
                "disjoint: the head lacks {behind} commit(s) of {base}, whose {files} changed \
                 file(s) are none of the PR's"
            ),
            MasterCase::MarkdownOverlap {
                behind,
                files,
                shared,
            } => format!(
                "markdown overlap: the head lacks {behind} commit(s) of {base}, whose {files} \
                 changed file(s) share only {} Markdown file(s) with the PR's ({}), and a trial \
                 merge is clean",
                shared.len(),
                named_files(shared)
            ),
            MasterCase::Overlap(shared) => format!(
                "overlap: {base} changed {} of the PR's files other than Markdown no build \
                 embeds since the merge base ({})",
                shared.len(),
                named_files(shared)
            ),
            MasterCase::MarkdownConflict(shared) => format!(
                "markdown conflict: {base} changed {} Markdown file(s) of the PR's since the \
                 merge base ({}), and a trial merge conflicts",
                shared.len(),
                named_files(shared)
            ),
            MasterCase::MarkdownBeforeRelease { tag, shared } => format!(
                "markdown before {tag}: {base} changed {} Markdown file(s) of the PR's ({}) \
                 before its release tag {tag}, which the composition check does not read",
                shared.len(),
                named_files(shared)
            ),
            MasterCase::MergeBases(n) => format!("{n} merge bases with {base}"),
        }
    }
}

/// The first `SHARED_FILES_NAMED` of `shared`, joined, with `...` when there
/// are more.
fn named_files(shared: &[String]) -> String
{
    let mut named = shared
        .iter()
        .take(SHARED_FILES_NAMED)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    if shared.len() > SHARED_FILES_NAMED
    {
        named.push_str(", ...");
    }
    named
}

/// A merge of two commits as `git merge-tree --write-tree` makes it, which
/// touches neither the work tree nor the index.
struct TrialMerge
{
    /// The merged tree; a conflicted file holds its conflict markers.
    tree: String,
    /// The files git could not merge.
    conflicts: Vec<String>,
    clean: bool,
}

/// Merge `theirs` into `ours`: `git merge-tree` exits 0 for a clean merge and
/// 1 for a conflict, and prints the tree, then each conflicted file.
fn trial_merge(root: &Path, ours: &str, theirs: &str) -> Result<TrialMerge>
{
    let output = Command::new("git")
        .args([
            "merge-tree",
            "--write-tree",
            "--name-only",
            "--no-messages",
            ours,
            theirs,
        ])
        .current_dir(root)
        .output()
        .context("failed to launch git merge-tree")?;
    let clean = match output.status.code()
    {
        Some(0) => true,
        Some(1) => false,
        _ => bail!(
            "git merge-tree failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ),
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let mut lines = text.lines().filter(|l| !l.is_empty()).map(str::to_owned);
    Ok(TrialMerge {
        tree: lines.next().context("git merge-tree printed no tree")?,
        conflicts: lines.collect(),
        clean,
    })
}

/// The base branch's previous release tag (the newest `v<version>` tag
/// `base` contains) when a commit between `merge_base` and it changed one of
/// `files`: the change the composition check after a merge does not read.
/// `None` when no such commit exists, or no release tag does, since the
/// composition check then reads every merge.
fn edited_before_release(
    root: &Path,
    base: &str,
    merge_base: &str,
    files: &[String],
) -> Result<Option<String>>
{
    let tags = git(
        root,
        &[
            "tag",
            "--merged",
            base,
            "--list",
            "v[0-9]*",
            "--sort=-v:refname",
        ],
    )?;
    let Some(tag) = tags.lines().find(|l| !l.is_empty())
    else
    {
        return Ok(None);
    };
    let range = format!("{merge_base}..{tag}");
    let mut args = vec!["rev-list", "--count", range.as_str(), "--"];
    args.extend(files.iter().map(String::as_str));
    let count = git(root, &args)?;
    Ok((count.trim() != "0").then(|| tag.to_owned()))
}

/// The paths listed in both `ours` and `theirs`, each a `git diff
/// --name-only` output, sorted.
pub fn shared_files(ours: &str, theirs: &str) -> Vec<String>
{
    let theirs: std::collections::BTreeSet<&str> =
        theirs.lines().filter(|l| !l.is_empty()).collect();
    let mut shared: Vec<String> = ours
        .lines()
        .filter(|l| theirs.contains(l))
        .map(str::to_owned)
        .collect();
    shared.sort();
    shared.dedup();
    shared
}

/// Read how `head` stands to `base`. The two sides are the net changes
/// from the merge base, `git diff --name-only --no-renames`, so a rename
/// names its old and its new path: the files a merge of the two would
/// combine. A shared file holds the merge back unless it is Markdown that no
/// build embeds at either side (docs/conventions.md § Syncing with
/// `master`) and the base branch changed it only since its previous release
/// tag, which the composition check after the merge reads from; when every
/// shared file is such Markdown, a trial merge decides.
fn master_case(root: &Path, base: &str, head: &str) -> Result<MasterCase>
{
    if git_ok(root, &["merge-base", "--is-ancestor", base, head])
    {
        return Ok(MasterCase::Contained);
    }
    let bases = git(root, &["merge-base", "--all", base, head])?;
    let bases: Vec<&str> = bases.lines().filter(|l| !l.is_empty()).collect();
    let [merge_base] = bases[..]
    else
    {
        return Ok(MasterCase::MergeBases(bases.len()));
    };
    let names = |to: &str| {
        git(
            root,
            &["diff", "--name-only", "--no-renames", merge_base, to],
        )
    };
    let (theirs, ours) = (names(base)?, names(head)?);
    let shared = shared_files(&ours, &theirs);
    if !shared.is_empty()
    {
        let mut embedded = embedded_at(root, base)?;
        embedded.extend(embedded_at(root, head)?);
        let blocking: Vec<String> = shared
            .iter()
            .filter(|path| !is_markdown(path) || embedded.contains(path))
            .cloned()
            .collect();
        if !blocking.is_empty()
        {
            return Ok(MasterCase::Overlap(blocking));
        }
        if let Some(tag) = edited_before_release(root, base, merge_base, &shared)?
        {
            return Ok(MasterCase::MarkdownBeforeRelease { tag, shared });
        }
        if !trial_merge(root, base, head)?.clean
        {
            return Ok(MasterCase::MarkdownConflict(shared));
        }
    }
    let behind = git(root, &["rev-list", "--count", &format!("{head}..{base}")])?;
    let behind = behind.trim().parse().unwrap_or(0);
    let files = theirs.lines().filter(|l| !l.is_empty()).count();
    Ok(
        if shared.is_empty()
        {
            MasterCase::Disjoint { behind, files }
        }
        else
        {
            MasterCase::MarkdownOverlap {
                behind,
                files,
                shared,
            }
        },
    )
}

/// The base branch's CI state at its tip: that of the `BASE_WORKFLOW` run on
/// the push of the tip commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BaseCi
{
    /// The tip's run succeeded.
    Green,
    /// The tip's run has not finished.
    Pending,
    /// The tip's run failed: its conclusion, and when it concluded.
    Red
    {
        conclusion: String, at: String
    },
    /// The tip's run ended without a verdict (cancelled, skipped): its
    /// conclusion, and when it ended.
    Unproven
    {
        conclusion: String, at: String
    },
    /// The commit has no run on a push yet: GitHub starts one late at times.
    NoRun,
    /// Its runs could not be read: why.
    Unknown(String),
}

impl BaseCi
{
    /// The state as the gate's `batch:` line names it.
    pub fn state(&self) -> String
    {
        match self
        {
            BaseCi::Green => "success".to_owned(),
            BaseCi::Pending => "pending".to_owned(),
            BaseCi::Unproven { conclusion, .. } if conclusion.is_empty() => "no verdict".to_owned(),
            BaseCi::Red { conclusion, .. } | BaseCi::Unproven { conclusion, .. } =>
            {
                conclusion.clone()
            }
            BaseCi::NoRun => "no run".to_owned(),
            BaseCi::Unknown(_) => "unread".to_owned(),
        }
    }

    /// Whether the run has finished without succeeding: red, or without a
    /// verdict.
    fn failed(&self) -> bool
    {
        matches!(self, BaseCi::Red { .. } | BaseCi::Unproven { .. })
    }
}

/// The runs of `runs` (`gh run list`'s, newest first) whose `workflowName`
/// is `BASE_WORKFLOW_NAME`: a run of another workflow on the same commit,
/// `kani-fuzz.yml`'s among them, is not the base branch's CI, and a run that
/// names no workflow is not read as one.
fn own_runs(runs: &Value) -> Vec<&Value>
{
    runs.as_array()
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter(|run| run["workflowName"].as_str() == Some(BASE_WORKFLOW_NAME))
        .collect()
}

/// The CI state of a commit from the runs `gh run list --commit <commit>
/// --json status,conclusion,updatedAt,attempt,workflowName` returns for it,
/// newest first, of `BASE_WORKFLOW_NAME` alone ([`own_runs`]): the newest
/// decides, so a re-run that succeeded turns a red commit green.
///
/// A re-run in progress (`attempt` above 1) keeps the verdict of the attempt
/// before it, `earlier` (that attempt as `gh api
/// repos/{owner}/{repo}/actions/runs/<id>/attempts/<n>` gives it), until it
/// concludes: a run that ended red or without a verdict stays so while it
/// re-runs, so that the red-tip rule, not the pending-tip one, judges a head
/// meanwhile. Only a re-run of a run that succeeded is pending, and one whose
/// earlier attempt could not be read is unread.
pub fn base_ci(runs: &Value, earlier: Option<&Value>) -> BaseCi
{
    let Some(run) = own_runs(runs).first().copied()
    else
    {
        return BaseCi::NoRun;
    };
    if run["status"].as_str() != Some("completed")
    {
        if run["attempt"].as_u64().unwrap_or(1) <= 1
        {
            return BaseCi::Pending;
        }
        let Some(earlier) = earlier.filter(|e| e["status"].as_str() == Some("completed"))
        else
        {
            return BaseCi::Unknown(
                "the attempt before the re-run in progress could not be read".to_owned(),
            );
        };
        return match concluded(
            earlier["conclusion"].as_str(),
            earlier["updated_at"].as_str(),
        )
        {
            BaseCi::Green => BaseCi::Pending,
            kept @ (BaseCi::Pending
            | BaseCi::Red { .. }
            | BaseCi::Unproven { .. }
            | BaseCi::NoRun
            | BaseCi::Unknown(_)) => kept,
        };
    }
    concluded(run["conclusion"].as_str(), run["updatedAt"].as_str())
}

/// The state of a run that concluded `conclusion` at `at`.
fn concluded(conclusion: Option<&str>, at: Option<&str>) -> BaseCi
{
    let at = at.unwrap_or("").to_owned();
    match conclusion.unwrap_or("")
    {
        "success" => BaseCi::Green,
        conclusion @ ("cancelled" | "skipped" | "") => BaseCi::Unproven {
            conclusion: conclusion.to_owned(),
            at,
        },
        other => BaseCi::Red {
            conclusion: other.to_owned(),
            at,
        },
    }
}

/// The most merges a batch holds (docs/conventions.md § CI Gating): a pull
/// request joins a batch only while it holds fewer.
pub const BATCH_CAP: usize = 4;

/// A first-parent commit of the base branch above the newest one whose own
/// run succeeded, and that run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchMerge
{
    pub commit: String,
    pub subject: String,
    /// The database id of its newest `BASE_WORKFLOW` run on a push, when it
    /// has one.
    pub run: Option<u64>,
    pub ci: BaseCi,
}

/// The batch at the base branch's tip: the first-parent merges since the
/// newest commit whose own run succeeded (docs/conventions.md § CI Gating),
/// which that commit's successors' runs prove together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Batch
{
    /// The merges from the tip back, newest first: up to the newest commit
    /// whose run succeeded, or to `BATCH_CAP` of them, or to the first whose
    /// runs could not be read, whichever comes first.
    pub merges: Vec<BatchMerge>,
    /// The newest commit whose run succeeded, when the walk reached it.
    pub green: Option<String>,
}

impl Batch
{
    /// A batch whose walk could not start: the tip's runs or the history
    /// could not be read.
    pub fn unread(tip: &str, why: String) -> Batch
    {
        Batch {
            merges: vec![BatchMerge {
                commit: tip.to_owned(),
                subject: String::new(),
                run: None,
                ci: BaseCi::Unknown(why),
            }],
            green: None,
        }
    }

    /// The tip's own run state; `Green` for an empty batch.
    pub fn tip(&self) -> &BaseCi
    {
        self.merges.first().map_or(&BaseCi::Green, |m| &m.ci)
    }

    /// The line the gate prints for the batch: which case held, then each
    /// merge with its run's state.
    pub fn describe(&self, base: &str) -> String
    {
        let list = self
            .merges
            .iter()
            .map(|m| {
                format!(
                    "{} {} ({})",
                    short(&m.commit),
                    pr_of(&m.subject),
                    m.ci.state()
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        let n = self.merges.len();
        let since = self.green.as_deref().map_or_else(
            || "with no green run among them".to_owned(),
            |g| format!("since {}, whose run succeeded", short(g)),
        );
        if n == 0
        {
            return format!("closed: the run of {base}'s tip succeeded");
        }
        let case = if self.merges.iter().any(|m| m.ci.failed())
        {
            "red"
        }
        else if self
            .merges
            .iter()
            .any(|m| matches!(m.ci, BaseCi::Unknown(_)))
        {
            "unread"
        }
        else if self.green.is_none()
        {
            "full"
        }
        else
        {
            "open"
        };
        format!("{case}: {n} of at most {BATCH_CAP} merge(s) {since}: {list}")
    }
}

/// The pull request a merge's subject names (`#N` of GitHub's `Merge pull
/// request #N from ...`), or the subject itself.
fn pr_of(subject: &str) -> &str
{
    subject
        .strip_prefix("Merge pull request ")
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or(subject)
}

/// Walk the base branch's first-parent `commits` (commit and subject, newest
/// first) back to the newest one whose own run succeeded, reading each run
/// with `read`; at most `BATCH_CAP` are read, since a batch that holds that
/// many admits no merge whatever lies below it, and the walk stops at a run
/// that could not be read.
pub fn walk_batch(
    commits: &[(String, String)],
    mut read: impl FnMut(&str) -> (BaseCi, Option<u64>),
) -> Batch
{
    let mut merges = Vec::new();
    for (commit, subject) in commits.iter().take(BATCH_CAP)
    {
        let (ci, run) = read(commit);
        if ci == BaseCi::Green
        {
            return Batch {
                merges,
                green: Some(commit.clone()),
            };
        }
        let unread = matches!(ci, BaseCi::Unknown(_));
        merges.push(BatchMerge {
            commit: commit.clone(),
            subject: subject.clone(),
            run,
            ci,
        });
        if unread
        {
            break;
        }
    }
    Batch {
        merges,
        green: None,
    }
}

/// The run a refusal names to wait for: its id, or the commit it is the run
/// of when it has none yet.
fn run_named(merge: &BatchMerge) -> String
{
    merge.run.map_or_else(
        || format!("the run of {}, which has not started", short(&merge.commit)),
        |id| format!("run {id}"),
    )
}

/// Why a head may not join `batch` while the tip's run has not finished, or
/// `None` when it may: every run of the batch could be read, none finished
/// without succeeding, and it holds fewer than `BATCH_CAP` merges above a
/// commit whose run succeeded.
fn batch_refusal(batch: &Batch, base: &str) -> Option<String>
{
    let tip = batch.merges.first()?;
    if let Some(red) = batch.merges.iter().find(|m| m.ci.failed())
    {
        return Some(format!(
            "the CI run of {} in {base}'s batch concluded {}: every merge of the batch is a \
             suspect and nothing merges until it is fixed; wait for {} of the tip, and merge \
             only a fix whose head contains the tip",
            short(&red.commit),
            red.ci.state(),
            run_named(tip)
        ));
    }
    if let Some(unread) = batch.merges.iter().find_map(|m| {
        if let BaseCi::Unknown(why) = &m.ci
        {
            Some((m, why))
        }
        else
        {
            None
        }
    })
    {
        return Some(format!(
            "the CI state of {} in {base}'s batch could not be read ({}); read it again",
            short(&unread.0.commit),
            unread.1
        ));
    }
    if batch.green.is_none()
    {
        let oldest = batch.merges.last().unwrap_or(tip);
        return Some(format!(
            "{base}'s batch is full: its newest {} merges have no green run; wait for {} of \
             the oldest",
            batch.merges.len(),
            run_named(oldest)
        ));
    }
    None
}

/// The finding when the clone's base ref is not the base branch's tip on
/// GitHub (`remote`): every check against the base reads that ref.
pub fn check_base_fresh(base: &str, local: &str, remote: &str) -> Vec<Diag>
{
    if local == remote
    {
        Vec::new()
    }
    else
    {
        vec![Diag::error(
            "gate-base-fresh",
            base.to_owned(),
            format!(
                "{base} is {} in this clone but {} on GitHub; run `git fetch origin`",
                short(local),
                short(remote)
            ),
        )]
    }
}

/// The `gate-base-green` finding of a head that contains the tip (see
/// [`check_master`]).
fn check_contained(batch: Option<&Batch>, head_selected: Option<&str>, base: &str) -> Vec<Diag>
{
    let why = match batch.map(|b| (b, b.tip()))
    {
        Some((_, BaseCi::Green)) => None,
        Some((
            _,
            BaseCi::Red {
                conclusion,
                at: ended,
            }
            | BaseCi::Unproven {
                conclusion,
                at: ended,
            },
        )) => match head_selected
        {
            Some(selected) if !ended.is_empty() && selected > ended.as_str() => None,
            _ => Some(format!(
                "the CI run of {base}'s tip concluded {conclusion} at {ended}, and the head's \
                 CI run selected its cells before that ({}), so it did not prove the tip's \
                 change: run every job of the head's CI again",
                head_selected.unwrap_or("no run found")
            )),
        },
        Some((batch, BaseCi::Pending | BaseCi::NoRun)) => batch_refusal(batch, base),
        Some((_, BaseCi::Unknown(why))) => Some(format!(
            "{base}'s CI state could not be read ({why}); read it again"
        )),
        None => Some(format!("{base}'s CI state was not read")),
    };
    why.map(|why| Diag::error("gate-base-green", base.to_owned(), why))
        .into_iter()
        .collect()
}

/// The `gate-includes-master` and `gate-base-green` findings, from the
/// base branch's `batch` and the start of the `select` job of the head's
/// newest CI run `head_selected` (RFC 3339, `None` when it has none or it
/// could not be read). A pull request's CI run proves the change on its side
/// of the base its `select` job found (`cargo xtask cells --since-covered`):
/// the newest `master` commit whose run passed, or was still running with no
/// red or cancelled run above it. A run on a push to `master` proves every
/// commit since the newest one whose run passed, so the next green run of
/// the batch proves its merges together, and the merge that joins it too.
/// After the tip's run failed or ended without a verdict, only a head run
/// that selected its cells after that proved the tip's change with its own:
/// its base then lies below the tip, so it owed the cells the tip's run left
/// unproven (`cargo xtask cells`).
///
/// A head that contains the tip passes when the tip's run succeeded, or
/// ended otherwise before the head's run selected its cells. One that does
/// not contain the tip needs the base branch's change since the merge base
/// to share with the PR's files at most Markdown that no build embeds, that
/// it changed only since its previous release tag, and that a trial merge
/// combines cleanly (`MarkdownOverlap`), and GitHub's `MERGEABLE`; it
/// passes when the tip's run succeeded. While the tip's run has not
/// finished, either joins the batch when no run of it finished without succeeding, every one
/// could be read, and it holds fewer than `BATCH_CAP` merges.
pub fn check_master(
    case: &MasterCase,
    mergeable: &str,
    batch: Option<&Batch>,
    head_selected: Option<&str>,
    base: &str,
    head: &str,
) -> Vec<Diag>
{
    let at = short(head);
    match case
    {
        MasterCase::Contained => check_contained(batch, head_selected, base),
        MasterCase::Overlap(shared) => vec![Diag::error(
            "gate-includes-master",
            at,
            format!(
                "{base} is not an ancestor of the PR head and changed files the PR changes \
                 since the merge base, other than Markdown no build embeds ({}); sync the branch",
                named_files(shared)
            ),
        )],
        MasterCase::MarkdownConflict(shared) => vec![Diag::error(
            "gate-includes-master",
            at,
            format!(
                "{base} is not an ancestor of the PR head, changed Markdown files the PR changes \
                 since the merge base ({}), and a trial merge of the two conflicts; sync the branch",
                named_files(shared)
            ),
        )],
        MasterCase::MarkdownBeforeRelease { tag, shared } => vec![Diag::error(
            "gate-includes-master",
            at,
            format!(
                "{base} is not an ancestor of the PR head and changed Markdown files the PR \
                 changes ({}) before its release tag {tag}, so the composition check would not \
                 read the two edits together; sync the branch",
                named_files(shared)
            ),
        )],
        MasterCase::MergeBases(n) => vec![Diag::error(
            "gate-includes-master",
            at,
            format!(
                "{base} is not an ancestor of the PR head, and the two have {n} merge bases; \
                 sync the branch"
            ),
        )],
        MasterCase::Disjoint { .. } | MasterCase::MarkdownOverlap { .. } =>
        {
            let mut out = Vec::new();
            match mergeable
            {
                "MERGEABLE" =>
                {}
                "UNKNOWN" => out.push(Diag::error(
                    "gate-includes-master",
                    at,
                    "GitHub has not computed whether the PR merges without conflict yet; run \
                     the gate again",
                )),
                other => out.push(Diag::error(
                    "gate-includes-master",
                    at,
                    format!(
                        "{base} is not an ancestor of the PR head, and GitHub reports the PR \
                         {other}, not MERGEABLE; sync the branch"
                    ),
                )),
            }
            let why = match batch.map(|b| (b, b.tip()))
            {
                Some((_, BaseCi::Green)) => None,
                Some((batch, BaseCi::Pending | BaseCi::NoRun)) => batch_refusal(batch, base),
                Some((_, BaseCi::Red { conclusion, .. })) => Some(format!(
                    "the CI run of {base}'s tip concluded {conclusion}: a red {base} is fixed \
                     before anything else merges, and meanwhile only a head that contains it \
                     merges"
                )),
                Some((_, BaseCi::Unproven { conclusion, .. })) => Some(format!(
                    "the CI run of {base}'s tip concluded {conclusion:?}; re-run it, or sync \
                     the branch"
                )),
                Some((_, BaseCi::Unknown(why))) => Some(format!(
                    "{base}'s CI state could not be read ({why}); sync the branch, or read it \
                     again"
                )),
                None => Some(format!("{base}'s CI state was not read")),
            };
            if let Some(why) = why
            {
                out.push(Diag::error("gate-base-green", base.to_owned(), why));
            }
            out
        }
    }
}

/// Read the CI state of the base branch's commit `tip` with `gh run list`,
/// and the database id of the run that decides it.
fn read_base_ci(root: &Path, branch: &str, tip: &str) -> (BaseCi, Option<u64>)
{
    match gh::json(
        root,
        &[
            "run",
            "list",
            "--workflow",
            BASE_WORKFLOW,
            "--branch",
            branch,
            "--commit",
            tip,
            "--event",
            "push",
            "--json",
            "status,conclusion,updatedAt,databaseId,attempt,workflowName",
        ],
    )
    {
        Ok(runs) =>
        {
            let newest = own_runs(&runs).first().copied();
            let id = newest
                .and_then(|run| run.get("databaseId"))
                .and_then(Value::as_u64);
            let attempt = newest
                .and_then(|run| run.get("attempt"))
                .and_then(Value::as_u64)
                .unwrap_or(1);
            let rerunning = newest.is_some_and(|run| run["status"].as_str() != Some("completed"));
            // A re-run in progress keeps its earlier attempt's verdict.
            let earlier = match id
            {
                Some(id) if rerunning && attempt > 1 => read_earlier(root, id, attempt),
                _ => None,
            };
            (base_ci(&runs, earlier.as_ref()), id)
        }
        Err(err) => (BaseCi::Unknown(format!("{err:#}")), None),
    }
}

/// The attempt before `attempt` of the run `id`; `None` when it could not be read.
fn read_earlier(root: &Path, id: u64, attempt: u64) -> Option<Value>
{
    let path = format!(
        "repos/{{owner}}/{{repo}}/actions/runs/{id}/attempts/{}",
        attempt.saturating_sub(1)
    );
    gh::json(root, &["api", &path]).ok()
}

/// The workflow that proves and fuzzes on the base branch, whose newest
/// verdict the gate prints.
const PROOF_WORKFLOW: &str = "kani-fuzz.yml";

/// How many of the newest runs of `PROOF_WORKFLOW` the gate looks for a verdict
/// in: a newer push replaces the run that waits, so a series of merges leaves
/// many cancelled, without one.
const PROOF_RUNS_READ: &str = "200";

/// A run of `PROOF_WORKFLOW` on the base branch.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ProofRun
{
    id: u64,
    /// The attempt `ci` is of: the one before a re-run in progress, when that
    /// one failed.
    attempt: u64,
    commit: String,
    ci: BaseCi,
}

impl ProofRun
{
    /// The API path of the jobs of the run's attempt.
    fn jobs(&self) -> String
    {
        format!(
            "repos/{{owner}}/{{repo}}/actions/runs/{}/attempts/{}/jobs?per_page=100",
            self.id, self.attempt
        )
    }
}

/// What the runs of `PROOF_WORKFLOW` on the base branch say.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ProofRuns
{
    /// Those that have not finished, newest first, down to the verdict's: one
    /// can wait while another runs.
    unfinished: Vec<ProofRun>,
    /// The newest one that finished with a verdict: green or red.
    verdict: Option<ProofRun>,
}

/// Read `runs` (`gh run list`'s, newest first). A cancelled or skipped run has
/// no verdict, nor has one that has not finished, but a re-run in progress
/// keeps that of the attempt before it, which `earlier` gives by the run's id
/// and its attempt, unless that attempt succeeded.
fn proof_runs_of(runs: &Value, mut earlier: impl FnMut(u64, u64) -> Option<Value>) -> ProofRuns
{
    let mut out = ProofRuns {
        unfinished: Vec::new(),
        verdict: None,
    };
    let runs = runs.as_array().map_or(&[][..], Vec::as_slice);
    for run in runs
    {
        let id = run["databaseId"].as_u64().unwrap_or(0);
        let finished = run["status"].as_str() == Some("completed");
        let attempt = run["attempt"].as_u64().unwrap_or(1);
        let ci = if finished
        {
            concluded(run["conclusion"].as_str(), run["updatedAt"].as_str())
        }
        else if attempt > 1
            && let Some(earlier) = earlier(id, attempt)
            && let red @ BaseCi::Red { .. } = concluded(
                earlier.get("conclusion").and_then(Value::as_str),
                earlier.get("updated_at").and_then(Value::as_str),
            )
        {
            red
        }
        else
        {
            BaseCi::Pending
        };
        let failed_before = !finished && matches!(ci, BaseCi::Red { .. });
        let run = ProofRun {
            id,
            attempt: attempt.saturating_sub(u64::from(failed_before)),
            commit: run["headSha"].as_str().unwrap_or("").to_owned(),
            ci,
        };
        if !finished
        {
            out.unfinished.push(run.clone());
        }
        if matches!(run.ci, BaseCi::Green | BaseCi::Red { .. })
        {
            out.verdict = Some(run);
            break;
        }
    }
    out
}

/// The names of the jobs of `pages` (a run's jobs, as `gh api --paginate
/// --slurp` gives them) that failed or ran past their timeout.
fn failed_jobs(pages: &Value) -> Vec<String>
{
    pages
        .as_array()
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter_map(|page| page.get("jobs").and_then(Value::as_array))
        .flatten()
        .filter(|job| {
            !matches!(
                job["conclusion"].as_str(),
                None | Some("success" | "skipped" | "cancelled" | "neutral")
            )
        })
        .filter_map(|job| job["name"].as_str())
        .map(str::to_owned)
        .collect()
}

/// How far the base branch's tip is past a run's commit.
fn behind(merges: Option<u64>, base: &str) -> String
{
    match merges
    {
        Some(0) => format!("at {base}'s tip"),
        Some(merges) =>
        {
            format!("{merges} merge(s) of {base} behind its tip, which it does not cover")
        }
        None => format!("at a commit whose distance to {base}'s tip could not be read"),
    }
}

/// The `proofs:` line of the gate, and its warning when the newest run with a
/// verdict failed. `merges` counts the merges past that run's commit, and
/// `jobs` names its failed jobs. The proofs hold no merge
/// (docs/conventions.md § CI Gating), so nothing here is an error.
fn describe_proof_runs(
    runs: &ProofRuns,
    merges: Option<u64>,
    jobs: &[String],
    base: &str,
) -> (String, Option<Diag>)
{
    let waiting: String = runs
        .unfinished
        .iter()
        .map(|run| {
            format!(
                "; run {} of {} has not finished",
                run.id,
                short(&run.commit)
            )
        })
        .collect::<Vec<String>>()
        .concat();
    let Some(run) = &runs.verdict
    else
    {
        return (
            format!("no run of {PROOF_WORKFLOW} on {base} has a verdict{waiting}"),
            None,
        );
    };
    let at = behind(merges, base);
    let line = format!(
        "the newest verdict of {PROOF_WORKFLOW} on {base} is run {}'s: {}, at {}, {at}{waiting}",
        run.id,
        run.ci.state(),
        short(&run.commit)
    );
    let warning = matches!(run.ci, BaseCi::Red { .. }).then(|| {
        let jobs = if jobs.is_empty()
        {
            "its failed jobs could not be read".to_owned()
        }
        else
        {
            format!("failed: {}", jobs.join(", "))
        };
        Diag::warning(
            "gate-proof-run",
            format!("run {}", run.id),
            format!(
                "{PROOF_WORKFLOW} failed on {base} at {}, {at}; {jobs}. It holds no merge; \
                 confirm that the defect is recorded, or fixed since \
                 (docs/conventions.md § CI Gating)",
                short(&run.commit)
            ),
        )
    });
    (line, warning)
}

/// Print the newest verdict of `PROOF_WORKFLOW` on the base branch, whose tip is
/// `tip`, and give its warning.
fn read_proof_runs(root: &Path, branch: &str, base: &str, tip: &str) -> Option<Diag>
{
    let runs = match gh::json(
        root,
        &[
            "run",
            "list",
            "--workflow",
            PROOF_WORKFLOW,
            "--branch",
            branch,
            "--limit",
            PROOF_RUNS_READ,
            "--json",
            "databaseId,headSha,status,conclusion,updatedAt,attempt",
        ],
    )
    {
        Ok(runs) => proof_runs_of(&runs, |id, attempt| read_earlier(root, id, attempt)),
        Err(err) =>
        {
            return Some(Diag::warning(
                "gate-proof-run",
                base.to_owned(),
                format!("the runs of {PROOF_WORKFLOW} could not be read: {err:#}"),
            ));
        }
    };
    let merges = runs.verdict.as_ref().and_then(|run| {
        let range = format!("{}..{tip}", run.commit);
        let count = git(root, &["rev-list", "--first-parent", "--count", &range]).ok()?;
        count.trim().parse().ok()
    });
    let jobs = match &runs.verdict
    {
        Some(run) if matches!(run.ci, BaseCi::Red { .. }) =>
        {
            gh::json(root, &["api", "--paginate", "--slurp", &run.jobs()])
                .map_or_else(|_| Vec::new(), |pages| failed_jobs(&pages))
        }
        _ => Vec::new(),
    };
    let (line, warning) = describe_proof_runs(&runs, merges, &jobs, base);
    println!("    proofs: {line}");
    warning
}

/// Read the batch at the base branch's tip `tip`: its first-parent commits
/// from `git log`, each one's run from `gh run list` (see [`walk_batch`]).
fn read_batch(root: &Path, branch: &str, tip: &str) -> Batch
{
    let count = format!("--max-count={BATCH_CAP}");
    let log = match git(
        root,
        &["log", "--first-parent", &count, "--format=%H%x1f%s", tip],
    )
    {
        Ok(log) => log,
        Err(err) => return Batch::unread(tip, format!("{err:#}")),
    };
    let commits: Vec<(String, String)> = log
        .lines()
        .filter_map(|line| line.split_once('\x1f'))
        .map(|(commit, subject)| (commit.to_owned(), subject.to_owned()))
        .collect();
    walk_batch(&commits, |commit| read_base_ci(root, branch, commit))
}

/// When the `select` job whose cells the newest `BASE_WORKFLOW` run of the
/// pull request at `head` ran started (RFC 3339), from `gh run list` and
/// the run's jobs of every attempt; `None` when it has none or they could
/// not be read.
fn read_head_selected(root: &Path, head: &str) -> Option<String>
{
    let runs = gh::json(
        root,
        &[
            "run",
            "list",
            "--workflow",
            BASE_WORKFLOW,
            "--commit",
            head,
            "--event",
            "pull_request",
            "--json",
            "databaseId",
        ],
    )
    .ok()?;
    let id = runs.as_array()?.first()?.get("databaseId")?.as_u64()?;
    let path = format!("repos/{{owner}}/{{repo}}/actions/runs/{id}/jobs?filter=all&per_page=100");
    let pages = gh::json(root, &["api", "--paginate", "--slurp", &path]).ok()?;
    head_selected(&pages)
}

/// The start of the newest `select` job of `pages` (the run's jobs of every
/// attempt, as `gh api --paginate --slurp` gives them). A re-run of the
/// failed jobs alone keeps the cells the earlier `select` chose, so the
/// newest one is the selection the run's jobs proved, and its start, not the
/// run's, is when the run's base was found. `None` when there is none.
fn head_selected(pages: &Value) -> Option<String>
{
    pages
        .as_array()?
        .iter()
        .filter_map(|page| page.get("jobs").and_then(Value::as_array))
        .flatten()
        .filter(|job| job.get("name").and_then(Value::as_str) == Some(SELECT_JOB))
        .filter_map(|job| job.get("started_at").and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .max()
        .map(str::to_owned)
}

fn gate(
    ctx: &BuildContext,
    pat: &Patterns,
    pr: &Value,
    number: u64,
    (base, head): (&str, &str),
    host_runs: &str,
) -> Vec<Diag>
{
    let mut out = check_merge_state(pr);
    let range = format!("{base}...{head}");
    match git(
        &ctx.root,
        &["diff", "--name-only", "--diff-filter=A", &range],
    )
    {
        Ok(added) => out.extend(check_release_approval(pat, &added)),
        Err(err) => out.push(Diag::error(
            "gate-added-files",
            short(head),
            format!("the files the PR adds could not be read: {err:#}"),
        )),
    }
    let branch = base.strip_prefix("origin/").unwrap_or(base);
    let tip = git(&ctx.root, &["rev-parse", base]).map(|t| t.trim().to_owned());
    let remote = gh::run(
        &ctx.root,
        &[
            "api",
            &format!("repos/{{owner}}/{{repo}}/git/ref/heads/{branch}"),
            "--jq",
            ".object.sha",
        ],
    )
    .map(|t| t.trim().to_owned());
    match (&tip, &remote)
    {
        (Ok(tip), Ok(remote)) => out.extend(check_base_fresh(base, tip, remote)),
        (Err(err), _) | (_, Err(err)) => out.push(Diag::error(
            "gate-base-fresh",
            base.to_owned(),
            format!("the tip of {base} could not be compared with GitHub's: {err:#}"),
        )),
    }
    match master_case(&ctx.root, base, head)
    {
        Ok(case) =>
        {
            println!("    master: {}", case.describe(base));
            let reads = matches!(
                case,
                MasterCase::Disjoint { .. }
                    | MasterCase::MarkdownOverlap { .. }
                    | MasterCase::Contained
            );
            let batch = reads.then(|| match &tip
            {
                Ok(tip) => read_batch(&ctx.root, branch, tip),
                Err(err) => Batch::unread(base, format!("{err:#}")),
            });
            if let Some(batch) = &batch
            {
                println!("    batch: {}", batch.describe(base));
            }
            let started = matches!(case, MasterCase::Contained)
                .then(|| read_head_selected(&ctx.root, head))
                .flatten();
            let mergeable = pr["mergeable"].as_str().unwrap_or("UNKNOWN");
            out.extend(check_master(
                &case,
                mergeable,
                batch.as_ref(),
                started.as_deref(),
                base,
                head,
            ));
        }
        Err(err) => out.push(Diag::error(
            "gate-includes-master",
            short(head),
            format!("how the head stands to {base} could not be read: {err:#}"),
        )),
    }
    if let Ok(tip) = &tip
    {
        out.extend(read_proof_runs(&ctx.root, branch, base, tip));
    }
    out.extend(read_review(ctx, number, (base, head), host_runs));
    out
}

/// The conditions on the review records of pull request `number`:
/// [`review::gate_diags`], and [`review::host_runs_diag`] for the audit they
/// find to stand.
fn read_review(
    ctx: &BuildContext,
    number: u64,
    (base, head): (&str, &str),
    host_runs: &str,
) -> Vec<Diag>
{
    let mut out = Vec::new();
    let dir = review::record_dir(ctx, number);
    match review::read_records(&dir)
    {
        Ok(records) =>
        {
            let since = |from: &str| {
                let line = read_own_line(&ctx.root, base, from, head).ok().flatten()?;
                Some(review::Since {
                    synced: line.synced,
                    syncs_only: line.syncs_only(),
                })
            };
            let reviewed = review::gate_diags(&records, head, &since);
            // Which audit the gate relies on is known only when it has one.
            if !reviewed
                .iter()
                .any(|diag| diag.level == crate::diag::Level::Error)
            {
                out.extend(review::host_runs_diag(&records, head, &since, host_runs));
            }
            out.extend(reviewed);
        }
        Err(err) => out.push(Diag::error(
            "gate-review-record",
            dir.display().to_string(),
            format!("{err:#}"),
        )),
    }
    out
}

/// Entry point for `cargo xtask pr-check`.
pub fn run_pr_check(ctx: &BuildContext, args: &PrCheckArgs) -> Result<()>
{
    step(&format!("Checking pull request #{}", args.pr));
    let pat = Patterns::new()?;
    let pr = gh::json(
        &ctx.root,
        &[
            "pr",
            "view",
            &args.pr.to_string(),
            "--json",
            "body,headRefOid,baseRefName,mergeStateStatus,mergeable,statusCheckRollup,milestone",
        ],
    )?;
    let body = pr.get("body").and_then(Value::as_str).unwrap_or("");
    let head = pr
        .get("headRefOid")
        .and_then(Value::as_str)
        .context("the pull request has no head")?;
    let base = format!(
        "origin/{}",
        pr.get("baseRefName")
            .and_then(Value::as_str)
            .unwrap_or("master")
    );
    if !git_ok(
        &ctx.root,
        &["cat-file", "-e", &format!("{head}^{{commit}}")],
    )
    {
        bail!("the PR head {head} is not in this clone; run `git fetch origin`");
    }

    let commits = commits_in(&ctx.root, &base, head)?;
    let mut diags = check_commits(&pat, &commits);
    diags.extend(check_body(&pat, body));
    diags.extend(check_validated_head(&pat, &ctx.root, body, &base, head)?);
    let merge_base = git(&ctx.root, &["merge-base", &base, head])?;
    let proofs = proof_runs::owed(&ctx.root, merge_base.trim(), Tree::Commit(head))?;
    let report_now = Report::read(&ctx.root, &base, head)?;
    diags.extend(check_runs_report(&report_now, body));
    diags.extend(check_proof_runs(&proofs, &report_now.runs, |commit| {
        proof_runs::owed(&ctx.root, commit, Tree::Commit(head))
    })?);
    let range = (base.as_str(), merge_base.trim(), head);
    diags.extend(fuzz_diags(&pat, &ctx.root, range, &report_now.runs, body)?);
    if !pr.get("milestone").is_none_or(Value::is_null)
    {
        diags.push(Diag::error(
            "pr-milestone",
            "pull request",
            "a pull request carries no milestone; milestones are set on Issues",
        ));
    }
    diags.extend(check_issues(&pat, &ctx.root, args.pr, body, &commits)?);
    if args.gate
    {
        let digest = report_now.digest();
        diags.extend(gate(ctx, &pat, &pr, args.pr, (&base, head), &digest));
    }
    report("pr-check", &diags, Strictness::from_flag(args.strict))
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::diag::Level;

    fn pat() -> Patterns
    {
        Patterns::new().unwrap()
    }

    fn commit(subject: &str, body: &str) -> Commit
    {
        Commit {
            sha: "0123456789abcdef".into(),
            subject: subject.into(),
            body: body.into(),
            merge: false,
            signed: true,
        }
    }

    fn rules(diags: &[Diag]) -> Vec<&'static str>
    {
        diags.iter().map(|d| d.rule).collect()
    }

    /// The first match of `re` in `text` and its groups 1 to 5 (`None` for one that took no
    /// part).
    fn first(re: &Regex, text: &str) -> Option<(String, Vec<Option<String>>)>
    {
        let caps = re.captures(text)?;
        let whole = caps.get(0)?.as_str().to_owned();
        let groups = (1..=5)
            .map(|i| caps.get(i).map(|m| m.as_str().to_owned()))
            .collect();
        Some((whole, groups))
    }

    #[test]
    fn every_pattern_of_the_checks_matches_what_its_rule_describes()
    {
        let p = pat();
        let whole = |re: &Regex, text: &str| re.find(text).map(|m| m.as_str().to_owned());
        let some = |s: &str| Some(s.to_owned());
        // Issue references: each form with its repository and number groups.
        let (_, groups) = first(&p.issue_ref, "see kottlerg/seraph#12.").unwrap();
        assert_eq!(groups[..2], [some("kottlerg/seraph"), some("12")]);
        let (_, groups) = first(&p.issue_ref, "https://github.com/a/b/issues/7").unwrap();
        assert_eq!(groups[..4], [None, None, some("a/b"), some("7")]);
        assert_eq!(whole(&p.issue_ref, "# 12 and #x"), None);
        // A closing keyword directly before a reference, as a word, any case.
        assert_eq!(whole(&p.closing_ref, "this Fixes: #12"), some("Fixes: #12"));
        assert_eq!(
            whole(&p.closing_ref, "RESOLVED a/b#3"),
            some("RESOLVED a/b#3")
        );
        assert_eq!(whole(&p.closing_ref, "prefixes #12"), None);
        assert_eq!(whole(&p.closing_ref, "fixes the #12"), None);
        // A `Refs` list ends at the first text between its numbers.
        assert_eq!(
            whole(&p.refs_ref, "Refs #12, #34 and #56."),
            some("Refs #12, #34 and #56")
        );
        assert_eq!(whole(&p.refs_ref, "refs: #1 then #2"), some("refs: #1"));
        assert_eq!(whole(&p.refs_ref, "refs/heads/x #1"), None);
        let numbers: Vec<&str> = p
            .refs_number
            .find_iter("#1, #22")
            .map(|m| m.as_str())
            .collect();
        assert_eq!(numbers, ["#1", "#22"]);
        // Attribution lines, any case.
        assert!(p.attribution.is_match("Co-Authored-By:  Claude <x>"));
        assert!(p.attribution.is_match("see https://claude.ai/code"));
        assert!(!p.attribution.is_match("Claude Shannon's theorem"));
        // Planning labels: the word and a number.
        assert_eq!(
            whole(&p.planning_label, "xtask: Step 7 of it"),
            some("Step 7")
        );
        assert_eq!(whole(&p.planning_label, "steps 7, phase7"), None);
        // `<scope>: <summary>`.
        assert!(p.subject_form.is_match("xtask: drop regex"));
        assert!(!p.subject_form.is_match(" xtask: x"));
        assert!(!p.subject_form.is_match("xtask:x"));
        assert!(!p.subject_form.is_match("xtask drop regex"));
        // Commit hashes: 7 to 40 lower-case hex digits as a whole word.
        assert_eq!(whole(&p.hex, "at c8ceb7c52."), some("c8ceb7c52"));
        assert_eq!(whole(&p.hex, "C8CEB7C abc123 xabc1234"), None);
        assert_eq!(whole(&p.hex, &"a".repeat(41)), None);
        // Statements that the delta is documentation or comments only.
        for statement in [
            "comment-only",
            "documentation and comments only",
            "Markdown only",
            "only in comments",
            "only a rustdoc comment",
        ]
        {
            assert!(p.delta_statement.is_match(statement), "{statement}");
        }
        assert!(!p.delta_statement.is_match("the comments are inert"));
        // A `not` among the last three words.
        assert!(p.negation.is_match("the delta is not "));
        assert!(p.negation.is_match("it isn't really a "));
        assert!(!p.negation.is_match("not one two three "));
        // A placeholder spans lines and holds no angle bracket.
        assert_eq!(whole(&p.placeholder, "<a\nb>"), some("<a\nb>"));
        assert_eq!(whole(&p.placeholder, "x <a <b> c>"), some("<b>"));
        assert!(p.release_notes.is_match("docs/releases/v0.1.5.md"));
        assert!(!p.release_notes.is_match("docs/releases/v0.1.5.md.bak"));
        assert!(!p.release_notes.is_match("docs/releases/template.md"));
    }

    #[test]
    fn a_pr_that_adds_release_notes_is_named_as_the_release_pr()
    {
        let added = "docs/releases/v0.1.3.md\nxtask/src/commands/hook.rs\n";
        let diags = check_release_approval(&pat(), added);
        assert_eq!(rules(&diags), [RELEASE_APPROVAL_RULE]);
        assert_eq!(diags[0].level, crate::diag::Level::Warning);
        assert_eq!(diags[0].at, "docs/releases/v0.1.3.md");
        for other in [
            "docs/releases/README.md\n",
            "docs/releases/TEMPLATE.md\n",
            "notes/docs/releases/v0.1.3.md\n",
            "docs/releases/v0.1.3.md.orig\n",
            "",
        ]
        {
            assert_eq!(check_release_approval(&pat(), other), [], "{other:?}");
        }
    }

    #[test]
    fn a_conforming_commit_has_no_finding()
    {
        let c = commit("xtask: add the commit check", "Wrapped body.\n\nRefs #831");
        assert_eq!(check_commit(&pat(), &c), [] as [Diag; 0]);
    }

    #[test]
    fn closing_keywords_are_found_in_every_form_the_rule_names()
    {
        let p = pat();
        let found =
            |text: &str| -> Vec<u64> { closing_refs(&p, text).iter().map(|r| r.issue).collect() };
        assert_eq!(found("Fixes #12"), [12]);
        assert_eq!(found("resolved: #7 and closes owner/repo#8"), [7, 8]);
        assert_eq!(
            found("fix https://github.com/owner/repo/issues/41 here"),
            [41]
        );
        assert_eq!(found("it does not close #637"), [637]);
        // Not closing references: another form of the verb, a keyword
        // separated from the reference, a word that only ends in one.
        assert_eq!(found("fixing #3"), [] as [u64; 0]);
        assert_eq!(found("(fixed by PR #9)"), [] as [u64; 0]);
        assert_eq!(found("prefix #4"), [] as [u64; 0]);
        assert_eq!(found("Refs #5"), [] as [u64; 0]);
    }

    #[test]
    fn a_closing_reference_reports_the_line_it_is_on()
    {
        let refs = closing_refs(&pat(), "Summary\n\nCloses #3\n");
        assert_eq!(
            refs,
            [IssueRef {
                repo: None,
                issue: 3,
                line: 3
            }]
        );
    }

    #[test]
    fn a_closing_reference_keeps_the_repository_it_names()
    {
        let p = pat();
        let found = |text: &str| -> Vec<String> {
            closing_refs(&p, text).iter().map(IssueRef::label).collect()
        };
        assert_eq!(found("Fixes other/repo#5"), ["other/repo#5"]);
        assert_eq!(
            found("closes https://github.com/o.w-n/r_e.po/issues/6"),
            ["o.w-n/r_e.po#6"]
        );
        assert_eq!(found("Fixes #7"), ["#7"]);
        // A finding about the reference names its repository.
        let diags = check_body(&p, &format!("{BODY}\nA test of `Fixes other/repo#5`.\n"));
        assert_eq!(rules(&diags), ["pr-closing-in-prose"]);
        assert!(
            diags[0].message.contains("closes other/repo#5"),
            "{}",
            diags[0].message
        );
    }

    #[test]
    fn only_a_closing_reference_into_this_repository_is_checked()
    {
        let refs = closing_refs(
            &pat(),
            "Fixes #3\nFixes other/repo#5\nFixes Owner/Seraph#8\nFixes owner/seraph#3\n",
        );
        let (here, elsewhere) = split_by_repository(refs, Some("owner/seraph"));
        assert_eq!(here, [3, 8]);
        assert_eq!(elsewhere, ["other/repo#5"]);
        // With this repository unknown, a qualified reference is checked
        // nowhere and printed for the reader.
        let refs = closing_refs(&pat(), "Fixes #3\nFixes owner/seraph#4\n");
        let (here, elsewhere) = split_by_repository(refs, None);
        assert_eq!(here, [3]);
        assert_eq!(elsewhere, ["owner/seraph#4"]);
    }

    #[test]
    fn refs_names_issues_of_this_repository_only()
    {
        let p = pat();
        let found =
            |text: &str| -> Vec<u64> { refs_refs(&p, text).iter().map(|r| r.issue).collect() };
        assert_eq!(found("Refs #5\nrefs: #6, REFS #7"), [5, 6, 7]);
        // A reference into another repository names an Issue the checks
        // cannot read, and `prefs` only ends in the word.
        assert_eq!(found("Refs owner/repo#8"), [] as [u64; 0]);
        assert_eq!(found("prefs #9"), [] as [u64; 0]);
    }

    #[test]
    fn a_refs_list_after_one_keyword_names_every_issue()
    {
        let p = pat();
        let found =
            |text: &str| -> Vec<u64> { refs_refs(&p, text).iter().map(|r| r.issue).collect() };
        assert_eq!(found("Refs #12, #34"), [12, 34]);
        assert_eq!(found("Refs: #1,#2, and #3"), [1, 2, 3]);
        assert_eq!(found("refs #4 and #5 #6"), [4, 5, 6]);
        // The list ends at anything else: another repository's reference,
        // a word, or the end of the line.
        assert_eq!(found("Refs #7, owner/repo#8, #9"), [7]);
        assert_eq!(found("Refs #7 and then #9"), [7]);
        assert_eq!(found("Refs #7,\n#9 is another"), [7]);
        // Each number keeps its own line.
        let refs = refs_refs(&p, "Summary\n\nRefs #12, #34\n");
        assert_eq!(
            refs.iter().map(|r| (r.issue, r.line)).collect::<Vec<_>>(),
            [(12, 3), (34, 3)]
        );
        // The callers read the whole list: closing the second Issue of a
        // `Refs` list is the same contradiction as closing a lone one.
        let body = BODY.replace("Refs #11", "Refs #11, #10");
        assert_eq!(rules(&check_body(&p, &body)), ["pr-closes-and-refs"]);
    }

    #[test]
    fn a_refs_line_read_in_part_is_reported()
    {
        let p = pat();
        // Text between two numbers ends the list: the second is named.
        for line in ["Refs #11 (items 2 and 3), #12", "Refs #11; #12"]
        {
            let body = BODY.replace("Refs #11", line);
            let diags = check_body(&p, &body);
            assert_eq!(rules(&diags), ["pr-refs-unread"], "{line}");
            assert_eq!(diags[0].at, "body:5");
            assert!(diags[0].message.contains("#12"), "{}", diags[0].message);
        }
        // A list read in full, another repository's reference, which `Refs`
        // never reads, and a number in prose before the keyword pass.
        for line in [
            "Refs #11, #12 and #13",
            "Refs #11, owner/repo#12",
            "Refs #11\n\n**#12, `Refs` lists.** Prose.",
            // The word with no list after it: a rule name, a path, prose.
            "Refs #11\n\n- [x] `pr-refs-rolling` reports a rolling Issue (#12)",
            "Refs #11\n\npushed to refs/heads/master (#12)",
            "Refs #11\n\n`Refs` lists are read in full (#12)",
        ]
        {
            let body = BODY.replace("Refs #11", line);
            assert_eq!(check_body(&p, &body), [] as [Diag; 0], "{line}");
        }
    }

    #[test]
    fn a_subject_breaking_the_title_rules_is_reported_per_rule()
    {
        let p = pat();
        assert_eq!(
            rules(&check_commit(&p, &commit("add a thing", ""))),
            ["commit-subject-form"]
        );
        assert_eq!(
            rules(&check_commit(&p, &commit("xtask: drain #650 items", ""))),
            ["commit-subject-ref"]
        );
        assert_eq!(
            rules(&check_commit(&p, &commit("docs: review round 2", ""))),
            ["commit-planning-label"]
        );
        let wide = format!("xtask: {}", "x".repeat(SUBJECT_COLUMNS - 6));
        assert_eq!(
            rules(&check_commit(&p, &commit(&wide, ""))),
            ["commit-subject-columns"]
        );
        let fits = format!("xtask: {}", "x".repeat(SUBJECT_COLUMNS - 7));
        assert_eq!(check_commit(&p, &commit(&fits, "")), [] as [Diag; 0]);
    }

    #[test]
    fn a_subject_that_closes_an_issue_is_a_reference_and_a_closing_keyword()
    {
        let found = check_commit(&pat(), &commit("xtask: fix #12 items", ""));
        assert_eq!(
            rules(&found),
            ["commit-subject-ref", "commit-closing-keyword"]
        );
    }

    #[test]
    fn a_merge_commit_is_exempt_from_the_title_rules_only()
    {
        let long = "word ".repeat(20);
        let mut c = commit(
            "Merge pull request #5 from owner/feature/x",
            &format!("{long}\n\nFixes #5"),
        );
        c.merge = true;
        assert_eq!(
            rules(&check_commit(&pat(), &c)),
            ["commit-body-columns", "commit-closing-keyword"]
        );
    }

    #[test]
    fn an_attribution_line_or_a_session_link_is_an_error()
    {
        let p = pat();
        let trailer = commit(
            "xtask: add a check",
            "Body.\n\nCo-Authored-By: Claude <noreply@example.com>",
        );
        assert_eq!(rules(&check_commit(&p, &trailer)), ["commit-attribution"]);
        let link = commit("xtask: add a check", "See https://claude.ai/code/session_1");
        assert_eq!(rules(&check_commit(&p, &link)), ["commit-attribution"]);
    }

    #[test]
    fn a_commit_without_a_signature_is_an_error()
    {
        let mut c = commit("xtask: add a check", "");
        c.signed = false;
        assert_eq!(rules(&check_commit(&pat(), &c)), ["commit-unsigned"]);
    }

    #[test]
    fn a_signature_is_a_gpgsig_header_of_the_commit_object()
    {
        let signed = "tree abc\nparent def\nauthor A\ncommitter C\ngpgsig -----BEGIN SSH \
                      SIGNATURE-----\n xyz\n -----END SSH SIGNATURE-----\n\nxtask: subject\n";
        assert!(has_signature(signed));
        // The word in the message, after the headers, is not a signature.
        let unsigned = "tree abc\nauthor A\ncommitter C\n\nxtask: subject\n\ngpgsig in a body\n";
        assert!(!has_signature(unsigned));
    }

    #[test]
    fn only_a_body_line_that_wrapping_could_shorten_is_reported()
    {
        let p = pat();
        let long = "word ".repeat(20);
        assert_eq!(
            rules(&check_commit(&p, &commit("xtask: a", &long))),
            ["commit-body-columns"]
        );
        let url = format!("https://example.com/{}", "a".repeat(80));
        assert_eq!(check_commit(&p, &commit("xtask: a", &url)), [] as [Diag; 0]);
        let indented = format!("    {long}");
        assert_eq!(
            check_commit(&p, &commit("xtask: a", &indented)),
            [] as [Diag; 0]
        );
    }

    #[test]
    fn the_log_format_round_trips_subject_body_and_merge()
    {
        let log = "aaa\x1fp1\x1fxtask: one\x1fBody line.\n\nRefs #1\n\x1e\n\
                   bbb\x1fp1 p2\x1fMerge branch 'master'\x1f\x1e\n";
        let commits = parse_log(log);
        assert_eq!(commits.len(), 2);
        assert_eq!(commits[0].subject, "xtask: one");
        assert_eq!(commits[0].body, "Body line.\n\nRefs #1");
        assert!(!commits[0].merge);
        assert!(commits[1].merge);
        assert!(parse_log("").is_empty());
    }

    const BODY: &str = "## Summary\nText.\n\nFixes #10\nRefs #11\n\n## Acceptance\n- [x] done\n\n\
                        ## Validation\nRun 41635544986 at head 0a82b0aa; later commits are \
                        comment-only.\n\n## Notes\nNone.\n";

    #[test]
    fn the_validation_section_offers_every_hash_like_word_in_order()
    {
        let p = pat();
        // The run id is all digits and of hash length, so it is offered too;
        // the caller keeps the first word that names a commit.
        assert_eq!(
            validated_head_candidates(&p, BODY),
            ["41635544986", "0a82b0aa"]
        );
        assert_eq!(
            validated_head_candidates(&p, "## Validation\nhead 12345678\n"),
            ["12345678"]
        );
        assert_eq!(
            validated_head_candidates(&p, "## Validation\npending\n"),
            [] as [String; 0]
        );
        assert_eq!(
            validated_head_candidates(&p, "## Summary\nabcdef12\n"),
            [] as [String; 0]
        );
        // The runs report names a commit for each run, none the head.
        let run = local_run(1, Kind::Boot, "abcdef1234567890", "a.rs comments only");
        let report = Report::of(&["abcdef1234567890"], vec![run]);
        let body = format!("## Validation\n{}\nHead 0a82b0aa.\n", report.block());
        assert_eq!(validated_head_candidates(&p, &body), ["0a82b0aa"]);
        assert!(!states_documentation_only(&p, &body));
    }

    /// A verdict line of `cargo xtask compare-images`, with full hashes.
    const VERDICT: &str = "compare-images: IDENTICAL base 1111111111111111111111111111111111111111 \
                           head 2222222222222222222222222222222222222222 cells \
                           x86_64-debug,x86_64-release,riscv64-debug,riscv64-release";

    #[test]
    fn a_quoted_compare_images_citation_offers_no_candidate()
    {
        let p = pat();
        let candidates = |section: &str| {
            validated_head_candidates(&p, &format!("## Validation\n{section}\n## Notes\n"))
        };
        // The quote first, then the head: the head is the first candidate.
        assert_eq!(
            candidates(&format!("`{VERDICT}`\nValidated head 0a82b0aa.")),
            ["0a82b0aa"]
        );
        // A verdict wrapped over two lines, and a `DIFFERENT` one.
        let wrapped = VERDICT.replace(" head ", "\n  head ");
        assert_eq!(candidates(&format!("{wrapped}\nat 0a82b0aa")), ["0a82b0aa"]);
        let different = VERDICT.replace("IDENTICAL", "DIFFERENT (3)");
        assert_eq!(
            candidates(&format!("{different}; at 0a82b0aa")),
            ["0a82b0aa"]
        );
        // The report's path names both commits by their first 12 digits.
        assert_eq!(
            candidates(
                "Report `target/xtask/compare-images/report-111111111111-222222222222.txt`, \
                 head 0a82b0aa."
            ),
            ["0a82b0aa"]
        );
        // A hash before the quote on its line is kept.
        assert_eq!(
            candidates(&format!("Head 0a82b0aa: `{VERDICT}`")),
            ["0a82b0aa"]
        );
        // A hash `base` and `head` name outside a verdict line is offered.
        assert_eq!(
            candidates("merge base 1111111 head 0a82b0aa"),
            ["1111111", "0a82b0aa"]
        );
    }

    #[test]
    fn a_section_whose_only_hashes_are_a_compare_images_quote_names_no_head()
    {
        let body = BODY.replace(
            "Run 41635544986 at head 0a82b0aa; later commits are comment-only.",
            VERDICT,
        );
        assert_eq!(rules(&check_body(&pat(), &body)), ["pr-validation"]);
    }

    #[test]
    fn a_complete_body_has_no_finding()
    {
        assert_eq!(check_body(&pat(), BODY), [] as [Diag; 0]);
    }

    #[test]
    fn an_unticked_box_in_the_body_is_an_error()
    {
        let unticked = BODY.replace("- [x] done", "* [ ] done");
        let found = check_body(&pat(), &unticked);
        assert_eq!(rules(&found), ["pr-unticked-box"]);
        assert_eq!(found[0].at, "body:8");
    }

    #[test]
    fn a_body_without_a_validated_head_is_an_error()
    {
        let p = pat();
        assert_eq!(
            rules(&check_body(&p, "## Summary\nText.\n")),
            ["pr-validation"]
        );
        assert_eq!(
            rules(&check_body(&p, "## Validation\npending\n")),
            ["pr-validation"]
        );
    }

    #[test]
    fn a_closing_reference_inside_a_sentence_is_flagged()
    {
        let p = pat();
        let found = |text: &str| -> Vec<u64> {
            prose_closing_refs(&p, text)
                .iter()
                .map(|r| r.issue)
                .collect()
        };
        // A sentence about another PR closes the Issue it names, backticks
        // or not.
        assert_eq!(found("the second PR, which carries `Fixes #835`"), [835]);
        assert_eq!(found("It does not close #637 yet."), [637]);
        // A line of closing references alone is the intended form.
        assert_eq!(found("Fixes #10"), [] as [u64; 0]);
        assert_eq!(
            found("Fixes #10, closes #11 and resolves #12."),
            [] as [u64; 0]
        );
        // A list item or a quoted line that holds only the closing line.
        assert_eq!(found("- Fixes #10"), [] as [u64; 0]);
        assert_eq!(found("> * Closes #10"), [] as [u64; 0]);
        assert_eq!(found("1. Fixes #10"), [] as [u64; 0]);
        assert_eq!(found(">Fixes #10"), [] as [u64; 0]);
        assert_eq!(found("- [x] Fixes #10"), [] as [u64; 0]);
        assert_eq!(found("- also fixes #10"), [10]);
        assert_eq!(found("2) this one resolves #10"), [10]);
        assert_eq!(found("Refs #13"), [] as [u64; 0]);

        let body = format!("{BODY}\nThe next PR carries `Fixes #835`.\n");
        let diags = check_body(&p, &body);
        assert_eq!(rules(&diags), ["pr-closing-in-prose"]);
        assert_eq!(diags[0].at, "body:16");
    }

    #[test]
    fn closing_an_issue_the_body_also_references_is_flagged()
    {
        // The body means `Refs`, and a sentence about a later PR closes the
        // same Issue.
        let body = format!("{BODY}\nThe second PR carries `Fixes #11`.\n");
        let diags = check_body(&pat(), &body);
        assert_eq!(rules(&diags), ["pr-closes-and-refs", "pr-closing-in-prose"]);
        assert!(diags[0].message.contains("#11"));
        // A closing reference into another repository is another Issue
        // than this repository's `Refs #11`.
        let other = BODY.replace("Fixes #10", "Fixes other/repo#11");
        assert_eq!(check_body(&pat(), &other), [] as [Diag; 0]);
    }

    #[test]
    fn a_session_link_in_the_body_is_an_error()
    {
        let linked = format!("{BODY}\nhttps://claude.ai/code/session_2\n");
        assert_eq!(rules(&check_body(&pat(), &linked)), ["pr-attribution"]);
    }

    #[test]
    fn a_section_ends_at_the_next_heading_of_its_level()
    {
        let lines = section(BODY, "## Acceptance").unwrap();
        assert_eq!(lines, ["- [x] done", ""]);
        assert!(section(BODY, "## Test plan").is_none());
    }

    #[test]
    fn only_comment_lines_make_a_delta_comment_only()
    {
        let comments = "diff --git a/k/a.rs b/k/a.rs\n--- a/k/a.rs\n+++ b/k/a.rs\n@@ -1 +1 @@\n\
                        -// old\n+// new\n+\n+    /// doc\n";
        assert_eq!(non_comment_changes(comments), [] as [String; 0]);
        let code = "diff --git a/k/a.rs b/k/a.rs\n--- a/k/a.rs\n+++ b/k/a.rs\n@@ -1 +1 @@\n\
                    +let x = 1; // note\n";
        assert_eq!(non_comment_changes(code), ["k/a.rs: let x = 1; // note"]);
        let config = "diff --git a/a.yml b/a.yml\n--- a/a.yml\n+++ b/a.yml\n@@ -1 +1 @@\n\
                      +# note\n-key: value\n";
        assert_eq!(non_comment_changes(config), ["a.yml: key: value"]);
    }

    #[test]
    fn a_file_type_with_unknown_comment_syntax_counts_as_changed()
    {
        let asm = "diff --git a/k/a.S b/k/a.S\n--- a/k/a.S\n+++ b/k/a.S\n@@ -1 +1 @@\n\
                   +# note\n";
        assert_eq!(non_comment_changes(asm), ["k/a.S: # note"]);
    }

    #[test]
    fn a_deleted_files_lines_are_attributed_to_the_file()
    {
        let deleted = "diff --git a/k/a.rs b/k/a.rs\ndeleted file mode 100644\n--- a/k/a.rs\n\
                       +++ /dev/null\n@@ -1 +0,0 @@\n-let x = 1;\n";
        assert_eq!(non_comment_changes(deleted), ["k/a.rs: let x = 1;"]);
        // A file of comments alone, added or deleted, is comment-only.
        let comments = "diff --git a/k/b.rs b/k/b.rs\nnew file mode 100644\n--- /dev/null\n\
                        +++ b/k/b.rs\n@@ -0,0 +1 @@\n+// note\n";
        assert_eq!(non_comment_changes(comments), [] as [String; 0]);
    }

    #[test]
    fn a_changed_line_that_looks_like_a_file_header_is_still_a_change()
    {
        // The removed line is `-- x` and the added one `++ y`: in the diff
        // they read `--- x` and `+++ y`, inside a hunk.
        let diff = "diff --git a/a.rs b/a.rs\n--- a/a.rs\n+++ b/a.rs\n@@ -1 +1 @@\n--- x\n+++ y\n";
        assert_eq!(non_comment_changes(diff), ["a.rs: -- x", "a.rs: ++ y"]);
    }

    #[test]
    fn a_binary_or_mode_change_is_not_comment_only()
    {
        let binary = "diff --git a/img/logo.png b/img/logo.png\nindex 1..2 100644\n\
                      Binary files a/img/logo.png and b/img/logo.png differ\n";
        assert_eq!(
            non_comment_changes(binary),
            ["img/logo.png: binary change (index 1..2 100644)"]
        );
        let mode = "diff --git a/run.sh b/run.sh\nold mode 100644\nnew mode 100755\n";
        assert_eq!(
            non_comment_changes(mode),
            ["run.sh: old mode 100644", "run.sh: new mode 100755"]
        );
    }

    fn words(list: &[&str]) -> Vec<String>
    {
        list.iter().map(|w| (*w).to_owned()).collect()
    }

    const PR_HEAD: &str = "0a82b0aa11112222333344445555666677778888";

    #[test]
    fn the_validated_head_is_the_first_word_that_names_a_commit()
    {
        // A run id of hash length comes first and names no commit.
        let candidates = words(&["41635544986", "0a82b0aa", "deadbeef"]);
        let is_commit = |w: &str| w != "41635544986";
        assert_eq!(
            classify_validated_head(&candidates, PR_HEAD, is_commit, |_| true),
            ValidatedHead::Head
        );
    }

    #[test]
    fn an_earlier_validated_head_must_be_on_the_branch()
    {
        let candidates = words(&["deadbeef"]);
        assert_eq!(
            classify_validated_head(&candidates, PR_HEAD, |_| true, |_| true),
            ValidatedHead::Earlier("deadbeef".to_owned())
        );
        assert_eq!(
            classify_validated_head(&candidates, PR_HEAD, |_| true, |_| false),
            ValidatedHead::OffBranch("deadbeef".to_owned())
        );
    }

    #[test]
    fn a_section_without_a_commit_states_no_validated_head()
    {
        assert_eq!(
            classify_validated_head(&[], PR_HEAD, |_| true, |_| true),
            ValidatedHead::Unstated
        );
        assert_eq!(
            classify_validated_head(&words(&["41635544986"]), PR_HEAD, |_| false, |_| true),
            ValidatedHead::Unknown
        );
    }

    #[test]
    fn an_earlier_validated_head_needs_a_stated_comment_only_delta()
    {
        let p = pat();
        let moved = Delta {
            moved: true,
            ..Delta::default()
        };
        // BODY's Validation section says later commits are comment-only.
        assert_eq!(delta_diags(&p, BODY, "deadbeef", &moved), [] as [Diag; 0]);
        let silent = "## Validation\nValidated at deadbeef.\n";
        assert_eq!(
            rules(&delta_diags(&p, silent, "deadbeef", &moved)),
            ["pr-validated-head"]
        );
        let found = delta_diags(
            &p,
            BODY,
            "deadbeef",
            &Delta {
                changes: words(&["k/a.rs: let x = 1;"]),
                embedded: words(&["docs/help.md"]),
                ..moved
            },
        );
        assert_eq!(rules(&found), ["pr-validated-head", "pr-validated-head"]);
        assert!(found[0].message.contains("k/a.rs: let x = 1;"));
        assert!(found[1].message.contains("docs/help.md"));
    }

    #[test]
    fn only_a_statement_that_something_is_documentation_or_comments_only_counts()
    {
        let p = pat();
        let says = |text: &str| states_documentation_only(&p, &format!("## Validation\n{text}\n"));
        for stated in [
            "Validated at deadbeef; later commits are comment-only.",
            "be84acec changes Markdown only.",
            "Since 113c378a, the PR's own change differs only in Markdown.",
            "7cd9af57 is documentation and comment only (scheduler.md).",
            "0a82b0aa changes only a rustdoc comment and Markdown.",
            "ebeeb808 adds a comment- and documentation-only commit.",
            "It is not owed again. be84acec, between the two, changes Markdown only.",
        ]
        {
            assert!(says(stated), "{stated}");
        }
        for unstated in [
            "Validated at deadbeef. No local host run is owed: the PR's changes outside \
             Markdown are all inert.",
            "The delta since deadbeef is not comment-only.",
            "The delta isn't Markdown-only.",
            "<validated head; for a documentation-only or comment-only delta since it, say \
             so;\neach local host run, or that none is owed and why>\nValidated at deadbeef.",
        ]
        {
            assert!(!says(unstated), "{unstated}");
        }
        assert!(!states_documentation_only(&p, "## Summary\ncomment-only\n"));
    }

    #[test]
    fn an_earlier_validated_head_with_only_an_inert_statement_is_an_error()
    {
        let moved = Delta {
            moved: true,
            ..Delta::default()
        };
        let inert = "## Validation\nValidated at deadbeef. None owed: the PR's changes \
                     outside Markdown are all inert.\n";
        assert_eq!(
            rules(&delta_diags(&pat(), inert, "deadbeef", &moved)),
            ["pr-validated-head"]
        );
    }

    /// A scratch repository for the checks that read history: `master` and
    /// a branch `pr` cut from it, built commit by commit.
    struct Repo
    {
        root: std::path::PathBuf,
    }

    impl Repo
    {
        fn new(name: &str) -> Repo
        {
            let root =
                std::env::temp_dir().join(format!("seraph-pr-check-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).unwrap();
            let repo = Repo { root };
            repo.git(&["init", "-q", "-b", "master"]);
            repo.git(&["config", "user.name", "Test"]);
            repo.git(&["config", "user.email", "test@example.com"]);
            repo.git(&["config", "commit.gpgsign", "false"]);
            repo.commit("a.rs", "fn a() {}\nlet x = 1;\n");
            repo.commit("b.rs", "fn b() {}\n");
            repo.git(&["checkout", "-q", "-b", "pr"]);
            repo
        }

        fn git(&self, args: &[&str]) -> String
        {
            git(&self.root, args).unwrap()
        }

        /// Write `text` to `file` and commit it on the current branch; the
        /// new head.
        fn commit(&self, file: &str, text: impl AsRef<[u8]>) -> String
        {
            std::fs::write(self.root.join(file), text).unwrap();
            self.git(&["add", file]);
            self.git(&["commit", "-q", "-m", &format!("test: {file}")]);
            self.head()
        }

        fn head(&self) -> String
        {
            self.git(&["rev-parse", "HEAD"]).trim().to_owned()
        }

        /// Merge `master` into `pr`; on a conflict, `resolve` gives each
        /// conflicted file's text.
        fn merge_master(&self, resolve: &[(&str, &str)]) -> String
        {
            self.git(&["checkout", "-q", "pr"]);
            if !git_ok(&self.root, &["merge", "-q", "--no-edit", "master"])
            {
                for (file, text) in resolve
                {
                    std::fs::write(self.root.join(file), text).unwrap();
                    self.git(&["add", file]);
                }
                self.git(&["commit", "-q", "--no-edit"]);
            }
            self.head()
        }

        fn on_master(&self, file: &str, text: &str)
        {
            self.git(&["checkout", "-q", "master"]);
            self.commit(file, text);
            self.git(&["checkout", "-q", "pr"]);
        }

        fn check(&self, validated: &str, note: &str) -> Vec<Diag>
        {
            let body = format!("## Validation\nValidated at {}{note}\n", short(validated));
            check_validated_head(&pat(), &self.root, &body, "master", &self.head()).unwrap()
        }
    }

    impl Drop for Repo
    {
        fn drop(&mut self)
        {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn a_validated_head_that_is_the_head_passes()
    {
        let repo = Repo::new("head");
        let validated = repo.commit("a.rs", "fn a() {}\nlet x = 2;\n");
        assert_eq!(repo.check(&validated, "."), [] as [Diag; 0]);
    }

    #[test]
    fn a_comment_only_delta_passes_when_the_body_says_so()
    {
        let repo = Repo::new("comment");
        let validated = repo.commit("a.rs", "fn a() {}\nlet x = 2;\n");
        repo.commit("a.rs", "// why\nfn a() {}\nlet x = 2;\n");
        assert_eq!(
            repo.check(&validated, "; later commits are comment-only."),
            [] as [Diag; 0]
        );
        assert_eq!(rules(&repo.check(&validated, ".")), ["pr-validated-head"]);
    }

    #[test]
    fn a_master_merge_without_a_conflict_leaves_the_validated_head_standing()
    {
        let repo = Repo::new("sync");
        let validated = repo.commit("a.rs", "fn a() {}\nlet x = 2;\n");
        repo.on_master("b.rs", "fn b() {}\nfn c() {}\n");
        repo.merge_master(&[]);
        assert_eq!(repo.check(&validated, "."), [] as [Diag; 0]);
        // master makes the PR's own change too: its diff shrinks, and no
        // conflict was resolved.
        repo.on_master("a.rs", "fn a() {}\nlet x = 2;\n");
        repo.merge_master(&[]);
        assert_eq!(repo.check(&validated, "."), [] as [Diag; 0]);
    }

    #[test]
    fn a_master_merge_and_a_later_code_commit_is_an_error()
    {
        let repo = Repo::new("sync-code");
        let validated = repo.commit("a.rs", "fn a() {}\nlet x = 2;\n");
        repo.on_master("b.rs", "fn b() {}\nfn c() {}\n");
        repo.merge_master(&[]);
        repo.commit("a.rs", "fn a() {}\nlet x = 3;\n");
        let found = repo.check(&validated, "; later commits are comment-only.");
        assert_ne!(found, [] as [Diag; 0]);
        assert!(found.iter().all(|d| d.rule == "pr-validated-head"));
        assert!(found.iter().any(|d| d.message.contains("let x = 3;")));
    }

    #[test]
    fn a_sync_that_resolved_a_conflict_in_code_owes_the_validation_again()
    {
        let repo = Repo::new("sync-conflict");
        let validated = repo.commit("a.rs", "fn a() {}\nlet x = 2;\n");
        repo.on_master("a.rs", "fn a() {}\nlet x = 3;\n");
        // The PR's own line stands, and the conflict was in code all the same.
        let synced = repo.merge_master(&[("a.rs", "fn a() {}\nlet x = 2;\n")]);
        let found = repo.check(&validated, ".");
        assert_eq!(rules(&found), ["pr-validated-sync"]);
        assert!(found[0].message.contains("a.rs"), "{found:?}");
        assert_eq!(repo.check(&synced, "."), [] as [Diag; 0]);
    }

    #[test]
    fn own_lines_reordered_after_a_sync_are_an_error()
    {
        let repo = Repo::new("sync-reorder");
        let validated = synced_then_changed(
            &repo,
            "a.rs",
            b"fn a() {}\nlet x = 1;\nlet y = 2;\nlet z = 3;\n",
            b"fn a() {}\nlet x = 1;\nlet z = 3;\nlet y = 2;\n",
        );
        let found = repo.check(&validated, "; later commits are comment-only.");
        assert_ne!(found, [] as [Diag; 0]);
        assert!(
            found.iter().all(|d| d.rule == "pr-validated-head"),
            "{found:?}"
        );
    }

    #[test]
    fn an_own_line_moved_after_a_sync_is_an_error()
    {
        // The PR adds one line, then moves it past a line it did not add:
        // its own change is the same line at both heads.
        let repo = Repo::new("sync-move");
        let validated = synced_then_changed(
            &repo,
            "a.rs",
            b"fn a() {}\nlet q = 0;\nlet x = 1;\n",
            b"fn a() {}\nlet x = 1;\nlet q = 0;\n",
        );
        let found = repo.check(&validated, "; later commits are comment-only.");
        assert_ne!(found, [] as [Diag; 0]);
        assert!(
            found.iter().all(|d| d.rule == "pr-validated-head"),
            "{found:?}"
        );
    }

    #[test]
    fn a_master_change_to_a_prs_file_is_not_the_prs_delta()
    {
        // master changes the PR's file away from the PR's lines; the PR's
        // own change is untouched, so the validated head stands.
        let repo = Repo::new("sync-same-file");
        let validated = repo.commit("a.rs", "fn a() {}\nlet x = 2;\n");
        repo.on_master("a.rs", "fn z() {}\nfn a() {}\nlet x = 1;\n");
        repo.merge_master(&[]);
        assert_eq!(repo.check(&validated, "."), [] as [Diag; 0]);
    }

    /// A branch validated after its own change to `file`, then synced with
    /// a `master` change to another file, then changed again to `after`: the
    /// validated head.
    fn synced_then_changed(repo: &Repo, file: &str, before: &[u8], after: &[u8]) -> String
    {
        let validated = repo.commit(file, before);
        repo.on_master("b.rs", "fn b() {}\nfn c() {}\n");
        repo.merge_master(&[]);
        repo.commit(file, after);
        validated
    }

    #[test]
    fn a_binary_change_after_a_sync_is_an_error()
    {
        let repo = Repo::new("sync-binary");
        let validated = synced_then_changed(&repo, "logo.bin", b"\0\x01\x02", b"\0\x01\x03");
        let found = repo.check(&validated, "; later commits are comment-only.");
        assert_ne!(found, [] as [Diag; 0]);
        assert!(found.iter().all(|d| d.rule == "pr-validated-head"));
        assert!(found.iter().any(|d| d.message.contains("binary change")));
    }

    #[test]
    fn an_indentation_change_after_a_sync_is_an_error()
    {
        let repo = Repo::new("sync-indent");
        let validated = synced_then_changed(&repo, "ci.yml", b"a:\n  b: 1\n", b"a:\n    b: 1\n");
        let found = repo.check(&validated, "; later commits are comment-only.");
        assert_ne!(found, [] as [Diag; 0]);
        assert!(found.iter().all(|d| d.rule == "pr-validated-head"));
        assert!(found.iter().any(|d| d.message.contains("b: 1")));
    }

    #[test]
    fn a_final_newline_added_after_a_sync_is_an_error()
    {
        let repo = Repo::new("sync-newline");
        let validated = synced_then_changed(&repo, "c.rs", b"fn c() {}", b"fn c() {}\n");
        let found = repo.check(&validated, "; later commits are comment-only.");
        assert_ne!(found, [] as [Diag; 0]);
        assert!(found.iter().all(|d| d.rule == "pr-validated-head"));
        assert!(
            found
                .iter()
                .any(|d| d.message.contains("no newline at end of file"))
        );
    }

    #[test]
    fn a_mode_change_to_an_added_file_after_a_sync_is_an_error()
    {
        let repo = Repo::new("sync-mode");
        let validated = repo.commit("run.sh", "# run\n");
        repo.on_master("b.rs", "fn b() {}\nfn c() {}\n");
        repo.merge_master(&[]);
        repo.git(&["update-index", "--chmod=+x", "run.sh"]);
        repo.git(&["commit", "-q", "-m", "test: chmod"]);
        let found = repo.check(&validated, "; later commits are comment-only.");
        assert_ne!(found, [] as [Diag; 0]);
        assert!(found.iter().all(|d| d.rule == "pr-validated-head"));
        assert!(found.iter().any(|d| d.message.contains("mode")));
    }

    #[test]
    fn a_file_of_comments_added_after_a_sync_is_comment_only()
    {
        let repo = Repo::new("sync-comment-file");
        let validated = repo.commit("a.rs", "fn a() {}\nlet x = 2;\n");
        repo.on_master("b.rs", "fn b() {}\nfn c() {}\n");
        repo.merge_master(&[]);
        repo.commit("d.rs", "// notes\n");
        assert_eq!(
            repo.check(&validated, "; later commits are comment-only."),
            [] as [Diag; 0]
        );
    }

    #[test]
    fn a_conflict_in_markdown_leaves_the_validated_head_standing()
    {
        let repo = Repo::new("sync-markdown-conflict");
        let validated = repo.commit("e.md", "notes\n");
        repo.on_master("e.md", "base\n");
        repo.merge_master(&[("e.md", "notes and base\n")]);
        assert_eq!(repo.check(&validated, "."), [] as [Diag; 0]);
    }

    #[test]
    fn markdown_in_any_letter_case_is_outside_the_delta()
    {
        let repo = Repo::new("upper-markdown");
        let validated = repo.commit("a.rs", "fn a() {}\nlet x = 2;\n");
        repo.commit("NOTES.MD", "Some notes.\n");
        assert_eq!(
            repo.check(&validated, "; later commits are Markdown-only."),
            [] as [Diag; 0]
        );
    }

    #[test]
    fn a_markdown_change_after_a_sync_needs_the_stated_delta()
    {
        let repo = Repo::new("sync-markdown");
        let validated = synced_then_changed(&repo, "notes.md", b"# A\n", b"# A\n\nMore.\n");
        assert_eq!(rules(&repo.check(&validated, ".")), ["pr-validated-head"]);
        assert_eq!(
            repo.check(&validated, "; later commits are Markdown-only."),
            [] as [Diag; 0]
        );
    }

    // Defect caught: an audit that stands over syncs alone kept over a change
    // of the PR's own, or over a sync whose conflict was in code.
    #[test]
    fn a_line_of_syncs_alone_is_told_from_the_prs_own_change()
    {
        let repo = Repo::new("own-line");
        let from = repo.commit("a.rs", "fn a() {}\nlet x = 2;\n");
        let line = |from: &str| {
            read_own_line(&repo.root, "master", from, &repo.head())
                .unwrap()
                .expect("on the line")
        };
        assert!(!line(&from).synced);
        assert!(line(&from).files.is_empty());
        repo.on_master("b.rs", "fn b() {}\nfn c() {}\n");
        repo.merge_master(&[]);
        assert!(line(&from).synced && line(&from).syncs_only());
        // What a fuzz run must still cover: the PR's own code, no sync's.
        assert!(line(&from).files.is_empty());
        let synced = repo.commit("a.rs", "// why\nfn a() {}\nlet x = 2;\n");
        assert!(!line(&from).syncs_only());
        assert!(line(&synced).syncs_only());
        repo.on_master("a.rs", "fn a() {}\nlet x = 3;\n");
        repo.merge_master(&[("a.rs", "// why\nfn a() {}\nlet x = 2;\n")]);
        assert!(line(&synced).synced && !line(&synced).syncs_only());
        assert_eq!(Vec::from_iter(line(&synced).files), ["a.rs"]);
        // A commit the head holds past a merge's second parent is not on the line.
        let master = repo.git(&["rev-parse", "master"]);
        assert_eq!(
            read_own_line(&repo.root, "master", master.trim(), &repo.head()).unwrap(),
            None
        );
    }

    // Defect caught: a Markdown or comment edit made in a sync's merge commit
    // taken for the base branch's change, so that an audit that never saw it
    // stands.
    #[test]
    fn a_document_changed_inside_a_clean_merge_is_the_prs_own_change()
    {
        let repo = Repo::new("sync-evil-markdown");
        let validated = repo.commit("notes.md", "# A\n");
        repo.on_master("b.rs", "fn b() {}\nfn c() {}\n");
        repo.git(&["merge", "-q", "--no-commit", "master"]);
        repo.commit("notes.md", "# A\n\nMore.\n");
        let line = read_own_line(&repo.root, "master", &validated, &repo.head())
            .unwrap()
            .expect("on the line");
        assert!(line.synced && !line.syncs_only());
        assert_eq!(rules(&repo.check(&validated, ".")), ["pr-validated-head"]);
    }

    // Defect caught: a code line edited in a sync's merge commit, where no
    // conflict stood, passed as the base branch's change.
    #[test]
    fn a_code_line_changed_inside_a_clean_merge_is_an_error()
    {
        let repo = Repo::new("sync-evil");
        let validated = repo.commit("a.rs", "fn a() {}\nlet x = 2;\n");
        repo.on_master("b.rs", "fn b() {}\nfn c() {}\n");
        repo.git(&["merge", "-q", "--no-commit", "master"]);
        repo.commit("a.rs", "fn a() {}\nlet x = 9;\n");
        let found = repo.check(&validated, ".");
        assert!(
            found.iter().any(|d| d.message.contains("let x = 9;")),
            "{found:?}"
        );
    }

    // Defect caught: a code line edited in the merge commit beside a resolved
    // conflict left out of what the PR changed, so that a run made before the
    // sync still covers it.
    #[test]
    fn a_change_beside_a_resolved_conflict_is_the_prs_own()
    {
        let repo = Repo::new("sync-conflict-evil");
        let validated = repo.commit("a.rs", "fn a() {}\nlet x = 2;\n");
        repo.on_master("a.rs", "fn a() {}\nlet x = 3;\n");
        assert!(!git_ok(
            &repo.root,
            &["merge", "-q", "--no-commit", "master"]
        ));
        std::fs::write(repo.root.join("a.rs"), "fn a() {}\nlet x = 5;\n").unwrap();
        repo.git(&["add", "a.rs"]);
        repo.commit("b.rs", "fn b() {}\nlet y = 9;\n");
        let line = read_own_line(&repo.root, "master", &validated, &repo.head())
            .unwrap()
            .expect("on the line");
        assert_eq!(Vec::from_iter(&line.files), ["a.rs", "b.rs"]);
        assert_eq!(line.conflicts.len(), 1);
        assert!(
            line.changes.iter().all(|c| c.starts_with("b.rs: ")),
            "{line:?}"
        );
        assert!(
            line.changes.iter().any(|c| c.contains("let y = 9;")),
            "{line:?}"
        );
    }

    // Defect caught: every path read empty on a host whose git prints no
    // prefixes, so that the PR's change owes nothing.
    #[test]
    fn a_hosts_diff_prefixes_change_no_path()
    {
        for (key, value) in [("diff.noprefix", "true"), ("diff.mnemonicPrefix", "true")]
        {
            let repo = Repo::new(key);
            repo.git(&["config", key, value]);
            let from = repo.commit("a.rs", "fn a() {}\nlet x = 2;\n");
            repo.commit("a.rs", "fn a() {}\nlet x = 3;\n");
            let line = read_own_line(&repo.root, "master", &from, &repo.head())
                .unwrap()
                .expect("on the line");
            assert_eq!(Vec::from_iter(line.files), ["a.rs"], "{key}");
        }
    }

    #[test]
    fn a_changed_file_a_build_embeds_is_build_input()
    {
        let embedded = crate::embeds::embedded_by(
            "tool/src/help.rs",
            "const HELP: &str = include_str!(\"../docs/help.md\");\n",
        );
        let names = "tool/docs/help.md\ntool/docs/other.md\n";
        assert_eq!(embedded_paths(names, &embedded), ["tool/docs/help.md"]);
        assert_eq!(embedded_paths(names, &[]), [] as [String; 0]);
        // A changed lib.rs beside a lib.rs that embeds another file is not
        // embedded: the name a line holds is not the file it embeds.
        let embedded = crate::embeds::embedded_by(
            "services/init/log-levels/src/lib.rs",
            "let c = include_str!(\"../../log-levels.conf\");\n",
        );
        assert_eq!(
            embedded_paths(
                "shared/ipc/src/lib.rs\nservices/init/log-levels.conf\n",
                &embedded
            ),
            ["services/init/log-levels.conf"]
        );
    }

    #[test]
    fn the_current_milestone_is_the_lowest_versioned_open_one()
    {
        let titles = [
            "v0.2.0".to_owned(),
            "v0.1.10".into(),
            "v0.1.9".into(),
            "backlog".into(),
        ];
        assert_eq!(current_milestone(&titles).as_deref(), Some("v0.1.9"));
        assert_eq!(current_milestone(&["backlog".to_owned()]), None);
    }

    fn issue(title: &str, body: &str, milestone: Option<&str>) -> Issue
    {
        Issue {
            number: 10,
            title: title.into(),
            body: body.into(),
            milestone: milestone.map(str::to_owned),
            closed: false,
        }
    }

    const DONE: &str = "## Acceptance\n- [x] a\n\n## Files\n- [ ] not a criterion\n";

    #[test]
    fn a_closed_issue_needs_every_acceptance_box_ticked()
    {
        let current = Some("v0.1.3");
        assert_eq!(
            check_closed_issue(&issue("xtask: a", DONE, current), current),
            [] as [Diag; 0]
        );
        let open = "## Acceptance\n- [x] a\n- [ ] b\n";
        assert_eq!(
            rules(&check_closed_issue(
                &issue("xtask: a", open, current),
                current
            )),
            ["issue-acceptance"]
        );
    }

    #[test]
    fn a_closed_issue_needs_the_current_milestone()
    {
        let current = Some("v0.1.3");
        assert_eq!(
            rules(&check_closed_issue(&issue("xtask: a", DONE, None), current)),
            ["issue-milestone"]
        );
        assert_eq!(
            rules(&check_closed_issue(
                &issue("xtask: a", DONE, Some("v0.1.4")),
                current
            )),
            ["issue-milestone"]
        );
        // With no versioned milestone open there is nothing to compare with.
        assert_eq!(
            check_closed_issue(&issue("xtask: a", DONE, None), None),
            [] as [Diag; 0]
        );
    }

    #[test]
    fn a_rolling_follow_up_issue_is_never_closed_by_a_pr()
    {
        let rolling = issue(
            "xtask: defects found by review",
            "## Acceptance\n- [x] a\n",
            Some("v0.1.3"),
        );
        assert_eq!(
            rules(&check_closed_issue(&rolling, Some("v0.1.3"))),
            ["pr-closes-rolling"]
        );
    }

    #[test]
    fn a_referenced_rolling_issue_is_the_open_one_of_the_current_milestone()
    {
        let title = "xtask: defects found by review";
        let current = Some("v0.1.5");
        // The open rolling Issue of the current milestone passes.
        assert_eq!(
            check_rolling_issue(&issue(title, "", current), current),
            [] as [Diag; 0]
        );
        // The closed one of the release before, which carries the same
        // title, is not the scope's rolling Issue any more.
        let mut earlier = issue(title, "", Some("v0.1.4"));
        earlier.closed = true;
        let found = check_rolling_issue(&earlier, current);
        assert_eq!(rules(&found), ["pr-refs-rolling"]);
        assert!(found[0].message.contains("closed"), "{}", found[0].message);
        // An open one of another milestone is refused as well.
        let found = check_rolling_issue(&issue(title, "", Some("v0.1.4")), current);
        assert_eq!(rules(&found), ["pr-refs-rolling"]);
        assert!(found[0].message.contains("v0.1.5"), "{}", found[0].message);
        // Any other Issue is not compared, whatever its state or milestone.
        let mut other = issue("xtask: a", "", Some("v0.1.4"));
        other.closed = true;
        assert_eq!(check_rolling_issue(&other, current), [] as [Diag; 0]);
    }

    #[test]
    fn an_item_marked_fixed_by_this_pr_must_be_ticked()
    {
        let body = "## Acceptance\n- [x] a (fixed by PR #7)\n- [ ] b (fixed by PR #7)\n\
                    - [ ] c (fixed by PR #8)\n- [ ] d\n";
        let found = check_referenced_issue(&issue("xtask: a", body, None), 7);
        assert_eq!(rules(&found), ["issue-marker-unticked"]);
        assert!(found[0].message.contains("- [ ] b"));
    }

    #[test]
    fn the_gate_needs_a_clean_merge_state_and_every_check_green()
    {
        let green: Value = json::parse(
            r#"{"mergeStateStatus":"CLEAN","statusCheckRollup":[
                {"name":"host-tests","status":"COMPLETED","conclusion":"SUCCESS"},
                {"name":"optional","status":"COMPLETED","conclusion":"SKIPPED"},
                {"context":"legacy","state":"SUCCESS"}]}"#,
        )
        .unwrap();
        assert_eq!(check_merge_state(&green), [] as [Diag; 0]);

        let red: Value = json::parse(
            r#"{"mergeStateStatus":"BEHIND","statusCheckRollup":[
                {"name":"host-tests","status":"IN_PROGRESS","conclusion":""},
                {"name":"validate","status":"COMPLETED","conclusion":"FAILURE"}]}"#,
        )
        .unwrap();
        assert_eq!(
            rules(&check_merge_state(&red)),
            ["gate-merge-state", "gate-checks", "gate-checks"]
        );

        let none: Value = json::parse(r#"{"mergeStateStatus":"CLEAN"}"#).unwrap();
        assert_eq!(rules(&check_merge_state(&none)), ["gate-checks"]);
    }

    #[test]
    fn a_head_that_contains_master_is_contained()
    {
        let repo = Repo::new("master-contained");
        repo.commit("a.rs", "fn a() {}\nlet x = 2;\n");
        repo.on_master("a.rs", "// master\nfn a() {}\nlet x = 1;\n");
        assert!(matches!(
            master_case(&repo.root, "master", &repo.head()).unwrap(),
            MasterCase::Overlap(_)
        ));
        let head = repo.merge_master(&[("a.rs", "// master\nfn a() {}\nlet x = 2;\n")]);
        assert_eq!(
            master_case(&repo.root, "master", &head).unwrap(),
            MasterCase::Contained
        );
    }

    #[test]
    fn master_changing_only_other_files_is_disjoint()
    {
        let repo = Repo::new("master-disjoint");
        let head = repo.commit("a.rs", "fn a() {}\nlet x = 2;\n");
        repo.on_master("b.rs", "fn b() {}\nfn c() {}\n");
        repo.on_master("d.rs", "fn d() {}\n");
        assert_eq!(
            master_case(&repo.root, "master", &head).unwrap(),
            MasterCase::Disjoint {
                behind: 2,
                files: 2
            }
        );
    }

    #[test]
    fn master_changing_a_file_of_the_pr_overlaps_even_in_a_comment()
    {
        let repo = Repo::new("master-overlap");
        let head = repo.commit("a.rs", "fn a() {}\nlet x = 2;\n");
        repo.on_master("b.rs", "fn b() {}\nfn c() {}\n");
        repo.on_master("a.rs", "// why\nfn a() {}\nlet x = 1;\n");
        assert_eq!(
            master_case(&repo.root, "master", &head).unwrap(),
            MasterCase::Overlap(vec!["a.rs".to_owned()])
        );
    }

    #[test]
    fn a_rename_on_master_of_a_file_of_the_pr_overlaps()
    {
        let repo = Repo::new("master-rename");
        let head = repo.commit("b.rs", "fn b() {}\nfn e() {}\n");
        repo.git(&["checkout", "-q", "master"]);
        repo.git(&["mv", "b.rs", "c.rs"]);
        repo.git(&["commit", "-q", "-m", "test: rename"]);
        repo.git(&["checkout", "-q", "pr"]);
        assert_eq!(
            master_case(&repo.root, "master", &head).unwrap(),
            MasterCase::Overlap(vec!["b.rs".to_owned()])
        );
    }

    #[test]
    fn a_file_the_pr_and_master_both_add_overlaps()
    {
        let repo = Repo::new("master-both-add");
        let head = repo.commit("n.rs", "fn n() {}\n");
        repo.on_master("n.rs", "fn n() -> u8 {\n    1\n}\n");
        assert_eq!(
            master_case(&repo.root, "master", &head).unwrap(),
            MasterCase::Overlap(vec!["n.rs".to_owned()])
        );
    }

    /// The commit whose run succeeded below the batches of these tests.
    const GREEN: Option<&str> = Some("g000000000");

    /// A batch over `states`, newest first, above `green`, the commit whose
    /// run succeeded (`None`: none within the cap); each merge's run id is
    /// 100 plus its place.
    fn batch_of(states: &[BaseCi], green: Option<&str>) -> Batch
    {
        Batch {
            merges: states
                .iter()
                .enumerate()
                .map(|(i, ci)| BatchMerge {
                    commit: format!("c{i}00000000"),
                    subject: format!("Merge pull request #{i} from x/y"),
                    run: Some(100 + i as u64),
                    ci: ci.clone(),
                })
                .collect(),
            green: green.map(str::to_owned),
        }
    }

    /// The batch of a tip whose run is in `ci`, above a green commit.
    fn tip_of(ci: &BaseCi) -> Batch
    {
        if *ci == BaseCi::Green
        {
            batch_of(&[], GREEN)
        }
        else
        {
            batch_of(std::slice::from_ref(ci), GREEN)
        }
    }

    fn failed_runs() -> [BaseCi; 2]
    {
        [
            BaseCi::Red {
                conclusion: "failure".to_owned(),
                at: "2026-11-24T12:40:05Z".to_owned(),
            },
            BaseCi::Unproven {
                conclusion: "cancelled".to_owned(),
                at: "2026-11-24T12:40:05Z".to_owned(),
            },
        ]
    }

    /// A repository whose PR and master both change `doc.md`, line 1 on
    /// master and line `pr_line` (1-based, of five) on the PR, master also
    /// changing `c.rs`; the PR head.
    fn markdown_overlap(name: &str, pr_line: usize) -> (Repo, String)
    {
        let repo = Repo::new(name);
        repo.git(&["checkout", "-q", "master"]);
        repo.commit("doc.md", "one\ntwo\nthree\nfour\nfive\n");
        repo.git(&["branch", "-q", "-f", "pr"]);
        repo.git(&["checkout", "-q", "pr"]);
        let mut lines = ["one", "two", "three", "four", "five"];
        lines[pr_line - 1] = "pr";
        let head = repo.commit("doc.md", lines.join("\n") + "\n");
        repo.on_master("doc.md", "master\ntwo\nthree\nfour\nfive\n");
        repo.on_master("c.rs", "fn c() {}\n");
        (repo, head)
    }

    // Defect caught: a PR held for a sync when master shares only Markdown
    // with it and the two merge clean, or let through when that Markdown
    // conflicts or master changed it before a release tag the composition
    // check reads from.
    #[test]
    fn a_markdown_only_overlap_merges_without_a_sync_when_the_trial_merge_is_clean()
    {
        let (repo, head) = markdown_overlap("master-md-clean", 5);
        let case = master_case(&repo.root, "master", &head).unwrap();
        assert_eq!(
            case,
            MasterCase::MarkdownOverlap {
                behind: 2,
                files: 2,
                shared: vec!["doc.md".to_owned()]
            }
        );
        let green = batch_of(&[], GREEN);
        let pass = check_master(&case, "MERGEABLE", Some(&green), None, "master", &head);
        assert_eq!(pass, [] as [Diag; 0]);
        let pending = batch_of(&[BaseCi::Pending], GREEN);
        let joins = check_master(&case, "MERGEABLE", Some(&pending), None, "master", &head);
        assert_eq!(joins, [] as [Diag; 0]);

        let (repo, head) = markdown_overlap("master-md-released", 5);
        repo.git(&["tag", "v0.0.1", "master"]);
        let case = master_case(&repo.root, "master", &head).unwrap();
        assert_eq!(
            case,
            MasterCase::MarkdownBeforeRelease {
                tag: "v0.0.1".to_owned(),
                shared: vec!["doc.md".to_owned()]
            }
        );
        let found = check_master(&case, "MERGEABLE", Some(&green), None, "master", &head);
        assert_eq!(rules(&found), ["gate-includes-master"]);
        let merge_base = repo.git(&["merge-base", "master", &head]);
        repo.git(&["tag", "-d", "v0.0.1"]);
        repo.git(&["tag", "v0.0.1", merge_base.trim()]);
        assert!(matches!(
            master_case(&repo.root, "master", &head).unwrap(),
            MasterCase::MarkdownOverlap { .. }
        ));

        let (repo, head) = markdown_overlap("master-md-conflict", 1);
        let case = master_case(&repo.root, "master", &head).unwrap();
        assert_eq!(
            case,
            MasterCase::MarkdownConflict(vec!["doc.md".to_owned()])
        );
        let found = check_master(&case, "MERGEABLE", Some(&green), None, "master", &head);
        assert_eq!(rules(&found), ["gate-includes-master"]);
        assert!(found[0].message.contains("sync"), "{}", found[0].message);
    }

    // Defect caught: a shared code file, or a shared Markdown file a build
    // embeds, let through because the other shared files are Markdown.
    #[test]
    fn a_shared_file_other_than_unembedded_markdown_still_owes_a_sync()
    {
        let (repo, _) = markdown_overlap("master-md-mixed", 5);
        let head_mixed = repo.commit("c.rs", "fn c() -> u8 {\n    2\n}\n");
        assert_eq!(
            master_case(&repo.root, "master", &head_mixed).unwrap(),
            MasterCase::Overlap(vec!["c.rs".to_owned()])
        );
        let (repo, head) = markdown_overlap("master-md-embedded", 5);
        repo.on_master(
            "lib.rs",
            "pub const DOC: &str = include_str!(\"doc.md\");\n",
        );
        let found = master_case(&repo.root, "master", &head).unwrap();
        assert_eq!(found, MasterCase::Overlap(vec!["doc.md".to_owned()]));
        let green = batch_of(&[], GREEN);
        assert_eq!(
            rules(&check_master(
                &found,
                "MERGEABLE",
                Some(&green),
                None,
                "master",
                &head
            )),
            ["gate-includes-master"]
        );
    }

    #[test]
    fn only_a_disjoint_mergeable_head_on_a_proven_master_passes_without_master()
    {
        let disjoint = MasterCase::Disjoint {
            behind: 1,
            files: 1,
        };
        let check = |case: &MasterCase, mergeable: &str, ci: Option<&BaseCi>| {
            let batch = ci.map(tip_of);
            check_master(
                case,
                mergeable,
                batch.as_ref(),
                None,
                "origin/master",
                "0123456789",
            )
        };
        let green = Some(&BaseCi::Green);
        assert_eq!(
            check(&MasterCase::Contained, "UNKNOWN", green),
            [] as [Diag; 0]
        );
        assert_eq!(check(&disjoint, "MERGEABLE", green), [] as [Diag; 0]);
        for mergeable in ["CONFLICTING", "UNKNOWN"]
        {
            let found = check(&disjoint, mergeable, green);
            assert_eq!(rules(&found), ["gate-includes-master"]);
            assert_eq!(found[0].message.contains("again"), mergeable == "UNKNOWN");
        }
        let [red, cancelled] = failed_runs();
        for ci in [red, cancelled, BaseCi::Unknown("no run".to_owned())]
        {
            assert_eq!(
                rules(&check(&disjoint, "MERGEABLE", Some(&ci))),
                ["gate-base-green"]
            );
        }
        assert_eq!(
            rules(&check(&disjoint, "MERGEABLE", None)),
            ["gate-base-green"]
        );
        let overlap = MasterCase::Overlap((0..7).map(|i| format!("f{i}.rs")).collect());
        let found = check(&overlap, "MERGEABLE", green);
        assert_eq!(rules(&found), ["gate-includes-master"]);
        assert!(
            found[0].message.contains("f4.rs, ..."),
            "{}",
            found[0].message
        );
        assert!(!found[0].message.contains("f5.rs"), "{}", found[0].message);
        assert_eq!(
            rules(&check(&MasterCase::MergeBases(2), "MERGEABLE", green)),
            ["gate-includes-master"]
        );
    }

    // Defect caught: a head that contains master merged on a CI run that
    // proved only its own side of a tip whose run then failed; or a head
    // refused although its run selected its cells after the tip's run
    // failed, and so proved the tip's change too.
    #[test]
    fn a_head_that_contains_a_failed_tip_merges_only_on_a_run_that_proved_it()
    {
        let check = |ci: Option<&BaseCi>, started: Option<&str>| {
            let batch = ci.map(tip_of);
            rules(&check_master(
                &MasterCase::Contained,
                "MERGEABLE",
                batch.as_ref(),
                started,
                "origin/master",
                "0123456789",
            ))
        };
        let pass: [&str; 0] = [];
        let blocked = ["gate-base-green"];
        let before = Some("2026-11-24T12:10:00Z");
        let after = Some("2026-11-24T12:50:00Z");
        // Green tip: the head's run and the tip's prove the combination.
        assert_eq!(check(Some(&BaseCi::Green), before), pass);
        assert_eq!(check(Some(&BaseCi::Green), None), pass);
        // Red or cancelled tip: only a head run that selected its cells after
        // it ended.
        for tip in &failed_runs()
        {
            assert_eq!(check(Some(tip), before), blocked, "{tip:?}");
            assert_eq!(check(Some(tip), None), blocked, "{tip:?}");
            assert_eq!(check(Some(tip), after), pass, "{tip:?}");
        }
        let batch = tip_of(&failed_runs()[0]);
        let found = check_master(
            &MasterCase::Contained,
            "MERGEABLE",
            Some(&batch),
            before,
            "origin/master",
            "0123456789",
        );
        assert!(found[0].message.contains("again"), "{}", found[0].message);
        // An unread state waits too.
        assert_eq!(
            check(Some(&BaseCi::Unknown("no run".to_owned())), after),
            blocked
        );
        assert_eq!(check(None, after), blocked);
    }

    // Defect caught: the fix of a red master tip refused although its run
    // selected its cells after the tip's run ended, from a base below the
    // tip, and so proved the cells the tip's run left unproven; or admitted on
    // a run that selected before the failure (docs/conventions.md § CI
    // Gating).
    #[test]
    fn the_fix_of_a_red_tip_merges_on_a_run_that_selected_after_it()
    {
        let check = |tip: &BaseCi, started: &str| {
            rules(&check_master(
                &MasterCase::Contained,
                "MERGEABLE",
                Some(&tip_of(tip)),
                Some(started),
                "origin/master",
                "0123456789",
            ))
        };
        for tip in failed_runs()
        {
            assert_eq!(
                check(&tip, "2026-11-24T12:50:00Z"),
                [] as [&str; 0],
                "{tip:?}"
            );
            assert_eq!(
                check(&tip, "2026-11-24T12:10:00Z"),
                ["gate-base-green"],
                "{tip:?}"
            );
        }
    }

    // Defect caught: a merge refused while the tip's run is pending although
    // the batch has room and no failed run (the one-merge-per-run wait), or
    // admitted into a full batch, past a failed run of the batch, or past a
    // run that could not be read; for a head that contains the tip as for
    // one disjoint from the batch.
    #[test]
    fn a_head_joins_a_pending_batch_below_the_cap_with_no_failed_run()
    {
        let disjoint = MasterCase::Disjoint {
            behind: 3,
            files: 3,
        };
        let after = Some("2026-11-24T12:50:00Z");
        for case in [&MasterCase::Contained, &disjoint]
        {
            let check = |batch: &Batch| {
                check_master(
                    case,
                    "MERGEABLE",
                    Some(batch),
                    after,
                    "origin/master",
                    "0123456789",
                )
            };
            // Room in the batch: one to three merges, pending or not started.
            for size in 1..BATCH_CAP
            {
                let mut states = vec![BaseCi::Pending; size];
                states[size - 1] = BaseCi::NoRun;
                assert_eq!(
                    check(&batch_of(&states, GREEN)),
                    [] as [Diag; 0],
                    "{case:?} {size}"
                );
            }
            // A full batch: no green run among its newest merges.
            let full = check(&batch_of(&vec![BaseCi::Pending; BATCH_CAP], None));
            assert_eq!(rules(&full), ["gate-base-green"], "{case:?}");
            assert!(full[0].message.contains("run 103"), "{}", full[0].message);
            // A run of the batch that finished without succeeding, below a
            // pending tip, refuses even a head run that selected after it.
            for failed in failed_runs()
            {
                let found = check(&batch_of(
                    &[BaseCi::Pending, failed, BaseCi::Pending],
                    GREEN,
                ));
                assert_eq!(rules(&found), ["gate-base-green"], "{case:?}");
                assert!(found[0].message.contains("c100000"), "{}", found[0].message);
                assert!(found[0].message.contains("run 100"), "{}", found[0].message);
            }
            // A run of the batch that could not be read.
            let unread = check(&batch_of(
                &[BaseCi::Pending, BaseCi::Unknown("gh failed".to_owned())],
                None,
            ));
            assert_eq!(rules(&unread), ["gate-base-green"], "{case:?}");
            assert!(unread[0].message.contains("again"), "{}", unread[0].message);
        }
    }

    // Defect caught: a batch taken from below the newest green run (a merge
    // it proved counted against the cap), a read past the cap or past a run
    // that could not be read, or a full batch taken for an open one.
    #[test]
    fn a_batch_is_the_merges_above_the_newest_green_run_up_to_the_cap()
    {
        let commits: Vec<(String, String)> = (0..6)
            .map(|i| (format!("c{i}"), format!("Merge pull request #{i} from x/y")))
            .collect();
        let walk = |states: &[BaseCi]| {
            let mut reads = 0;
            let batch = walk_batch(&commits, |commit| {
                reads += 1;
                let i: usize = commit[1..].parse().unwrap();
                (states[i].clone(), Some(i as u64))
            });
            (batch, reads)
        };
        let [failure, _] = failed_runs();
        let (closed, reads) = walk(&[BaseCi::Green, BaseCi::Pending, BaseCi::Pending]);
        assert_eq!(
            (closed.merges.len(), closed.green.as_deref(), reads),
            (0, Some("c0"), 1)
        );
        assert!(closed.describe("origin/master").starts_with("closed"));
        let (open, reads) = walk(&[
            BaseCi::Pending,
            failure.clone(),
            BaseCi::NoRun,
            BaseCi::Green,
        ]);
        assert_eq!(
            (open.merges.len(), open.green.as_deref(), reads),
            (3, Some("c3"), 4)
        );
        assert_eq!(open.merges[1].ci, failure);
        let line = open.describe("origin/master");
        assert!(line.starts_with("red: 3 of at most 4"), "{line}");
        assert!(
            line.contains("c0 #0 (pending), c1 #1 (failure), c2 #2 (no run)"),
            "{line}"
        );
        let (full, reads) = walk(&vec![BaseCi::Pending; 6]);
        assert_eq!(
            (full.merges.len(), full.green.as_deref(), reads),
            (BATCH_CAP, None, BATCH_CAP)
        );
        assert!(full.describe("origin/master").starts_with("full"));
        let (unread, reads) = walk(&[
            BaseCi::Pending,
            BaseCi::Unknown("gh failed".to_owned()),
            BaseCi::Green,
        ]);
        assert_eq!(
            (unread.merges.len(), unread.green.as_deref(), reads),
            (2, None, 2)
        );
        assert!(unread.describe("origin/master").starts_with("unread"));
    }

    // Defect caught: a merge of the batch that the head does not contain
    // left out of the files the head is compared with, or one that it
    // contains (a sync built the head with it) counted against it.
    #[test]
    fn a_batch_merge_the_head_lacks_counts_against_its_files_and_one_it_contains_does_not()
    {
        let repo = Repo::new("master-batch");
        repo.commit("a.rs", "fn a() {}\nlet x = 2;\n");
        repo.on_master("c.rs", "fn c() {}\n");
        repo.on_master("b.rs", "fn b() {}\nfn e() {}\n");
        repo.merge_master(&[]);
        let head = repo.commit("b.rs", "fn b() {}\nfn e() {}\nfn f() {}\n");
        repo.on_master("d.rs", "fn d() {}\n");
        assert_eq!(
            master_case(&repo.root, "master", &head).unwrap(),
            MasterCase::Disjoint {
                behind: 1,
                files: 1
            }
        );
        repo.on_master("a.rs", "fn a() {}\nlet x = 3;\n");
        assert_eq!(
            master_case(&repo.root, "master", &head).unwrap(),
            MasterCase::Overlap(vec!["a.rs".to_owned()])
        );
    }

    #[test]
    fn the_head_s_selection_is_its_newest_select_job()
    {
        let parse = |text: &str| -> Value { json::parse(text).unwrap() };
        // Attempt 1 selected at 12:10; attempt 2 re-ran the failed jobs alone
        // at 12:50, the page split between the two.
        let rerun_failed = parse(
            r#"[{"jobs":[{"name":"select","started_at":"2026-11-24T12:10:00Z"},
                         {"name":"kani","started_at":"2026-11-24T12:12:00Z"}]},
                {"jobs":[{"name":"kani","started_at":"2026-11-24T12:50:00Z"}]}]"#,
        );
        assert_eq!(
            head_selected(&rerun_failed).as_deref(),
            Some("2026-11-24T12:10:00Z")
        );
        // A re-run of every job selected again.
        let rerun_all = parse(
            r#"[{"jobs":[{"name":"select","started_at":"2026-11-24T12:10:00Z"},
                         {"name":"select","started_at":"2026-11-24T12:50:00Z"},
                         {"name":"kani","started_at":"2026-11-24T12:55:00Z"}]}]"#,
        );
        assert_eq!(
            head_selected(&rerun_all).as_deref(),
            Some("2026-11-24T12:50:00Z")
        );
        assert_eq!(head_selected(&parse("[]")), None);
        assert_eq!(
            head_selected(&parse(r#"[{"jobs":[{"name":"select","started_at":""}]}]"#)),
            None
        );
    }

    /// A run of the proofs as `gh run list` gives it.
    fn proof_run(id: u64, commit: &str, status: &str, conclusion: &str, attempt: u64) -> String
    {
        format!(
            r#"{{"databaseId":{id},"headSha":"{commit}","status":"{status}",
            "conclusion":"{conclusion}","updatedAt":"2026-12-29T10:00:00Z","attempt":{attempt}}}"#
        )
    }

    fn proof_runs_in(runs: &[String], earlier: Option<&str>) -> ProofRuns
    {
        let parse = |text: &str| -> Value { json::parse(text).unwrap() };
        proof_runs_of(&parse(&format!("[{}]", runs.join(","))), |_, _| {
            earlier.map(parse)
        })
    }

    // Defect caught: a failed run of the proofs passed without a warning, a
    // cancelled or pending one hiding the failure before it, or a green one
    // read as the tip's although merges followed it.
    #[test]
    fn the_newest_proof_verdict_is_named_and_a_failed_one_warned_of()
    {
        let (tip, old) = ("a".repeat(40), "b".repeat(40));
        let failed = proof_run(7, &old, "completed", "failure", 1);
        let cancelled = proof_run(8, &tip, "completed", "cancelled", 1);
        let pending = proof_run(9, &tip, "queued", "", 1);
        let jobs = ["kani / prove (kernel 1/1)".to_owned(), "fuzz".to_owned()];

        let runs = proof_runs_in(&[pending.clone(), cancelled.clone(), failed], None);
        let (line, warning) = describe_proof_runs(&runs, Some(4), &jobs, "master");
        assert!(line.contains("run 7's: failure, at bbbb"), "{line}");
        assert!(
            line.contains("4 merge(s) of master behind its tip"),
            "{line}"
        );
        assert!(line.contains("run 9 of aaaa"), "{line}");
        let warning = warning.unwrap();
        assert_eq!(warning.rule, "gate-proof-run");
        assert_eq!(warning.level, Level::Warning);
        for part in ["bbbb", "kani / prove (kernel 1/1), fuzz", "4 merge(s)"]
        {
            assert!(
                warning.message.contains(part),
                "{part}: {}",
                warning.message
            );
        }

        // A run in progress, the run a newer push replaced while it waited, and
        // the newest one waiting.
        let running = proof_run(5, &old, "in_progress", "", 1);
        let red = proof_run(4, &old, "completed", "failure", 1);
        let runs = proof_runs_in(&[pending.clone(), cancelled.clone(), running, red], None);
        let (line, warning) = describe_proof_runs(&runs, Some(9), &jobs, "master");
        assert!(line.contains("run 4's: failure"), "{line}");
        assert!(
            line.ends_with(
                "; run 9 of aaaaaaaa has not finished; run 5 of bbbbbbbb has not finished"
            ),
            "{line}"
        );
        assert!(warning.is_some());

        let green = proof_run(6, &old, "completed", "success", 1);
        let runs = proof_runs_in(&[cancelled.clone(), green], None);
        let (line, warning) = describe_proof_runs(&runs, Some(2), &[], "master");
        assert!(
            line.contains("success") && line.contains("2 merge(s)"),
            "{line}"
        );
        assert_eq!(warning, None);

        for (runs, unfinished) in [
            (vec![], false),
            (vec![cancelled], false),
            (vec![pending], true),
        ]
        {
            let (line, warning) =
                describe_proof_runs(&proof_runs_in(&runs, None), None, &[], "master");
            assert!(
                line.contains("no run of kani-fuzz.yml on master has a verdict"),
                "{line}"
            );
            assert_eq!(line.contains("has not finished"), unfinished, "{line}");
            assert_eq!(warning, None);
        }
    }

    // Defect caught: a re-run in progress hiding the failure it repeats, or its
    // failed jobs, which the attempt in progress has no conclusion of.
    #[test]
    fn a_re_run_of_the_proofs_keeps_the_failure_before_it()
    {
        let rerun = [proof_run(7, "c", "in_progress", "", 2)];
        let failed = r#"{"conclusion":"failure","updated_at":"2026-12-29T09:00:00Z"}"#;
        let runs = proof_runs_in(&rerun, Some(failed));
        assert!(matches!(
            runs.verdict,
            Some(ProofRun {
                id: 7,
                ci: BaseCi::Red { .. },
                ..
            })
        ));
        assert_eq!(
            runs.verdict.unwrap().jobs(),
            "repos/{owner}/{repo}/actions/runs/7/attempts/1/jobs?per_page=100"
        );
        assert_eq!(proof_runs_in(&rerun, None).verdict, None);
        let finished = proof_run(7, "c", "completed", "failure", 2);
        let runs = proof_runs_in(&[finished], None);
        assert_eq!(runs.verdict.unwrap().attempt, 2);
    }

    // Defect caught: a job that passed, was skipped or was cancelled named as
    // failed, or a failed one of a later page left out.
    #[test]
    fn the_failed_jobs_are_those_that_failed_or_timed_out()
    {
        let pages = json::parse(
            r#"[{"jobs":[{"name":"plan","conclusion":"success"},
                {"name":"prove (elf 1/3)","conclusion":"timed_out"},
                {"name":"prove (elf 2/3)","conclusion":"cancelled"}]},
               {"jobs":[{"name":"fuzz","conclusion":"failure"},
                {"name":"skipped","conclusion":"skipped"},
                {"name":"running","conclusion":null}]}]"#,
        )
        .unwrap();
        assert_eq!(failed_jobs(&pages), ["prove (elf 1/3)", "fuzz"]);
    }

    /// A passing run at `commit` of the harness or fuzz target `name`.
    fn local_run(nanos: u64, kind: Kind, commit: &str, name: &str) -> Record
    {
        let mut record = crate::run_record::tests::boot(nanos, commit);
        record.kind = kind;
        record.parts[0].name = name.to_owned();
        record.parts[0].count = (kind == Kind::Fuzz).then_some(fuzz::DEFAULT_RUNS);
        record
    }

    fn owed_proof(package: &str, path: &str) -> proof_runs::Owed
    {
        proof_runs::Owed {
            package: package.to_owned(),
            path: path.to_owned(),
            name: path.rsplit("::").next().unwrap().to_owned(),
            why: "changed".to_owned(),
            sharing: 1,
        }
    }

    // Defect caught: an owed proof run taken as made from a harness that only
    // shares its name's end, from another crate, from a run that failed, or
    // from a commit whose harness is not the head's.
    #[test]
    fn an_owed_proof_run_is_a_recorded_pass_of_the_harness_as_the_head_has_it()
    {
        let path = "decl::proofs::every_builder";
        let owed = [owed_proof("binding", path)];
        let check = |runs: &[Record], changed: &[proof_runs::Owed]| {
            let changed = |commit: &str| {
                Ok(
                    if commit == "new"
                    {
                        Vec::new()
                    }
                    else
                    {
                        changed.to_vec()
                    },
                )
            };
            rules(&check_proof_runs(&owed, runs, changed).unwrap())
                .iter()
                .map(|rule| (*rule).to_owned())
                .collect::<Vec<String>>()
        };
        let run = |commit: &str, name: &str| local_run(1, Kind::Proof, commit, name);
        let missing = ["pr-proof-runs"];
        assert_eq!(check(&[], &[]), missing);
        assert_eq!(
            check(&[run("new", &format!("binding {path}"))], &[]),
            [""; 0]
        );
        assert_eq!(
            check(&[run("new", &format!("binding a::{path}"))], &[]),
            [""; 0]
        );
        assert_eq!(
            check(&[run("new", &format!("binding a{path}"))], &[]),
            missing
        );
        assert_eq!(check(&[run("new", &format!("other {path}"))], &[]), missing);
        let old = run("old", &format!("binding {path}"));
        assert_eq!(check(std::slice::from_ref(&old), &[]), [""; 0]);
        assert_eq!(check(std::slice::from_ref(&old), &owed), missing);
        let mut failed = run("new", &format!("binding {path}"));
        failed.parts[0].outcome = "FAILED".to_owned();
        assert_eq!(check(std::slice::from_ref(&failed), &[]), missing);
        assert_eq!(check(&[failed, old], &[]), [""; 0]);
    }

    // Defect caught: a harness of the kernel's RISC-V encodings owed by a path
    // that is not the end of the one Kani's run of it is recorded under.
    #[test]
    fn a_recorded_run_of_a_harness_in_a_path_source_is_its_own()
    {
        const EMPTY: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let owed: Vec<proof_runs::Owed> = proof_runs::owed(root, EMPTY, Tree::Work)
            .unwrap()
            .into_iter()
            .filter(|o| o.why.ends_with("arch/riscv64/encoding.rs"))
            .collect();
        assert_ne!(owed.len(), 0);
        let runs: Vec<Record> = owed
            .iter()
            .zip(1..)
            .map(|(o, at)| {
                let kani = format!("{} arch::riscv64_encoding::proofs::{}", o.package, o.name);
                local_run(at, Kind::Proof, "new", &kani)
            })
            .collect();
        assert_eq!(
            check_proof_runs(&owed, &runs, |_| Ok(Vec::new())).unwrap(),
            Vec::new()
        );
    }

    // Defect caught: one run taken for two harnesses the selection cannot tell
    // apart.
    #[test]
    fn harnesses_that_share_a_path_owe_as_many_proofs()
    {
        // The change need not owe both: a proof of the other is none of it.
        let owed = [proof_runs::Owed {
            sharing: 2,
            ..owed_proof("ipc", "proofs::trips")
        }];
        let none = |_: &str| Ok(Vec::new());
        let one = local_run(1, Kind::Proof, "new", "ipc log::proofs::trips");
        let two = local_run(2, Kind::Proof, "new", "ipc reply::proofs::trips");
        let left = check_proof_runs(&owed, std::slice::from_ref(&one), none).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(
            check_proof_runs(&owed, &[one, two], none).unwrap(),
            Vec::new()
        );
    }

    // Defect caught: a fuzz run the change owes left out of the gate, made for
    // fewer executions, or made before a change that reaches the target; and a
    // failure excused by an Issue the body names elsewhere.
    #[test]
    fn an_owed_fuzz_run_is_a_recorded_pass_that_covers_the_head()
    {
        let pat = pat();
        let owed = [("gpt".to_owned(), "changed".to_owned())];
        let check = |runs: &[Record], body: &str| -> Vec<Level> {
            let since = |commit: &str| {
                Ok(
                    if commit == "new"
                    {
                        Vec::new()
                    }
                    else
                    {
                        vec!["gpt".to_owned()]
                    },
                )
            };
            let diags = check_fuzz_runs(&pat, &owed, runs, body, since).unwrap();
            diags.iter().map(|diag| diag.level).collect()
        };
        let run = |commit: &str, name: &str| local_run(1, Kind::Fuzz, commit, name);
        let excuse = "## Validation\n\n`gpt` fails on #12, as on master.\n";
        assert_eq!(check(&[], ""), [Level::Error]);
        assert_eq!(check(&[], excuse), [Level::Error]);
        assert_eq!(check(&[run("new", "gpt")], ""), []);
        assert_eq!(check(&[run("new", "fat")], ""), [Level::Error]);
        assert_eq!(check(&[run("old", "gpt")], ""), [Level::Error]);
        let mut short = run("new", "gpt");
        short.parts[0].count = Some(fuzz::DEFAULT_RUNS - 1);
        assert_eq!(check(&[short], ""), [Level::Error]);
        let mut failed = run("new", "gpt");
        failed.parts[0].outcome = "FAIL".to_owned();
        let failed = [failed];
        assert_eq!(check(&failed, ""), [Level::Error]);
        assert_eq!(check(&failed, excuse), [Level::Warning]);
        let elsewhere = "## Summary\n\n`gpt` #12\n\n## Validation\n\nx\n";
        assert_eq!(check(&failed, elsewhere), [Level::Error]);
        let another = "## Validation\n\n`gpt-app` fails on #12, as on master.\n";
        assert_eq!(check(&failed, another), [Level::Error]);
    }

    // Defect caught: a report edited by hand, or not refreshed after a run,
    // passed; and a failed run that no one is told of.
    #[test]
    fn the_body_holds_the_runs_report_as_the_records_give_it()
    {
        let report = Report::default();
        let body = format!("## Validation\n\n{}", report.block());
        assert_eq!(check_runs_report(&report, &body), Vec::new());
        assert_eq!(
            check_runs_report(&report, &body.replace('\n', "\r\n")),
            Vec::new()
        );
        assert_eq!(
            rules(&check_runs_report(&report, "## Validation\n")),
            ["pr-runs-report"]
        );
        let mut failed = local_run(1, Kind::Boot, "new", "run 1");
        failed.outcome = "FAIL".to_owned();
        failed.parts[0].outcome = "FAIL".to_owned();
        let later = Report::of(&["new"], vec![failed]);
        let diags = check_runs_report(&later, &body);
        assert_eq!(rules(&diags), ["pr-runs-report", "pr-runs-failed"]);
        assert_eq!(
            [diags[0].level, diags[1].level],
            [Level::Error, Level::Warning]
        );
        let body = format!("## Validation\n\n{}", later.block());
        assert_eq!(rules(&check_runs_report(&later, &body)), ["pr-runs-failed"]);
    }

    #[test]
    fn the_base_ci_is_the_newest_run_of_the_tip()
    {
        let parse = |text: &str| -> Value { json::parse(text).unwrap() };
        assert_eq!(
            base_ci(
                &parse(
                    r#"[{"workflowName":"build-test","status":"completed","conclusion":"success"},
                    {"workflowName":"build-test","status":"completed","conclusion":"failure"}]"#
                ),
                None
            ),
            BaseCi::Green
        );
        assert_eq!(
            base_ci(
                &parse(
                    r#"[{"workflowName":"build-test","status":"completed","conclusion":"failure","updatedAt":"2026-11-24T12:40:05Z"}]"#
                ),
                None
            ),
            BaseCi::Red {
                conclusion: "failure".to_owned(),
                at: "2026-11-24T12:40:05Z".to_owned()
            }
        );
        assert_eq!(
            base_ci(
                &parse(r#"[{"workflowName":"build-test","status":"in_progress","conclusion":""}]"#),
                None
            ),
            BaseCi::Pending
        );
        assert!(matches!(
            base_ci(
                &parse(
                    r#"[{"workflowName":"build-test","status":"completed","conclusion":"cancelled"}]"#
                ),
                None
            ),
            BaseCi::Unproven { .. }
        ));
        assert_eq!(base_ci(&parse("[]"), None), BaseCi::NoRun);
    }

    // Defect caught: the gate reading kani-fuzz.yml's run of master's tip,
    // which runs on the same push and gates nothing, as master's CI, so a
    // proof or a fuzz target pending or failed there holds every merge; or a
    // pull request's rollup judging a check of that workflow.
    #[test]
    fn the_gate_reads_the_build_test_run_alone()
    {
        let parse = |text: &str| -> Value { json::parse(text).unwrap() };
        for (status, conclusion) in [
            ("in_progress", ""),
            ("queued", ""),
            ("completed", "failure"),
            ("completed", "cancelled"),
        ]
        {
            let runs = parse(&format!(
                r#"[{{"workflowName":"kani-fuzz","status":"{status}","conclusion":"{conclusion}",
                "updatedAt":"2026-11-24T12:45:00Z","databaseId":9}},
                {{"workflowName":"build-test","status":"completed","conclusion":"success",
                "updatedAt":"2026-11-24T12:40:00Z","databaseId":8}}]"#
            ));
            assert_eq!(base_ci(&runs, None), BaseCi::Green, "{status} {conclusion}");
            assert_eq!(
                own_runs(&runs)
                    .first()
                    .and_then(|run| run["databaseId"].as_u64()),
                Some(8)
            );
            let batch = walk_batch(&[("c2".to_owned(), "s".to_owned())], |_| {
                (base_ci(&runs, None), Some(8))
            });
            for case in [
                MasterCase::Contained,
                MasterCase::Disjoint {
                    behind: 1,
                    files: 1,
                },
            ]
            {
                assert_eq!(
                    check_master(
                        &case,
                        "MERGEABLE",
                        Some(&batch),
                        Some("2026-11-24T12:00:00Z"),
                        "origin/master",
                        "0123456789",
                    ),
                    [] as [Diag; 0],
                    "{status} {conclusion} {case:?}"
                );
            }
            // The tip's kani-fuzz run alone reads as no run of its CI.
            let alone = parse(&format!(
                r#"[{{"workflowName":"kani-fuzz","status":"{status}","conclusion":"{conclusion}"}}]"#
            ));
            assert_eq!(
                base_ci(&alone, None),
                BaseCi::NoRun,
                "{status} {conclusion}"
            );
        }
        // A run that names no workflow is not read as master's CI.
        assert_eq!(
            base_ci(
                &parse(r#"[{"status":"completed","conclusion":"success"}]"#),
                None
            ),
            BaseCi::NoRun
        );
        // The PR's rollup leaves out a check of kani-fuzz.yml, failed or
        // pending.
        let rollup = parse(
            r#"{"mergeStateStatus":"CLEAN","statusCheckRollup":[
                {"name":"summary","workflowName":"build-test","status":"COMPLETED","conclusion":"SUCCESS"},
                {"name":"kani-result","workflowName":"kani-fuzz","status":"COMPLETED","conclusion":"FAILURE"},
                {"name":"fuzz","workflowName":"kani-fuzz","status":"IN_PROGRESS","conclusion":""}]}"#,
        );
        assert_eq!(check_merge_state(&rollup), [] as [Diag; 0]);
        // gh is asked for the field the filter reads, of build-test.yml's runs.
        assert_eq!(BASE_WORKFLOW, "build-test.yml");
        let workflow = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../.github/workflows/build-test.yml"),
        )
        .unwrap();
        assert!(workflow.contains(&format!("\nname: {BASE_WORKFLOW_NAME}\n")));
        let ungated = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../.github/workflows/kani-fuzz.yml"),
        )
        .unwrap();
        assert!(ungated.contains(&format!("\nname: {UNGATED_WORKFLOW_NAME}\n")));
    }

    // Defect caught: a re-run of a red or cancelled tip read as pending, so
    // the gate admits under the pending-tip rule the merges the red-tip rule
    // refuses while the failed run re-runs.
    #[test]
    fn a_re_run_keeps_its_earlier_attempt_s_verdict_until_it_concludes()
    {
        let parse = |text: &str| -> Value { json::parse(text).unwrap() };
        let rerun = parse(
            r#"[{"workflowName":"build-test","status":"in_progress","conclusion":"","attempt":2}]"#,
        );
        let red = parse(
            r#"{"status":"completed","conclusion":"failure","updated_at":"2026-11-24T12:40:05Z"}"#,
        );
        assert_eq!(
            base_ci(&rerun, Some(&red)),
            BaseCi::Red {
                conclusion: "failure".to_owned(),
                at: "2026-11-24T12:40:05Z".to_owned()
            }
        );
        let cancelled =
            parse(r#"{"status":"completed","conclusion":"cancelled","updated_at":"t"}"#);
        assert!(matches!(
            base_ci(&rerun, Some(&cancelled)),
            BaseCi::Unproven { .. }
        ));
        let green = parse(r#"{"status":"completed","conclusion":"success","updated_at":"t"}"#);
        assert_eq!(base_ci(&rerun, Some(&green)), BaseCi::Pending);
        assert!(matches!(base_ci(&rerun, None), BaseCi::Unknown(_)));
        // The red-tip rule then refuses a contained head that selected its
        // cells before the failure.
        let batch = walk_batch(&[("c1".to_owned(), "s".to_owned())], |_| {
            (base_ci(&rerun, Some(&red)), None)
        });
        assert_eq!(
            check_contained(Some(&batch), Some("2026-11-24T12:30:00Z"), "master").len(),
            1
        );
    }

    #[test]
    fn a_stale_base_ref_is_an_error()
    {
        assert_eq!(
            check_base_fresh("origin/master", "abc", "abc"),
            [] as [Diag; 0]
        );
        assert_eq!(
            rules(&check_base_fresh("origin/master", "abc", "def")),
            ["gate-base-fresh"]
        );
    }

    /// The leading lines of the five PR bodies that carried `gh` 2.105's
    /// hint block, as each body's edit history on GitHub holds them: the
    /// block, then the body's own first lines.
    const HINT_BODIES: [(u64, &str); 5] = [
        (1446, include_str!("pr_check/tool-output/pr1446.txt")),
        (1562, include_str!("pr_check/tool-output/pr1562.txt")),
        (1568, include_str!("pr_check/tool-output/pr1568.txt")),
        (1574, include_str!("pr_check/tool-output/pr1574.txt")),
        (1581, include_str!("pr_check/tool-output/pr1581.txt")),
    ];

    /// Where the `pr-tool-output` errors of `body` stand.
    fn tool_output_errors(body: &str) -> Vec<String>
    {
        check_body(&pat(), body)
            .iter()
            .filter(|d| d.rule == "pr-tool-output")
            .map(|d| d.at.clone())
            .collect()
    }

    #[test]
    fn each_body_that_carried_the_gh_hint_block_fails_at_its_lines()
    {
        for (pr, fixture) in HINT_BODIES
        {
            assert!(fixture.starts_with("hint: "), "#{pr}");
            assert!(fixture.contains(&format!("/pull/{pr} ")), "#{pr}");
            let block: Vec<(usize, ToolOutput)> =
                (3..=8).map(|line| (line, ToolOutput::HintBlock)).collect();
            let mut expected = vec![(1, ToolOutput::Hint), (2, ToolOutput::EventListen)];
            expected.extend(block);
            assert_eq!(tool_output_lines(fixture), expected, "#{pr}");
            let at: Vec<String> = (1..=8).map(|line| format!("body:{line}")).collect();
            assert_eq!(tool_output_errors(fixture), at, "#{pr}");
        }
    }

    #[test]
    fn the_hint_block_fails_anywhere_in_the_body()
    {
        let (_, fixture) = HINT_BODIES[0];
        let body = format!("{BODY}{fixture}");
        let first = BODY.lines().count().saturating_add(1);
        let at: Vec<String> = (first..first.saturating_add(8))
            .map(|line| format!("body:{line}"))
            .collect();
        assert_eq!(tool_output_errors(&body), at);
        assert_eq!(tool_output_errors(BODY), Vec::<String>::new());
    }

    #[test]
    fn the_hint_block_quoted_in_a_fence_passes()
    {
        let (_, fixture) = HINT_BODIES[2];
        for fence in ["```", "~~~", "```text"]
        {
            let close = &fence[..3];
            let body = format!("{BODY}{fence}\n{fixture}{close}\n");
            assert!(tool_output_errors(&body).is_empty(), "{fence}");
        }
        // An unclosed fence holds the rest of the body.
        assert_eq!(
            tool_output_errors(&format!("{BODY}```\n{fixture}")),
            Vec::<String>::new()
        );
    }

    #[test]
    fn each_line_of_the_class_fails_alone_and_prose_about_it_passes()
    {
        let failing = [
            (
                "hint: Updates were rejected because the remote contains work",
                ToolOutput::Hint,
            ),
            ("hint:", ToolOutput::Hint),
            (
                "gh event listen --resource https://github.com/o/r/pull/7",
                ToolOutput::EventListen,
            ),
            ("\tgh event listen", ToolOutput::EventListen),
            (
                "    Finished `dev` profile [optimized] target(s) in 0.03s",
                ToolOutput::CargoStatus,
            ),
            (
                "     Running `target/debug/xtask orch state`",
                ToolOutput::CargoStatus,
            ),
            (
                "   Compiling xtask v0.1.0 (/src/xtask)",
                ToolOutput::CargoStatus,
            ),
        ];
        for (line, kind) in failing
        {
            assert_eq!(tool_output_lines(line), [(1, kind)], "{line:?}");
        }
        let passing = [
            " hint: an indented hint is prose",
            "- hint: a list item is prose",
            "Hint: capitalized",
            "A hint: in a sentence",
            "Wait with `gh event listen --resource <url>` instead of polling.",
            "- `gh event listen` waits for one event",
            "gh event listener",
            "Finished `dev` profile, at column 0",
            "  Finished at two columns",
            "    Requires the verb set",
            "    Running at four columns, one short of cargo's",
        ];
        for line in passing
        {
            assert!(tool_output_lines(line).is_empty(), "{line:?}");
        }
    }

    #[test]
    fn an_issue_body_with_tool_output_fails_naming_the_line()
    {
        let (_, fixture) = HINT_BODIES[3];
        let issue = Issue {
            number: 9,
            body: format!("## Summary\nText.\n{fixture}"),
            ..Issue::default()
        };
        let found = check_issue_body(&issue);
        assert_eq!(rules(&found), ["issue-tool-output"; 8]);
        assert!(found.iter().all(|d| d.at == "#9"));
        assert!(
            found[0].message.starts_with("line 3 "),
            "{}",
            found[0].message
        );
        assert!(
            found[7].message.starts_with("line 10 "),
            "{}",
            found[7].message
        );
        let clean = Issue {
            body: BODY.to_owned(),
            ..issue
        };
        assert_eq!(rules(&check_issue_body(&clean)), Vec::<&str>::new());
    }

    #[test]
    fn a_hint_block_counts_to_its_end_and_no_further()
    {
        // Every line of the block is named at once, and up to its end.
        let (_, fixture) = HINT_BODIES[1];
        let lines: Vec<(usize, ToolOutput)> = tool_output_lines(fixture);
        assert_eq!(lines.len(), 8);
        assert!(lines.iter().all(|(line, _)| *line <= 8), "{lines:?}");
        // A body that removed the `hint:` line alone still fails at every
        // line left of the block: the command line opens it too.
        let trimmed: String = fixture.lines().skip(1).flat_map(|l| [l, "\n"]).collect();
        let mut expected = vec![(1, ToolOutput::EventListen)];
        expected.extend((2..=7).map(|line| (line, ToolOutput::HintBlock)));
        assert_eq!(tool_output_lines(&trimmed), expected);
        // The block ends at a blank line: an indented line after it is prose.
        let text = "hint: advice\n  - more advice\n\n  an indented paragraph\n";
        assert_eq!(
            tool_output_lines(text),
            [(1, ToolOutput::Hint), (2, ToolOutput::HintBlock)]
        );
        // Indented lines with no `hint:` line before them are prose.
        assert_eq!(
            tool_output_lines("Text.\n  - an item's continuation\n"),
            Vec::<(usize, ToolOutput)>::new()
        );
    }
}
