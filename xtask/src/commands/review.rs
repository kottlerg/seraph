// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/review.rs

//! `review-ledger`: the saved run records of a pull request's pre-merge
//! review (`target/xtask/review/pr<N>/<mode>-<head>.json`) and of a release
//! review (`target/xtask/review/release-v<X.Y.Z>/`).
//!
//! For a pull request it validates each record against the record shape
//! (xtask/README.md § `cargo xtask review-ledger`), so the ledger and the
//! merge gate read what they expect, and builds `ledger.json` only when every
//! record is well-formed; `--check` validates alone. A record states the
//! defect form (`stats.form` `defects`); one without `stats.form` is of the
//! earlier form, with its finding classes and buckets, and is still read. The
//! ledger is the findings a later run must not re-raise (docs/conventions.md
//! § Ledger): `ledger.json` for a pull request, or, for a release review, the
//! entries of the range's pull requests and of the release's own runs,
//! printed for the files a reviewer names. The merge gate of `pr-check
//! --gate` reads the records through `gate_diags`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::{Context, Result, bail};
use json::{Map, Value, json};

use crate::cli::ReviewLedgerArgs;
use crate::context::Context as BuildContext;
use crate::diag::{Diag, Strictness, fails, report};
use crate::util::{run_cmd_capture, step};

/// The reviewer verdicts of a defect-form record.
const VERDICTS: &[&str] = &["READY TO MERGE", "BLOCKING ISSUES"];

/// The reviewer verdicts of an earlier-form record, which had a non-blocking
/// track.
const EARLIER_VERDICTS: &[&str] = &[
    "READY TO MERGE",
    "NON-BLOCKING ISSUES ONLY",
    "BLOCKING ISSUES",
];

/// The verdict of an earlier-form run that left only non-blocking findings.
const NON_BLOCKING: &str = "NON-BLOCKING ISSUES ONLY";

const AUDIT_VERDICTS: &[&str] = &["AUDIT PASS", "AUDIT FAIL"];

/// The `audit_verdict` of a run of the reviewer alone, whose audit is still
/// owed at its head.
const NOT_RUN: &str = "NOT RUN";

/// The record modes: a first run, a later run with the reviewer, and an
/// audit alone.
const MODES: &[&str] = &["full", "delta", "audit"];

/// The audit sections that belong to an `audit` record alone, matched in a
/// section's name without regard to case: the checks of the auditor-only run
/// and of the audit that completes a run of the reviewer alone
/// (.claude/agents/pr-auditor.md steps 11 and 12). A `full` or `delta` record
/// is a run with the reviewer, whose audit applies neither.
const AUDIT_ONLY_SECTIONS: &[&str] = &["auditor-only", "completing-audit"];

/// The audit section that lists the findings about the wording of the PR body
/// alone, matched in a section's name without regard to case: they are
/// corrected without a new audit (docs/conventions.md § Pre-merge review).
const WORDING_SECTION: &str = "body wording";

/// The value of `stats.form` in a record of the defect form.
const DEFECT_FORM: &str = "defects";

/// The finding classes and buckets of the earlier form.
const CLASSES: &[&str] = &[
    "correctness",
    "safety",
    "contract",
    "standards",
    "doc-drift",
    "coverage",
    "style",
];
const BUCKETS: &[&str] = &["critical", "should", "nit"];

/// The statuses of a finding, by form.
const STATUSES: &[&str] = &["unverified", "contested"];
const EARLIER_STATUSES: &[&str] = &["unverified", "nit", "contested"];

/// The finding lists of a record.
const LISTS: &[&str] = &["findings", "recorded", "ledgered", "dropped"];

/// The fields of a defect-form finding, which a ledger entry copies.
const DEFECT_FIELDS: &[&str] = &["file", "line", "status", "issue", "claim", "fix"];

/// The fields only an earlier-form finding has.
const EARLIER_ONLY_FIELDS: &[&str] = &["class", "bucket", "must_violation"];

/// The fields an earlier-form finding has, which a ledger entry copies.
const EARLIER_FIELDS: &[&str] = &[
    "file",
    "line",
    "class",
    "bucket",
    "must_violation",
    "status",
    "issue",
    "claim",
    "fix",
];

/// A record: its file name and its parsed content.
pub type Record = (String, Value);

/// The two record forms.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form
{
    /// One class of finding, a defect (docs/conventions.md § Findings).
    Defects,
    /// Classes, buckets, and a non-blocking track, as records were written
    /// before the defect form.
    Earlier,
}

impl Form
{
    fn of(record: &Value) -> Self
    {
        if field(record, "/stats/form") == DEFECT_FORM
        {
            Form::Defects
        }
        else
        {
            Form::Earlier
        }
    }

    fn verdicts(self) -> &'static [&'static str]
    {
        match self
        {
            Form::Defects => VERDICTS,
            Form::Earlier => EARLIER_VERDICTS,
        }
    }

    fn fields(self) -> &'static [&'static str]
    {
        match self
        {
            Form::Defects => DEFECT_FIELDS,
            Form::Earlier => EARLIER_FIELDS,
        }
    }
}

/// The directory that holds the run records of pull request `pr`.
pub fn record_dir(ctx: &BuildContext, pr: u64) -> PathBuf
{
    review_dir(ctx).join(format!("pr{pr}"))
}

fn review_dir(ctx: &BuildContext) -> PathBuf
{
    ctx.target_dir.join("xtask").join("review")
}

/// The parts of a run record's file name, `<mode>-<head>[-<n>].json`: the
/// mode and the head as the name states it. The numeric suffix `-<n>` only
/// keeps two records of one mode at one head apart. `None` for any other
/// file.
fn name_parts(name: &str) -> Option<(&'static str, &str)>
{
    let path = Path::new(name);
    if !path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
    {
        return None;
    }
    let stem = path.file_stem()?.to_str()?;
    let mode = *MODES.iter().find(|mode| {
        stem.strip_prefix(**mode)
            .is_some_and(|rest| rest.starts_with('-'))
    })?;
    let rest = stem.strip_prefix(mode)?.strip_prefix('-')?;
    match rest.split_once('-')
    {
        Some((head, suffix)) => suffix.parse::<u32>().ok().map(|_| (mode, head)),
        None => Some((mode, rest)),
    }
}

/// Read every run record in `dir`, sorted by file name. A file that is not
/// JSON is returned as `Value::Null`, which `check_record` reports and
/// `unread` names.
pub fn read_records(dir: &Path) -> Result<Vec<Record>>
{
    let entries =
        fs::read_dir(dir).with_context(|| format!("no review records at {}", dir.display()))?;
    let mut out = Vec::new();
    for entry in entries
    {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name_parts(&name).is_none()
        {
            continue;
        }
        let text = fs::read_to_string(entry.path())
            .with_context(|| format!("cannot read {}", entry.path().display()))?;
        out.push((name, json::parse(&text).unwrap_or(Value::Null)));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn shape(name: &str, field: &str, message: impl Into<String>) -> Diag
{
    Diag::error("record-shape", format!("{name}: {field}"), message)
}

fn one_of(out: &mut Vec<Diag>, name: &str, field: &str, value: &Value, allowed: &[&str])
{
    if !value.as_str().is_some_and(|v| allowed.contains(&v))
    {
        out.push(shape(
            name,
            field,
            format!("is {value}; expected one of: {}", allowed.join(", ")),
        ));
    }
}

fn check_finding(out: &mut Vec<Diag>, name: &str, at: &str, finding: &Value, form: Form)
{
    let Some(fields) = finding.as_object()
    else
    {
        out.push(shape(name, at, "is not an object"));
        return;
    };
    for field in form.fields()
    {
        if !fields.contains_key(*field)
        {
            out.push(shape(name, at, format!("has no `{field}`")));
        }
    }
    match form
    {
        Form::Defects =>
        {
            for field in EARLIER_ONLY_FIELDS
            {
                if fields.contains_key(*field)
                {
                    out.push(shape(
                        name,
                        &format!("{at}.{field}"),
                        "belongs to the earlier record form; a defect-form finding has no \
                         class, bucket, or MUST flag",
                    ));
                }
            }
            if let Some(value) = fields.get("status")
            {
                one_of(out, name, &format!("{at}.status"), value, STATUSES);
            }
        }
        Form::Earlier =>
        {
            for (field, allowed) in [
                ("class", CLASSES),
                ("bucket", BUCKETS),
                ("status", EARLIER_STATUSES),
            ]
            {
                if let Some(value) = fields.get(field)
                {
                    one_of(out, name, &format!("{at}.{field}"), value, allowed);
                }
            }
            if fields
                .get("must_violation")
                .is_some_and(|v| !v.is_boolean())
            {
                out.push(shape(
                    name,
                    &format!("{at}.must_violation"),
                    "is not a boolean",
                ));
            }
        }
    }
}

/// The verdict lines and the audit result. A run of the reviewer alone is a
/// `full` or `delta` record with `audit_verdict` `NOT RUN` and `audit` null;
/// any other record carries an audit verdict and its result.
fn check_verdicts(out: &mut Vec<Diag>, name: &str, record: &Value)
{
    one_of(
        out,
        name,
        "verdict",
        &record["verdict"],
        Form::of(record).verdicts(),
    );
    if record.get("audit").is_none()
    {
        out.push(shape(
            name,
            "audit",
            "is missing; a run of the reviewer alone states it as null",
        ));
        let mut either = AUDIT_VERDICTS.to_vec();
        either.push(NOT_RUN);
        one_of(
            out,
            name,
            "audit_verdict",
            &record["audit_verdict"],
            &either,
        );
        return;
    }
    let not_run = record["audit_verdict"] == NOT_RUN;
    if not_run || record["audit"].is_null()
    {
        let message = if !not_run
        {
            "`audit` is null and `audit_verdict` is not `NOT RUN`; a run of the reviewer \
             alone has both, an audited run neither"
        }
        else if !record["audit"].is_null()
        {
            "`audit_verdict` is `NOT RUN` and `audit` is not null; a run of the reviewer \
             alone has both, an audited run neither"
        }
        else if field(record, "/stats/mode") == "audit"
        {
            "an `audit` record states the audit it is; `NOT RUN` belongs to a `full` or \
             `delta` record"
        }
        else
        {
            return;
        };
        out.push(Diag::error(
            "record-audit-shape",
            format!("{name}: audit_verdict"),
            message,
        ));
        return;
    }
    one_of(
        out,
        name,
        "audit_verdict",
        &record["audit_verdict"],
        AUDIT_VERDICTS,
    );
    one_of(
        out,
        name,
        "audit.verdict",
        field(record, "/audit/verdict"),
        AUDIT_VERDICTS,
    );
    let host_runs = field(record, "/audit/host_runs");
    if !host_runs.is_null() && host_runs.as_str().is_none()
    {
        out.push(shape(name, "audit.host_runs", "is not a string"));
    }
    if field(record, "/audit/sections").as_array().is_none()
    {
        out.push(shape(name, "audit.sections", "is not a list"));
    }
}

/// That the audit of a run with the reviewer (a `full` or `delta` record)
/// carries no section of another run kind: one there shows the auditor was
/// not given its run kind, or misread it, and the audit is re-run with the
/// run-kind line (.claude/skills/pr-review/SKILL.md § The run). The gate
/// reports it of the last run at its head, whose audit can still be run
/// again, and asks it of an audit at an older head only to let that audit
/// stand (`standing_audit`); a record of the earlier form, which audits wrote
/// before the run-kind line existed, is not asked it.
fn check_run_kind(name: &str, record: &Value) -> Vec<Diag>
{
    let mut out = Vec::new();
    let mode = field(record, "/stats/mode");
    if (mode != "full" && mode != "delta") || Form::of(record) == Form::Earlier
    {
        return out;
    }
    let sections = field(record, "/audit/sections")
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    for (index, section) in sections.iter().enumerate()
    {
        let title = section["name"].as_str().unwrap_or("").to_ascii_lowercase();
        if let Some(kind) = AUDIT_ONLY_SECTIONS.iter().find(|k| title.contains(*k))
        {
            out.push(Diag::error(
                "record-run-kind",
                format!("{name}: audit.sections[{index}]"),
                format!(
                    "a `{mode}` record is a run with the reviewer, and its audit carries a \
                     `{kind}` section, which only an `audit` record's run kind selects; run the \
                     audit again with `Run kind: with-reviewer` and put its result in the record"
                ),
            ));
        }
    }
    out
}

/// The four finding lists and each finding in them.
fn check_lists(out: &mut Vec<Diag>, name: &str, record: &Value)
{
    let form = Form::of(record);
    for list in LISTS
    {
        match record[*list].as_array()
        {
            Some(findings) =>
            {
                for (index, finding) in findings.iter().enumerate()
                {
                    check_finding(out, name, &format!("{list}[{index}]"), finding, form);
                }
            }
            None => out.push(shape(name, list, "is not a list")),
        }
    }
}

/// `stats`, and that the file name states the record's own mode and head.
fn check_stats(out: &mut Vec<Diag>, name: &str, stats: &Value)
{
    one_of(out, name, "stats.mode", &stats["mode"], MODES);
    if let Some(form) = stats.get("form")
    {
        one_of(out, name, "stats.form", form, &[DEFECT_FORM]);
    }
    if !stats["failed"].is_array()
    {
        out.push(shape(name, "stats.failed", "is not a list"));
    }
    if stats["run"].as_u64().is_none_or(|run| run == 0)
    {
        out.push(shape(
            name,
            "stats.run",
            "is not the run's number in the PR's sequence of runs, counting from 1",
        ));
    }
    let head = stats["head"].as_str().unwrap_or("");
    if head.len() < 8 || !head.chars().all(|c| c.is_ascii_hexdigit())
    {
        out.push(shape(
            name,
            "stats.head",
            "is not a commit hash of 8 or more hexadecimal digits",
        ));
        return;
    }
    let Some(mode) = stats["mode"].as_str()
    else
    {
        return;
    };
    let stated = name_parts(name);
    if !stated.is_some_and(|(m, h)| m == mode && names_a_commit(h) && head.starts_with(h))
    {
        out.push(Diag::error(
            "record-name",
            name,
            format!(
                "the name does not state the record's mode `{mode}` and head {head}, at least \
                 its first 8 hexadecimal digits"
            ),
        ));
    }
}

/// Whether the head a record's name states is long enough to name one
/// commit: 8 or more hexadecimal digits, as `stats.head` must be.
fn names_a_commit(stated: &str) -> bool
{
    stated.len() >= 8 && stated.chars().all(|c| c.is_ascii_hexdigit())
}

/// Check one record against the record shape.
pub fn check_record(name: &str, record: &Value) -> Vec<Diag>
{
    let mut out = Vec::new();
    if !record.is_object()
    {
        out.push(Diag::error(
            "record-shape",
            name,
            "the file is not a JSON object",
        ));
        return out;
    }
    check_verdicts(&mut out, name, record);
    check_lists(&mut out, name, record);
    check_stats(&mut out, name, &record["stats"]);
    out
}

/// Whether the record file `name` is a run at `head`, by the head its name
/// states. The name decides, not the content: a record that does not parse
/// is still a run at the head, and every run there must be well-formed. A
/// name that states fewer than 8 digits of the head is a run there too, so
/// that `check_record` refuses it rather than the gate passing it over.
fn names_head(name: &str, head: &str) -> bool
{
    name_parts(name).is_some_and(|(_, stated)| !stated.is_empty() && head.starts_with(stated))
}

/// Whether a record's `stats.head` is the commit `head` names: one of the two
/// is a prefix of the other, since either may be abbreviated.
fn reviewed(record: &Value, head: &str) -> bool
{
    field(record, "/stats/head")
        .as_str()
        .is_some_and(|reviewed| head.starts_with(reviewed) || reviewed.starts_with(head))
}

/// The value at the JSON pointer `path` in `record`, `null` when absent.
fn field<'a>(record: &'a Value, path: &str) -> &'a Value
{
    record.pointer(path).unwrap_or(&Value::Null)
}

/// A record's place in the PR's sequence of runs: `stats.run`.
fn run_number(record: &Value) -> u64
{
    field(record, "/stats/run").as_u64().unwrap_or(0)
}

/// Whether no agent of a record's run failed.
fn no_failed_agent(record: &Value) -> bool
{
    field(record, "/stats/failed")
        .as_array()
        .is_some_and(Vec::is_empty)
}

/// Whether a record's audit passes: `AUDIT PASS` and no failed agent.
fn audit_passes(record: &Value) -> bool
{
    record["audit_verdict"] == "AUDIT PASS" && no_failed_agent(record)
}

/// Whether a record's reviewer verdict passes, with no failed agent.
fn reviewer_passes(record: &Value) -> bool
{
    verdict_passes(record) && no_failed_agent(record)
}

/// Whether a record's reviewer verdict lets the PR merge: `READY TO MERGE`,
/// or, in an earlier-form record, `NON-BLOCKING ISSUES ONLY`.
fn verdict_passes(record: &Value) -> bool
{
    match record["verdict"].as_str()
    {
        Some("READY TO MERGE") => true,
        Some(NON_BLOCKING) => Form::of(record) == Form::Earlier,
        _ => false,
    }
}

/// The runs at `head`, ordered by `stats.run`, the last run last. An error
/// when no record names the head, when one of them is malformed (it could be
/// the last and cannot be placed), when one reviewed another commit than the
/// head (its `stats.head`), or when two carry the last run's number.
fn runs_at<'a>(records: &'a [Record], head: &str) -> Result<Vec<&'a Record>, Vec<Diag>>
{
    let at = head.get(..8).unwrap_or(head);
    let mut here: Vec<&Record> = records
        .iter()
        .filter(|(name, _)| names_head(name, head))
        .collect();
    let malformed: Vec<Diag> = here
        .iter()
        .flat_map(|(name, record)| check_record(name, record))
        .collect();
    if !malformed.is_empty()
    {
        return Err(malformed);
    }
    // The name's head is a prefix that another commit can share; the
    // record's own `stats.head` says which commit the run reviewed.
    let elsewhere: Vec<Diag> = here
        .iter()
        .filter(|(_, record)| !reviewed(record, head))
        .map(|(name, record)| {
            Diag::error(
                "gate-review-record",
                name.as_str(),
                format!(
                    "the record's name puts it at this head, but it reviewed {}",
                    field(record, "/stats/head").as_str().unwrap_or("")
                ),
            )
        })
        .collect();
    if !elsewhere.is_empty()
    {
        return Err(elsewhere);
    }
    here.sort_by_key(|(_, record)| run_number(record));
    let Some(last) = here.last()
    else
    {
        return Err(vec![Diag::error(
            "gate-review-record",
            at,
            "no run record reviewed this head",
        )]);
    };
    let number = run_number(&last.1);
    if here.iter().filter(|(_, r)| run_number(r) == number).count() > 1
    {
        return Err(vec![Diag::error(
            "gate-review-record",
            at,
            format!("two run records at this head carry `stats.run` {number}"),
        )]);
    }
    Ok(here)
}

/// The run of the reviewer alone that the last run at a head completes
/// (docs/conventions.md § Pre-merge review): when the last run is an `audit`
/// record, the latest run before it at the head that has `audit_verdict`
/// `NOT RUN`, provided only `audit` records lie between them (a failed audit
/// and its re-audit both complete the same run). A run with the reviewer in
/// between, or none at all, completes nothing.
fn completed_run<'a>(runs: &[&'a Record]) -> Option<&'a Record>
{
    let (last, before) = runs.split_last()?;
    if field(&last.1, "/stats/mode") != "audit"
    {
        return None;
    }
    before
        .iter()
        .rev()
        .find(|(_, r)| field(r, "/stats/mode") != "audit")
        .filter(|(_, r)| field(r, "/audit_verdict") == NOT_RUN)
        .copied()
}

/// What the PR's branch holds between an earlier run's head and the PR head.
#[derive(Clone, Copy, Debug)]
pub struct Since
{
    /// A sync, a merge of the base branch.
    pub synced: bool,
    /// Nothing but syncs without a conflict in code.
    pub syncs_only: bool,
}

/// Reads `Since` for the head of an earlier run; `None` when that head is not
/// on the branch's own line, or the history cannot be read.
pub type ReadSince<'a> = &'a dyn Fn(&str) -> Option<Since>;

/// `Since` for the head `record` reviewed.
fn since_run(record: &Value, since: ReadSince<'_>) -> Option<Since>
{
    since(field(record, "/stats/head").as_str()?)
}

/// The audit that stands at the head when the last run there is the reviewer
/// alone: the PR's latest audit, when it passed with the checks of its own run
/// kind and only syncs without a
/// conflict in code lie between its head and this one (docs/conventions.md
/// § Syncing with `master`).
fn standing_audit<'a>(records: &'a [Record], since: ReadSince<'_>) -> Option<&'a Record>
{
    records
        .iter()
        .filter(|(_, r)| r["audit_verdict"] != NOT_RUN)
        .max_by_key(|(_, r)| run_number(r))
        .filter(|(name, r)| audit_passes(r) && check_run_kind(name, r).is_empty())
        .filter(|(_, r)| since_run(r, since).is_some_and(|s| s.synced && s.syncs_only))
}

/// The error of an auditor-only run that no run with the reviewer precedes,
/// or made over a sync, which owes one (docs/conventions.md § Syncing with
/// `master`): `last`, the last run at the head, is an audit, and no run with
/// the reviewer exists, or a sync lies between the head the latest one
/// reviewed and this one.
fn unreviewed_sync(records: &[Record], last: &Record, since: ReadSince<'_>) -> Option<Diag>
{
    if field(&last.1, "/stats/mode") != "audit"
    {
        return None;
    }
    let reviewed = records
        .iter()
        .filter(|(_, r)| field(r, "/stats/mode") != "audit")
        .max_by_key(|(_, r)| run_number(r))
        .and_then(|(_, reviewer)| since_run(reviewer, since));
    reviewed.is_none_or(|s| s.synced).then(|| {
        Diag::error(
            "gate-sync-unreviewed",
            last.0.as_str(),
            "the last run at this head is an audit, and no run with the reviewer precedes it on \
             the branch's own line, or a sync lies between that run and this head; the head owes \
             a `delta` run of the reviewer",
        )
    })
}

/// The merge condition's record part (docs/conventions.md § Pre-merge
/// review): the last run at `head` has no failed agent, `AUDIT PASS`, and a
/// reviewer verdict of `READY TO MERGE` (or, in an earlier-form record,
/// `NON-BLOCKING ISSUES ONLY`). An earlier passing run at the same head does
/// not count. A last run of the reviewer alone passes with the audit of an
/// earlier head that stands over the syncs since (`standing_audit`).
pub fn gate_diags(records: &[Record], head: &str, since: ReadSince<'_>) -> Vec<Diag>
{
    let runs = match runs_at(records, head)
    {
        Ok(runs) => runs,
        Err(diags) => return diags,
    };
    let Some(last) = runs.last().copied()
    else
    {
        return Vec::new();
    };
    let (name, record) = last;
    let audited = match audit_relied_on(records, last, since)
    {
        Ok(audited) => audited,
        Err(diags) => return diags,
    };
    if let Some(unreviewed) = unreviewed_sync(records, last, since)
    {
        return vec![unreviewed];
    }
    let misled = check_run_kind(&audited.0, &audited.1);
    if !misled.is_empty()
    {
        return misled;
    }
    if !(audit_passes(&audited.1) && reviewer_passes(record))
    {
        return vec![Diag::error(
            "gate-review-record",
            name.as_str(),
            "the last run at this head does not have AUDIT PASS, no failed agent, and a \
             verdict of READY TO MERGE (or, in an earlier-form record, NON-BLOCKING ISSUES \
             ONLY)",
        )];
    }
    // An audit that completes a run of the reviewer alone judges that run:
    // its verdict, its failed agents and its findings are the run's as much
    // as the audit's, so a failed agent or a blocking verdict of the run
    // blocks whatever the audit record states.
    let completed = completed_run(&runs);
    if let Some((run_name, run)) = completed
        && !reviewer_passes(run)
    {
        return vec![Diag::error(
            "gate-review-record",
            run_name.as_str(),
            "the run of the reviewer alone that the last audit at this head completes has a \
             failed agent or a verdict that does not pass",
        )];
    }
    let judged: Vec<&Value> = std::iter::once(record)
        .chain(completed.map(|(_, r)| r))
        .collect();
    let non_blocking = judged.iter().any(|r| r["verdict"] == NON_BLOCKING);
    let mut open: Vec<&Value> = judged
        .iter()
        .flat_map(|r| r["findings"].as_array().into_iter().flatten())
        .filter(|f| needs_reader(f))
        .collect();
    open.sort_by_key(ToString::to_string);
    open.dedup();
    let mut out = Vec::new();
    if non_blocking && !open.is_empty()
    {
        out.push(Diag::warning(
            "gate-findings-recorded",
            name.as_str(),
            format!(
                "{} finding(s) stay on the surface; confirm each is recorded and none is \
                 contested",
                open.len()
            ),
        ));
    }
    out.extend(wording_diag(audited));
    let off_surface = recorded_defects(records);
    if off_surface > 0
    {
        out.push(Diag::warning(
            "gate-defects-recorded",
            name.as_str(),
            format!(
                "the PR's runs reported {off_surface} defect(s) off the surface; confirm each \
                 is recorded on its Issue before the merge"
            ),
        ));
    }
    out
}

/// The error of an audit the gate relies on that did not judge the host runs
/// the report holds now: `audit.host_runs` is the digest of the report the
/// audit read (`runs_report`), and `digest` the one of the report now. A
/// passing proof or fuzz run that a sync owes leaves the digest as it is, so
/// it owes no audit; a host run added, changed or dropped does
/// (docs/conventions.md § Pre-merge review).
pub fn host_runs_diag(
    records: &[Record],
    head: &str,
    since: ReadSince<'_>,
    digest: &str,
) -> Option<Diag>
{
    let last = runs_at(records, head).ok()?.last().copied()?;
    let (name, record) = audit_relied_on(records, last, since).ok()?;
    let why = match field(record, "/audit/host_runs").as_str()
    {
        Some(judged) if judged == digest => return None,
        Some(judged) => format!("the audit judged the report whose digest is {judged}"),
        None => "the audit's record states no `audit.host_runs`".to_owned(),
    };
    Some(Diag::error(
        "gate-host-runs-unaudited",
        name.as_str(),
        format!(
            "{why}, and the digest of the PR's host runs is now {digest}; the audit is owed again"
        ),
    ))
}

/// The record whose audit the gate relies on: `last`, the last run at the
/// head, or the earlier run whose audit stands when `last` is the reviewer
/// alone. Every record must be well-formed for the second, since a malformed
/// one could be a later audit.
fn audit_relied_on<'a>(
    records: &'a [Record],
    last: &'a Record,
    since: ReadSince<'_>,
) -> Result<&'a Record, Vec<Diag>>
{
    if field(&last.1, "/audit_verdict") != NOT_RUN
    {
        return Ok(last);
    }
    let malformed: Vec<Diag> = records
        .iter()
        .flat_map(|(name, record)| check_record(name, record))
        .collect();
    if !malformed.is_empty()
    {
        return Err(malformed);
    }
    standing_audit(records, since).ok_or_else(|| {
        vec![Diag::error(
            "gate-audit-not-run",
            last.0.as_str(),
            "the last run at this head is the reviewer alone, and no passing audit stands from \
             an earlier head with only syncs without a conflict in code since; the audit is \
             still owed, as an `audit` record at this head with a greater `stats.run`",
        )]
    })
}

/// The reader's reminder of the wording findings `audited` lists, if any.
fn wording_diag(audited: &Record) -> Option<Diag>
{
    let wording = wording_findings(&audited.1);
    (wording > 0).then(|| {
        Diag::warning(
            "gate-body-wording",
            audited.0.as_str(),
            format!(
                "the audit lists {wording} finding(s) about the wording of the PR body alone; \
                 confirm each is corrected and that no edit since the audit changed a fact the \
                 body states"
            ),
        )
    })
}

/// The findings about the body's wording alone that a record's audit lists.
fn wording_findings(record: &Value) -> usize
{
    field(record, "/audit/sections")
        .as_array()
        .into_iter()
        .flatten()
        .filter(|section| {
            section["name"]
                .as_str()
                .is_some_and(|name| name.to_ascii_lowercase().contains(WORDING_SECTION))
        })
        .filter_map(|section| section["items"].as_array())
        .map(Vec::len)
        .sum()
}

/// The defects the PR's defect-form runs reported off the surface (their
/// `recorded` lists, each defect once), which docs/conventions.md § Findings
/// has recorded before the merge.
fn recorded_defects(records: &[Record]) -> usize
{
    let mut claims: Vec<String> = records
        .iter()
        .filter(|(_, r)| Form::of(r) == Form::Defects)
        .flat_map(|(_, r)| r["recorded"].as_array().into_iter().flatten())
        .map(|f| format!("{}:{}:{}", f["file"], f["line"], f["claim"]))
        .collect();
    claims.sort();
    claims.dedup();
    claims.len()
}

/// Whether the gate's reader must look at an earlier-form finding a
/// `NON-BLOCKING ISSUES ONLY` run left: one an Issue had to record (every
/// finding but one of class `style` that is not a MUST violation, whose
/// record was the run record), or one of any class that is contested, since
/// the merge condition lets no contested finding stand unresolved.
fn needs_reader(finding: &Value) -> bool
{
    finding["class"] != "style"
        || finding["must_violation"] == true
        || finding["status"] == "contested"
}

/// The ledger of a set of records: the findings each run recorded or
/// dropped, its contested findings that `settled` admits, and, after an
/// earlier-form `NON-BLOCKING ISSUES ONLY` run, its surface findings, each
/// tagged with the run's head. Entries are unique and sorted.
fn ledger_of(records: &[Record], settled: impl Fn(&Value) -> bool) -> Vec<Value>
{
    let mut entries: Vec<Value> = Vec::new();
    for (_, record) in records
    {
        let run: String = field(record, "/stats/head")
            .as_str()
            .unwrap_or("")
            .chars()
            .take(8)
            .collect();
        let list = |key: &str| record[key].as_array().cloned().unwrap_or_default();
        let non_blocking = record["verdict"] == NON_BLOCKING;
        let kept = list("recorded").into_iter().chain(list("dropped")).chain(
            list("findings")
                .into_iter()
                .filter(|f| non_blocking || (f["status"] == "contested" && settled(f))),
        );
        for finding in kept
        {
            let mut entry = Map::new();
            entry.insert("run".to_owned(), json!(run));
            for field in EARLIER_FIELDS
            {
                if let Some(value) = finding.get(field)
                {
                    entry.insert((*field).to_owned(), value.clone());
                }
            }
            entries.push(Value::Object(entry));
        }
    }
    entries.sort_by_key(Value::to_string);
    entries.dedup();
    entries
}

/// The ledger of a pull request's runs. A contested finding there is one
/// its author disputed, which § Contested findings decides.
pub fn ledger(records: &[Record]) -> Value
{
    Value::Array(ledger_of(records, |_| true))
}

/// The ledger part of a release review's own runs. The workflow marks a
/// finding `contested` when its two refuters split, which settles nothing,
/// and lists it with the unverified ones under `undecided`: such a finding
/// enters the ledger only once the decision on it is saved as its `ruling`.
fn release_ledger(records: &[Record]) -> Vec<Value>
{
    let ruled = |f: &Value| {
        f.get("ruling")
            .is_some_and(|r| r.as_str().is_some_and(|s| !s.trim().is_empty()))
    };
    let decided: Vec<Record> = records
        .iter()
        .map(|(name, record)| {
            let mut record = record.clone();
            let undecided: Vec<Value> = record
                .get("undecided")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter(|f| ruled(f))
                .cloned()
                .collect();
            if let Some(recorded) = record.get_mut("recorded").and_then(Value::as_array_mut)
            {
                recorded.extend(undecided);
            }
            else if !undecided.is_empty()
                && let Some(object) = record.as_object_mut()
            {
                object.insert("recorded".to_owned(), Value::Array(undecided));
            }
            (name.clone(), record)
        })
        .collect();
    ledger_of(&decided, ruled)
}

/// The pull requests whose merges `git log --first-parent --format=%s`
/// lists, in its order: each subject `Merge pull request #N ...`.
fn merged_prs(subjects: &str) -> Vec<u64>
{
    subjects
        .lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("Merge pull request #")?;
            let after = rest.trim_start_matches(|c: char| c.is_ascii_digit());
            let digits = rest.strip_suffix(after)?;
            (after.is_empty() || after.starts_with(' '))
                .then(|| digits.parse().ok())
                .flatten()
        })
        .collect()
}

/// Keep the entries whose `file` is one of `files`; all when none is named.
fn for_files(entries: Vec<Value>, files: &[String]) -> Vec<Value>
{
    if files.is_empty()
    {
        return entries;
    }
    entries
        .into_iter()
        .filter(|e| {
            e["file"]
                .as_str()
                .is_some_and(|f| files.iter().any(|w| w.trim_start_matches("./") == f))
        })
        .collect()
}

/// The ledger of a pull request's records, once every record has the record
/// shape: the shape errors otherwise, from which no ledger is built.
fn checked_ledger(records: &[Record]) -> std::result::Result<Value, Vec<Diag>>
{
    let diags: Vec<Diag> = records
        .iter()
        .flat_map(|(name, record)| check_record(name, record))
        .collect();
    if fails(&diags, Strictness::ErrorsOnly)
    {
        return Err(diags);
    }
    Ok(ledger(records))
}

/// The names of the records that are not a JSON object, which a release
/// ledger refuses rather than reading as empty.
fn unread(records: &[Record]) -> Vec<&str>
{
    records
        .iter()
        .filter(|(_, record)| !record.is_object())
        .map(|(name, _)| name.as_str())
        .collect()
}

/// Entry point for `cargo xtask review-ledger`.
pub fn run_ledger(ctx: &BuildContext, args: &ReviewLedgerArgs) -> Result<()>
{
    match ledger_target(args)?
    {
        LedgerTarget::Pr(pr) =>
        {
            let action = if args.check
            {
                PrAction::Check
            }
            else
            {
                PrAction::Write
            };
            write_pr_ledger(ctx, pr, action)
        }
        LedgerTarget::Release { version, from } =>
        {
            print_release_ledger(ctx, &version, &from, &args.file)
        }
    }
}

/// What `review-ledger` builds the ledger of.
#[derive(Debug, PartialEq, Eq)]
enum LedgerTarget
{
    /// A pull request's records, into its `ledger.json`.
    Pr(u64),
    /// A release review's ledger, printed: the target version and the
    /// previous release tag the range starts at.
    Release
    {
        version: String, from: String
    },
}

/// The ledger the arguments name. The parser already refuses a number beside
/// `--release` and either of `--release` and `--from` without the other;
/// this refuses what is left: no target at all, and a malformed version.
fn ledger_target(args: &ReviewLedgerArgs) -> Result<LedgerTarget>
{
    match (args.pr, &args.release, &args.from)
    {
        (Some(pr), None, None) => Ok(LedgerTarget::Pr(pr)),
        (None, Some(version), Some(from)) => Ok(LedgerTarget::Release {
            version: release_version(version)?,
            from: from.clone(),
        }),
        _ => bail!("name a pull request number, or --release <X.Y.Z> with --from <tag>"),
    }
}

/// The target version `X.Y.Z` of `--release`: three non-empty runs of
/// digits.
fn release_version(version: &str) -> Result<String>
{
    let parts: Vec<&str> = version.split('.').collect();
    if parts.len() != 3
        || parts
            .iter()
            .any(|p| p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()))
    {
        bail!("--release takes the target version X.Y.Z, not {version}");
    }
    Ok(version.to_owned())
}

/// What `review-ledger <N>` does once every record has the record shape.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PrAction
{
    /// Write `ledger.json`.
    Write,
    /// Nothing more: `--check`.
    Check,
}

/// Validate a pull request's run records and, for `PrAction::Write`, write
/// `ledger.json` beside them. A malformed record fails the command before
/// anything is written.
fn write_pr_ledger(ctx: &BuildContext, pr: u64, action: PrAction) -> Result<()>
{
    let dir = record_dir(ctx, pr);
    step(&format!("Checking the run records in {}", dir.display()));
    let records = read_records(&dir)?;
    println!("    {} record(s)", records.len());
    let ledger = match checked_ledger(&records)
    {
        Ok(ledger) => ledger,
        Err(diags) => return report("review-ledger", &diags, Strictness::ErrorsOnly),
    };
    if action == PrAction::Check
    {
        return report("review-ledger", &[], Strictness::ErrorsOnly);
    }
    let path = dir.join("ledger.json");
    fs::write(&path, format!("{}\n", ledger.to_string_pretty()))
        .with_context(|| format!("cannot write {}", path.display()))?;
    println!(
        "    ledger entries: {}, from {} record(s): {}",
        ledger.as_array().map_or(0, Vec::len),
        records.len(),
        path.display()
    );
    Ok(())
}

/// Print the release ledger as JSON on stdout: the ledger entries of every
/// pull request merged in `<from>..HEAD` and of the release's own runs,
/// limited to the files named. The account goes to stderr, so stdout holds
/// the JSON alone.
fn print_release_ledger(
    ctx: &BuildContext,
    version: &str,
    from: &str,
    files: &[String],
) -> Result<()>
{
    let subjects = run_cmd_capture(
        Command::new("git")
            .args([
                "log",
                "--first-parent",
                "--format=%s",
                &format!("{from}..HEAD"),
            ])
            .current_dir(&ctx.root),
    )?;
    let prs = merged_prs(&subjects);
    let mut entries = Vec::new();
    let mut read: usize = 0;
    for pr in &prs
    {
        let dir = record_dir(ctx, *pr);
        if dir.is_dir()
        {
            let records = read_records(&dir)?;
            refuse_unread(&dir, &records)?;
            read = read.saturating_add(records.len());
            entries.extend(ledger_of(&records, |_| true));
        }
    }
    let release_dir = review_dir(ctx).join(format!("release-v{version}"));
    if release_dir.is_dir()
    {
        let records = read_records(&release_dir)?;
        refuse_unread(&release_dir, &records)?;
        read = read.saturating_add(records.len());
        entries.extend(release_ledger(&records));
    }
    let mut entries = for_files(entries, files);
    entries.sort_by_key(Value::to_string);
    entries.dedup();
    eprintln!(
        "review-ledger: {} entries, from {read} record(s) of {} pull request(s) and \
         release-v{version}",
        entries.len(),
        prs.len()
    );
    println!("{}", Value::Array(entries).to_string_pretty());
    Ok(())
}

/// Fail when a record in `dir` is not a JSON object: the release ledger
/// would otherwise read it as one without findings.
fn refuse_unread(dir: &Path, records: &[Record]) -> Result<()>
{
    let names = unread(records);
    if !names.is_empty()
    {
        bail!(
            "{}: not a JSON object, so no ledger is printed: {}",
            dir.display(),
            names.join(", ")
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests
{
    use super::*;

    const HEAD: &str = "0a82b0aa11112222333344445555666677778888";
    const NAME: &str = "delta-0a82b0aa.json";

    /// The gate over a branch with no sync since any run.
    fn gate_diags(records: &[Record], head: &str) -> Vec<Diag>
    {
        super::gate_diags(records, head, &|_| {
            Some(Since {
                synced: false,
                syncs_only: true,
            })
        })
    }

    fn finding(claim: &str, status: &str) -> Value
    {
        json!({
            "file": "core/kernel/src/a.rs", "line": 10, "class": "doc-drift",
            "bucket": "nit", "must_violation": false, "status": status,
            "issue": null, "claim": claim, "fix": "reword"
        })
    }

    fn record(verdict: &str, audit: &str, findings: Vec<Value>) -> Value
    {
        json!({
            "verdict": verdict,
            "audit_verdict": audit,
            "audit": {"verdict": audit, "sections": []},
            "findings": Value::Array(findings),
            "recorded": [], "ledgered": [], "dropped": [],
            "stats": {
                "mode": "delta", "head": HEAD, "since": "1234abcd", "failed": [], "run": 1
            }
        })
    }

    fn passing() -> Value
    {
        record("READY TO MERGE", "AUDIT PASS", vec![])
    }

    fn rules(diags: &[Diag]) -> Vec<&'static str>
    {
        diags.iter().map(|d| d.rule).collect()
    }

    /// The fields the findings about `record` name, without the file name.
    fn fields(record: &Value) -> Vec<String>
    {
        check_record(NAME, record)
            .iter()
            .map(|d| {
                d.at.trim_start_matches(NAME)
                    .trim_start_matches(": ")
                    .to_owned()
            })
            .collect()
    }

    #[test]
    fn a_well_formed_record_has_no_finding()
    {
        let r = record("READY TO MERGE", "AUDIT PASS", vec![finding("a", "nit")]);
        assert_eq!(check_record(NAME, &r), [] as [Diag; 0]);
        assert_eq!(check_record("delta-0a82b0aa-2.json", &r), [] as [Diag; 0]);
    }

    #[test]
    fn a_file_that_is_not_a_json_object_is_reported()
    {
        assert_eq!(
            rules(&check_record("full-x.json", &Value::Null)),
            ["record-shape"]
        );
    }

    #[test]
    fn a_verdict_outside_the_fixed_lines_is_reported()
    {
        let mut r = passing();
        r["verdict"] = json!("READY");
        r["audit_verdict"] = json!("PASS");
        r["audit"]["verdict"] = Value::Null;
        assert_eq!(fields(&r), ["verdict", "audit_verdict", "audit.verdict"]);
    }

    #[test]
    fn audit_sections_that_are_not_a_list_are_reported()
    {
        let mut r = passing();
        r["audit"]["sections"] = json!({});
        assert_eq!(fields(&r), ["audit.sections"]);
    }

    #[test]
    fn a_missing_finding_list_is_reported()
    {
        let mut r = passing();
        r.as_object_mut().unwrap().remove("ledgered");
        r["dropped"] = json!("none");
        assert_eq!(fields(&r), ["ledgered", "dropped"]);
    }

    #[test]
    fn a_finding_with_a_missing_field_or_an_unknown_value_is_reported()
    {
        let mut r = passing();
        r["findings"] = json!([
            {"file": "a", "class": "documentation-drift", "bucket": "Should"},
            "not an object",
        ]);
        r["recorded"] = json!([finding("b", "open")]);
        r["recorded"].as_array_mut().unwrap()[0]["must_violation"] = json!("no");
        let found = check_record(NAME, &r);
        // The six fields the first entry lacks, one finding each.
        let missing = found
            .iter()
            .filter(|d| d.message.starts_with("has no"))
            .count();
        assert_eq!(missing, 6);
        let about: Vec<String> = fields(&r)
            .into_iter()
            .filter(|f| f != "findings[0]")
            .collect();
        assert_eq!(
            about,
            [
                "findings[0].class",
                "findings[0].bucket",
                "findings[1]",
                "recorded[0].status",
                "recorded[0].must_violation",
            ]
        );
    }

    #[test]
    fn malformed_stats_are_reported()
    {
        let mut r = passing();
        r["stats"]["mode"] = json!("auditor-only");
        r["stats"]["failed"] = Value::Null;
        r["stats"]["head"] = json!("0a82");
        assert_eq!(fields(&r), ["stats.mode", "stats.failed", "stats.head"]);
        r["stats"]["head"] = json!("not-a-hash-at-all");
        assert!(fields(&r).contains(&"stats.head".to_owned()));
    }

    #[test]
    fn a_record_without_its_run_number_is_reported()
    {
        let mut r = passing();
        r["stats"]["run"] = json!(0);
        assert_eq!(fields(&r), ["stats.run"]);
        r["stats"].as_object_mut().unwrap().remove("run");
        assert_eq!(fields(&r), ["stats.run"]);
    }

    #[test]
    fn a_record_whose_name_states_another_mode_or_head_is_reported()
    {
        let r = passing();
        assert_eq!(
            rules(&check_record("delta-deadbeef.json", &r)),
            ["record-name"]
        );
        assert_eq!(
            rules(&check_record("full-0a82b0aa.json", &r)),
            ["record-name"]
        );
    }

    #[test]
    fn only_run_records_are_read_as_records()
    {
        assert_eq!(name_parts("full-0a82b0aa.json"), Some(("full", "0a82b0aa")));
        assert_eq!(
            name_parts("audit-0a82b0aa-2.json"),
            Some(("audit", "0a82b0aa"))
        );
        for other in [
            "ledger.json",
            "open-issues.json",
            "delta-0a82b0aa.md",
            "fullness.json",
            "audit-0a82b0aa-x.json",
        ]
        {
            assert_eq!(name_parts(other), None, "{other}");
        }
    }

    /// A record of `mode` that is the PR's `run`-th run.
    fn run(mode: &str, run: u64, verdict: &str, audit: &str) -> Value
    {
        let mut r = record(verdict, audit, vec![]);
        r["stats"]["mode"] = json!(mode);
        r["stats"]["run"] = json!(run);
        r
    }

    const PASS: (&str, &str) = ("READY TO MERGE", "AUDIT PASS");

    #[test]
    fn the_gate_passes_when_the_last_run_at_the_head_passes()
    {
        let records = vec![
            (
                NAME.to_owned(),
                run("delta", 2, "BLOCKING ISSUES", "AUDIT FAIL"),
            ),
            (
                "delta-0a82b0aa-2.json".to_owned(),
                run("delta", 3, PASS.0, PASS.1),
            ),
        ];
        assert_eq!(gate_diags(&records, HEAD), [] as [Diag; 0]);
        assert_eq!(gate_diags(&records, "0a82b0aa"), [] as [Diag; 0]);
    }

    #[test]
    fn the_gate_fails_when_a_later_audit_at_the_head_fails()
    {
        // A re-audit after a body edit: same head, later run. `audit-…-2`
        // sorts before `audit-….json` by name and is still the last run.
        let records = vec![
            (NAME.to_owned(), run("delta", 2, PASS.0, PASS.1)),
            (
                "audit-0a82b0aa.json".to_owned(),
                run("audit", 3, PASS.0, PASS.1),
            ),
            (
                "audit-0a82b0aa-2.json".to_owned(),
                run("audit", 4, PASS.0, "AUDIT FAIL"),
            ),
        ];
        let found = gate_diags(&records, HEAD);
        assert_eq!(rules(&found), ["gate-review-record"]);
        assert_eq!(found[0].at, "audit-0a82b0aa-2.json");
    }

    #[test]
    fn a_reviewer_run_after_an_audit_at_the_head_is_the_last_run()
    {
        // An auditor-only run, then the run with the reviewer it called for,
        // at the same head. The file names give both run number 1 of their
        // kind; `stats.run` orders them.
        let blocking_after_audit = vec![
            (
                "audit-0a82b0aa.json".to_owned(),
                run("audit", 2, PASS.0, PASS.1),
            ),
            (
                NAME.to_owned(),
                run("delta", 3, "BLOCKING ISSUES", "AUDIT PASS"),
            ),
        ];
        let found = gate_diags(&blocking_after_audit, HEAD);
        assert_eq!(rules(&found), ["gate-review-record"]);
        assert_eq!(found[0].at, NAME);

        let passing_after_failed_audit = vec![
            (
                "audit-0a82b0aa.json".to_owned(),
                run("audit", 2, PASS.0, "AUDIT FAIL"),
            ),
            (NAME.to_owned(), run("delta", 3, PASS.0, PASS.1)),
        ];
        assert_eq!(
            gate_diags(&passing_after_failed_audit, HEAD),
            [] as [Diag; 0]
        );
    }

    #[test]
    fn the_gate_fails_when_a_record_at_the_head_does_not_parse()
    {
        // The truncated record has no `stats.run` to be placed by, so it may
        // be the last run. Its file name still puts it at the head.
        let records = vec![
            (NAME.to_owned(), passing()),
            ("audit-0a82b0aa.json".to_owned(), Value::Null),
        ];
        let found = gate_diags(&records, HEAD);
        assert_eq!(rules(&found), ["record-shape"]);
        assert_eq!(found[0].at, "audit-0a82b0aa.json");
    }

    #[test]
    fn the_gate_refuses_two_runs_at_the_head_with_one_number()
    {
        let records = vec![
            (NAME.to_owned(), run("delta", 2, PASS.0, PASS.1)),
            (
                "full-0a82b0aa.json".to_owned(),
                run("full", 2, "BLOCKING ISSUES", "AUDIT FAIL"),
            ),
        ];
        let found = gate_diags(&records, HEAD);
        assert_eq!(rules(&found), ["gate-review-record"]);
        assert!(found[0].message.contains("`stats.run` 2"));
    }

    #[test]
    fn the_gate_fails_without_a_record_for_the_head()
    {
        let other_head = vec![(NAME.to_owned(), passing())];
        assert_eq!(
            rules(&gate_diags(&other_head, "ffffffff00000000")),
            ["gate-review-record"]
        );
    }

    #[test]
    fn a_name_states_at_least_eight_digits_of_the_head()
    {
        let r = passing();
        assert_eq!(rules(&check_record("delta-0.json", &r)), ["record-name"]);
        assert_eq!(
            rules(&check_record("delta-0a82b0a.json", &r)),
            ["record-name"]
        );
        // A short-named record of the head is still a run there, which the
        // gate refuses, even beside a passing record of a full name.
        let short = vec![
            (NAME.to_owned(), run("delta", 2, PASS.0, PASS.1)),
            (
                "delta-0a82b0a.json".to_owned(),
                run("delta", 3, "BLOCKING ISSUES", "AUDIT PASS"),
            ),
        ];
        let found = gate_diags(&short, HEAD);
        assert_eq!(rules(&found), ["record-name"]);
        assert_eq!(found[0].at, "delta-0a82b0a.json");
    }

    #[test]
    fn a_record_of_another_commit_with_the_heads_prefix_is_no_run_at_the_head()
    {
        // The passing record's name shares the head's first 8 digits, but it
        // reviewed another commit; it must not stand in for the head's own
        // blocking run.
        let mut other = run("delta", 3, PASS.0, PASS.1);
        other["stats"]["head"] = json!("0a82b0aaffffffffffffffffffffffffffffffff");
        let records = vec![
            (
                NAME.to_owned(),
                run("delta", 2, "BLOCKING ISSUES", "AUDIT PASS"),
            ),
            ("delta-0a82b0aa-2.json".to_owned(), other),
        ];
        let found = gate_diags(&records, HEAD);
        assert_eq!(rules(&found), ["gate-review-record"]);
        assert_eq!(found[0].at, "delta-0a82b0aa-2.json");
        assert!(
            found[0].message.contains("0a82b0aaffff"),
            "{}",
            found[0].message
        );
    }

    #[test]
    fn the_gate_fails_on_a_blocking_verdict_a_failed_audit_or_a_failed_agent()
    {
        let mut failed_agent = passing();
        failed_agent["stats"]["failed"] = json!(["pr-reviewer"]);
        for bad in [
            record("BLOCKING ISSUES", "AUDIT PASS", vec![]),
            record("READY TO MERGE", "AUDIT FAIL", vec![]),
            failed_agent,
        ]
        {
            let records = vec![(NAME.to_owned(), bad)];
            assert_eq!(rules(&gate_diags(&records, HEAD)), ["gate-review-record"]);
        }
    }

    #[test]
    fn the_gate_asks_for_the_recording_of_findings_a_non_blocking_run_leaves()
    {
        let records = vec![(
            NAME.to_owned(),
            record(
                "NON-BLOCKING ISSUES ONLY",
                "AUDIT PASS",
                vec![finding("a", "nit")],
            ),
        )];
        assert_eq!(
            rules(&gate_diags(&records, HEAD)),
            ["gate-findings-recorded"]
        );
    }

    #[test]
    fn the_gate_asks_nothing_for_a_style_finding_that_is_no_must_violation()
    {
        let mut style = finding("a", "nit");
        style["class"] = json!("style");
        let records = vec![(
            NAME.to_owned(),
            record(
                "NON-BLOCKING ISSUES ONLY",
                "AUDIT PASS",
                vec![style.clone()],
            ),
        )];
        assert_eq!(gate_diags(&records, HEAD), [] as [Diag; 0]);

        style["must_violation"] = json!(true);
        let records = vec![(
            NAME.to_owned(),
            record("NON-BLOCKING ISSUES ONLY", "AUDIT PASS", vec![style]),
        )];
        assert_eq!(
            rules(&gate_diags(&records, HEAD)),
            ["gate-findings-recorded"]
        );
    }

    #[test]
    fn the_gate_asks_about_a_contested_style_finding()
    {
        let mut style = finding("a", "contested");
        style["class"] = json!("style");
        let records = vec![(
            NAME.to_owned(),
            record("NON-BLOCKING ISSUES ONLY", "AUDIT PASS", vec![style]),
        )];
        assert_eq!(
            rules(&gate_diags(&records, HEAD)),
            ["gate-findings-recorded"]
        );
    }

    /// A run of the reviewer alone: `NOT RUN` and no audit.
    fn reviewer_alone(run_number: u64, verdict: &str, findings: Vec<Value>) -> Value
    {
        let mut r = run("delta", run_number, verdict, NOT_RUN);
        r["audit"] = Value::Null;
        r["findings"] = Value::Array(findings);
        r
    }

    #[test]
    fn a_reviewer_alone_record_is_well_formed()
    {
        assert_eq!(
            check_record(NAME, &reviewer_alone(1, PASS.0, vec![])),
            [] as [Diag; 0]
        );
    }

    #[test]
    fn a_mix_of_the_reviewer_alone_and_the_audited_forms_is_reported()
    {
        let mut not_run_with_audit = passing();
        not_run_with_audit["audit_verdict"] = json!(NOT_RUN);
        let mut audited_without_audit = passing();
        audited_without_audit["audit"] = Value::Null;
        let mut audit_not_run = reviewer_alone(1, PASS.0, vec![]);
        audit_not_run["stats"]["mode"] = json!("audit");
        // The null is stated; a missing key is a shape error.
        let mut no_audit_key = reviewer_alone(1, PASS.0, vec![]);
        no_audit_key.as_object_mut().unwrap().remove("audit");
        assert_eq!(fields(&no_audit_key), ["audit"]);
        // The missing key does not hide a bad verdict line beside it.
        no_audit_key["audit_verdict"] = json!("PASS");
        assert_eq!(fields(&no_audit_key), ["audit", "audit_verdict"]);
        for (name, bad) in [
            (NAME, not_run_with_audit),
            (NAME, audited_without_audit),
            ("audit-0a82b0aa.json", audit_not_run),
        ]
        {
            assert_eq!(rules(&check_record(name, &bad)), ["record-audit-shape"]);
        }
    }

    fn with_sections(mut r: Value, mode: &str, names: &[&str]) -> Value
    {
        r["stats"]["mode"] = json!(mode);
        r["audit"]["sections"] = Value::Array(
            names
                .iter()
                .map(|n| json!({"name": n, "verdict": "PASS", "items": []}))
                .collect(),
        );
        r
    }

    // Defect caught: a run with the reviewer whose audit applied another run
    // kind's checks meeting the gate; or a record of an older head, or of the
    // earlier form, written before the run-kind line existed and past
    // running again, failing `review-ledger` and its ledger.
    #[test]
    fn a_misled_audit_fails_the_gate_at_its_head_and_nothing_else()
    {
        for mode in ["full", "delta"]
        {
            let name = format!("{mode}-0a82b0aa.json");
            let defects = defect_record(PASS.0, vec![]);
            let auditor_only = with_sections(
                defects.clone(),
                mode,
                &["PR-body claims", "Auditor-only checks"],
            );
            let found = gate_diags(&[(name.clone(), auditor_only.clone())], HEAD);
            assert_eq!(rules(&found), ["record-run-kind"]);
            assert_eq!(found[0].at, format!("{name}: audit.sections[1]"));
            let completing = with_sections(defects, mode, &["completing-audit checks"]);
            assert_eq!(
                rules(&gate_diags(&[(name.clone(), completing)], HEAD)),
                ["record-run-kind"]
            );
            assert_eq!(check_record(&name, &auditor_only), [] as [Diag; 0]);
            checked_ledger(&[(name.clone(), auditor_only)]).expect("the ledger is built");
            let earlier = with_sections(passing(), mode, &["Auditor-only checks"]);
            assert_eq!(gate_diags(&[(name, earlier)], HEAD), [] as [Diag; 0]);
        }
    }

    #[test]
    fn an_audit_record_may_carry_the_sections_of_its_run_kind()
    {
        let ok = with_sections(passing(), "delta", &["PR-body claims", "Validation claim"]);
        assert_eq!(check_record(NAME, &ok), [] as [Diag; 0]);
        for section in ["Auditor-only checks", "Completing-audit checks"]
        {
            let audit = with_sections(passing(), "audit", &[section]);
            assert_eq!(check_record("audit-0a82b0aa.json", &audit), [] as [Diag; 0]);
        }
    }

    #[test]
    fn the_gate_owes_the_audit_after_a_reviewer_alone_run()
    {
        let mut records = vec![(NAME.to_owned(), reviewer_alone(2, PASS.0, vec![]))];
        let found = gate_diags(&records, HEAD);
        assert_eq!(rules(&found), ["gate-audit-not-run"]);
        assert_eq!(found[0].at, NAME);
        records.push((
            "audit-0a82b0aa.json".to_owned(),
            run("audit", 3, PASS.0, PASS.1),
        ));
        assert_eq!(gate_diags(&records, HEAD), [] as [Diag; 0]);
    }

    // Defect caught: a sync refused for want of a second audit, or an audit
    // let stand over a change of the PR's own, a failed later audit, or a sync
    // no reviewer read.
    // Defect caught: a host run added or dropped since the audit that the gate
    // relies on, with no reader having judged it.
    #[test]
    fn the_audit_the_gate_relies_on_judged_the_host_runs_the_report_holds()
    {
        let audited = |host_runs: Value| {
            let mut record = passing();
            record["audit"]["host_runs"] = host_runs;
            (NAME.to_owned(), record)
        };
        let check = |records: &[Record], digest: &str| -> Vec<String> {
            let found = host_runs_diag(records, HEAD, &|_| None, digest);
            found.iter().map(|diag| diag.rule.to_owned()).collect()
        };
        let stale = ["gate-host-runs-unaudited"];
        assert_eq!(check(&[audited(json!("ab12"))], "ab12"), [""; 0]);
        assert_eq!(check(&[audited(json!("ab12"))], "none"), stale);
        assert_eq!(check(&[(NAME.to_owned(), passing())], "none"), stale);
        assert_eq!(fields(&audited(json!(7)).1), ["audit.host_runs"]);
        // An audit that stands over syncs is the one that judged them.
        let mut earlier = audited(json!("ab12"));
        earlier.1["stats"]["head"] = json!("1".repeat(40));
        earlier.1["stats"]["mode"] = json!("full");
        let records = vec![
            ("full-11111111.json".to_owned(), earlier.1),
            (NAME.to_owned(), reviewer_alone(2, PASS.0, vec![])),
        ];
        let over = |_: &str| {
            Some(Since {
                synced: true,
                syncs_only: true,
            })
        };
        assert_eq!(host_runs_diag(&records, HEAD, &over, "ab12"), None);
        assert!(host_runs_diag(&records, HEAD, &over, "none").is_some());
    }

    #[test]
    fn an_audit_stands_over_syncs_alone_and_no_audit_replaces_their_reviewer_run()
    {
        let earlier = |number: u64, audit: &str| {
            let mut r = run("full", number, PASS.0, audit);
            r["stats"]["head"] = json!("1".repeat(40));
            ("full-11111111.json".to_owned(), r)
        };
        let over =
            |synced: bool, syncs_only: bool| move |_: &str| Some(Since { synced, syncs_only });
        let alone = (NAME.to_owned(), reviewer_alone(2, PASS.0, vec![]));
        let records = vec![earlier(1, "AUDIT PASS"), alone.clone()];
        let gate =
            |records: &[Record], since: ReadSince| rules(&super::gate_diags(records, HEAD, since));
        assert_eq!(gate(&records, &over(true, true)), [] as [&str; 0]);
        assert_eq!(gate(&records, &over(true, false)), ["gate-audit-not-run"]);
        assert_eq!(gate(&records, &|_| None), ["gate-audit-not-run"]);
        let failed = vec![earlier(1, "AUDIT FAIL"), alone];
        assert_eq!(gate(&failed, &over(true, true)), ["gate-audit-not-run"]);
        let blocking = vec![
            earlier(1, "AUDIT PASS"),
            (
                NAME.to_owned(),
                reviewer_alone(2, "BLOCKING ISSUES", vec![]),
            ),
        ];
        assert_eq!(gate(&blocking, &over(true, true)), ["gate-review-record"]);

        let audit = (
            "audit-0a82b0aa.json".to_owned(),
            run("audit", 2, PASS.0, PASS.1),
        );
        let audited = vec![earlier(1, "AUDIT PASS"), audit];
        assert_eq!(gate(&audited, &over(true, true)), ["gate-sync-unreviewed"]);
        assert_eq!(gate(&audited, &over(false, false)), [] as [&str; 0]);
        // No run with the reviewer at all, and an audit misled by another run
        // kind's checks at the earlier head.
        assert_eq!(
            gate(&audited[1..], &over(false, false)),
            ["gate-sync-unreviewed"]
        );
        let (name, mut r) = earlier(1, "AUDIT PASS");
        r["stats"]["form"] = json!("defects");
        let misled = with_sections(r, "full", &["PR-body claims", "Auditor-only checks"]);
        let records = vec![(name, misled), records[1].clone()];
        assert_eq!(gate(&records, &over(true, true)), ["gate-audit-not-run"]);
    }

    #[test]
    fn a_wording_finding_passes_and_is_named_for_the_reader()
    {
        let mut r = with_sections(passing(), "delta", &["PR-body claims", "Body wording"]);
        assert_eq!(
            gate_diags(&[(NAME.to_owned(), r.clone())], HEAD),
            [] as [Diag; 0]
        );
        r["audit"]["sections"] = json!([
            {"name": "Body wording", "verdict": "PASS", "items": ["Summary: say which cell"]},
        ]);
        let found = gate_diags(&[(NAME.to_owned(), r)], HEAD);
        assert_eq!(rules(&found), ["gate-body-wording"]);
        assert!(!fails(&found, Strictness::ErrorsOnly));
    }

    #[test]
    fn the_ledger_reads_a_reviewer_alone_record()
    {
        let records = vec![(
            NAME.to_owned(),
            reviewer_alone(1, "NON-BLOCKING ISSUES ONLY", vec![finding("a nit", "nit")]),
        )];
        let ledger = ledger(&records);
        assert_eq!(ledger.as_array().map(Vec::len), Some(1));
        assert_eq!(ledger[0]["claim"], "a nit");
    }

    #[test]
    fn the_ledger_takes_recorded_dropped_contested_and_non_blocking_findings()
    {
        let mut blocking = record(
            "BLOCKING ISSUES",
            "AUDIT FAIL",
            vec![
                finding("fixed later", "unverified"),
                finding("disputed", "contested"),
            ],
        );
        blocking["recorded"] = json!([finding("off surface", "unverified")]);
        blocking["dropped"] = json!([finding("dropped", "unverified")]);
        let non_blocking = record(
            "NON-BLOCKING ISSUES ONLY",
            "AUDIT PASS",
            vec![finding("a nit", "nit"), finding("a nit", "nit")],
        );
        let records = vec![
            ("full-0a82b0aa.json".to_owned(), blocking),
            (NAME.to_owned(), non_blocking),
        ];
        let ledger = ledger(&records);
        let claims: Vec<&str> = ledger
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["claim"].as_str().unwrap())
            .collect();
        // Sorted, the duplicate nit once, the unverified surface finding of
        // the blocking run absent.
        assert_eq!(claims, ["a nit", "disputed", "dropped", "off surface"]);
        assert_eq!(ledger[0]["run"], "0a82b0aa");
        assert!(ledger[0].get("stats").is_none());
    }

    /// A defect-form finding.
    fn defect(claim: &str, status: &str) -> Value
    {
        json!({
            "file": "core/kernel/src/a.rs", "line": 10, "status": status,
            "issue": null, "claim": claim, "fix": "check the bound"
        })
    }

    /// A defect-form record.
    fn defect_record(verdict: &str, findings: Vec<Value>) -> Value
    {
        let mut r = record(verdict, "AUDIT PASS", findings);
        r["stats"]["form"] = json!("defects");
        r
    }

    #[test]
    fn a_defect_form_record_is_well_formed()
    {
        for verdict in ["READY TO MERGE", "BLOCKING ISSUES"]
        {
            let r = defect_record(
                verdict,
                vec![defect("a", "unverified"), defect("b", "contested")],
            );
            assert!(check_record(NAME, &r).is_empty(), "{verdict}");
        }
    }

    #[test]
    fn a_defect_form_record_has_no_non_blocking_verdict_nit_or_class()
    {
        let mut r = defect_record("NON-BLOCKING ISSUES ONLY", vec![defect("a", "nit")]);
        r["recorded"] = json!([finding("earlier", "unverified")]);
        assert_eq!(
            fields(&r),
            [
                "verdict",
                "findings[0].status",
                "recorded[0].class",
                "recorded[0].bucket",
                "recorded[0].must_violation",
            ]
        );
    }

    #[test]
    fn an_unknown_record_form_is_reported()
    {
        let mut r = passing();
        r["stats"]["form"] = json!("defect");
        assert_eq!(fields(&r), ["stats.form"]);
    }

    #[test]
    fn the_gate_asks_for_the_recording_of_defects_off_the_surface()
    {
        // An earlier run at another head recorded one defect, the last run
        // the same one again and another.
        let mut first = defect_record("BLOCKING ISSUES", vec![defect("a", "unverified")]);
        first["recorded"] = json!([defect("off", "unverified")]);
        first["stats"]["head"] = json!("1111aaaa22223333");
        first["stats"]["mode"] = json!("full");
        let mut last = defect_record("READY TO MERGE", vec![]);
        let mut other = defect("off two", "unverified");
        other["line"] = json!(20);
        last["recorded"] = json!([defect("off", "unverified"), other]);
        let records = vec![
            ("full-1111aaaa.json".to_owned(), first),
            (NAME.to_owned(), last),
        ];
        let found = gate_diags(&records, HEAD);
        assert_eq!(rules(&found), ["gate-defects-recorded"]);
        assert!(found[0].message.contains("reported 2 defect(s)"));
    }

    #[test]
    fn the_gate_passes_a_ready_defect_form_run_and_fails_a_blocking_one()
    {
        let ready = vec![(NAME.to_owned(), defect_record("READY TO MERGE", vec![]))];
        assert_eq!(gate_diags(&ready, HEAD), [] as [Diag; 0]);
        let blocking = vec![(
            NAME.to_owned(),
            defect_record("BLOCKING ISSUES", vec![defect("a", "unverified")]),
        )];
        assert_eq!(rules(&gate_diags(&blocking, HEAD)), ["gate-review-record"]);
        // A non-blocking verdict passes only in the earlier form.
        let mut late = defect_record("READY TO MERGE", vec![]);
        late["verdict"] = json!("NON-BLOCKING ISSUES ONLY");
        assert!(!reviewer_passes(&late));
        late["stats"].as_object_mut().unwrap().remove("form");
        assert!(audit_passes(&late) && reviewer_passes(&late));
    }

    #[test]
    fn an_earlier_form_record_still_meets_the_gate()
    {
        let records = vec![(
            NAME.to_owned(),
            record("NON-BLOCKING ISSUES ONLY", "AUDIT PASS", vec![]),
        )];
        assert_eq!(gate_diags(&records, HEAD), [] as [Diag; 0]);
    }

    #[test]
    fn the_gate_reads_the_findings_of_the_run_an_audit_completes()
    {
        // The audit record that completes a run of the reviewer alone lists
        // no finding of its own; the run it completes left one on the surface.
        let mut audit = run("audit", 3, "NON-BLOCKING ISSUES ONLY", "AUDIT PASS");
        audit["findings"] = json!([]);
        let records = vec![
            (
                NAME.to_owned(),
                reviewer_alone(
                    2,
                    "NON-BLOCKING ISSUES ONLY",
                    vec![finding("drift", "unverified")],
                ),
            ),
            ("audit-0a82b0aa.json".to_owned(), audit.clone()),
        ];
        let found = gate_diags(&records, HEAD);
        assert_eq!(rules(&found), ["gate-findings-recorded"]);
        assert!(found[0].message.starts_with("1 finding"));
        // An audit after an audited run completes nothing.
        let records = vec![
            (
                NAME.to_owned(),
                run("delta", 2, "READY TO MERGE", "AUDIT PASS"),
            ),
            ("audit-0a82b0aa.json".to_owned(), audit),
        ];
        assert_eq!(gate_diags(&records, HEAD), [] as [Diag; 0]);
    }

    #[test]
    fn the_ledger_copies_the_fields_of_either_form()
    {
        let records = vec![(NAME.to_owned(), {
            let mut r = defect_record("BLOCKING ISSUES", vec![]);
            r["recorded"] = json!([defect("off surface", "unverified")]);
            r
        })];
        let ledger = ledger(&records);
        assert_eq!(ledger[0]["claim"], "off surface");
        assert!(ledger[0].get("class").is_none());
        assert_eq!(ledger[0]["run"], "0a82b0aa");
    }

    #[test]
    fn a_release_run_contested_finding_enters_the_ledger_only_with_a_ruling()
    {
        let mut split = defect("refuters split", "contested");
        let mut ruled = defect("ruled", "contested");
        ruled["ruling"] = json!("a known issue");
        let r = defect_record("BLOCKING ISSUES", vec![split.clone(), ruled]);
        let records = vec![("full-0a82b0aa.json".to_owned(), r.clone())];
        let claims: Vec<Value> = release_ledger(&records)
            .iter()
            .map(|e| e["claim"].clone())
            .collect();
        assert_eq!(claims, [json!("ruled")]);
        // In a pull request's ledger the author's dispute is the contest.
        assert_eq!(ledger(&records).as_array().map(Vec::len), Some(2));
        split["ruling"] = json!("  ");
        let blank = defect_record("BLOCKING ISSUES", vec![split.clone()]);
        assert_eq!(
            release_ledger(&[("full-0a82b0aa.json".to_owned(), blank)]),
            [] as [json::Value; 0]
        );
        // The workflow lists a split finding under `undecided`.
        let mut ruled_undecided = split.clone();
        ruled_undecided["claim"] = json!("ruled undecided");
        ruled_undecided["ruling"] = json!("fixed in the release fix PR");
        let mut r = defect_record("BLOCKING ISSUES", vec![]);
        r["undecided"] = json!([split, ruled_undecided]);
        let claims: Vec<Value> = release_ledger(&[("full-0a82b0aa.json".to_owned(), r)])
            .iter()
            .map(|e| e["claim"].clone())
            .collect();
        assert_eq!(claims, [json!("ruled undecided")]);
    }

    #[test]
    fn the_merged_pull_requests_are_read_from_the_merge_subjects()
    {
        let subjects = "Merge pull request #871 from kottlerg/cleanup/x\n\
                        docs: a direct commit\n\
                        Merge pull request #12\n\
                        Merge pull request #9x from y\n\
                        Merge branch 'master' into z\n";
        assert_eq!(merged_prs(subjects), [871, 12]);
    }

    fn ledger_args(pr: Option<u64>, release: Option<&str>, from: Option<&str>) -> ReviewLedgerArgs
    {
        ReviewLedgerArgs {
            pr,
            release: release.map(str::to_owned),
            from: from.map(str::to_owned),
            file: Vec::new(),
            check: false,
        }
    }

    #[test]
    fn the_ledger_target_is_a_pull_request_or_a_release()
    {
        assert_eq!(
            ledger_target(&ledger_args(Some(872), None, None)).unwrap(),
            LedgerTarget::Pr(872)
        );
        assert_eq!(
            ledger_target(&ledger_args(None, Some("0.1.4"), Some("v0.1.3"))).unwrap(),
            LedgerTarget::Release {
                version: "0.1.4".to_owned(),
                from: "v0.1.3".to_owned()
            }
        );
        for bad in [
            ledger_args(None, None, None),
            ledger_args(None, Some("0.1.4"), None),
            ledger_args(Some(1), Some("0.1.4"), Some("v0.1.3")),
        ]
        {
            let err = ledger_target(&bad).unwrap_err().to_string();
            assert!(err.starts_with("name a pull request number"), "{err}");
        }
    }

    #[test]
    fn the_release_version_is_three_runs_of_digits()
    {
        assert_eq!(release_version("10.0.12").unwrap(), "10.0.12");
        for bad in ["0.1", "0.1.4.1", "v0.1.4", "0..4", "0.1.x", ""]
        {
            let err = release_version(bad).unwrap_err().to_string();
            assert!(err.starts_with("--release takes"), "{bad}: {err}");
        }
    }

    #[test]
    fn the_gate_fails_an_audit_that_completes_a_blocking_reviewer_run()
    {
        // The audit record wrongly states READY TO MERGE; the run it completes
        // blocked.
        let records = vec![
            (
                NAME.to_owned(),
                reviewer_alone(2, "BLOCKING ISSUES", vec![finding("a", "unverified")]),
            ),
            (
                "audit-0a82b0aa.json".to_owned(),
                run("audit", 3, "READY TO MERGE", "AUDIT PASS"),
            ),
        ];
        let found = gate_diags(&records, HEAD);
        assert_eq!(rules(&found), ["gate-review-record"]);
        assert_eq!(found[0].at, NAME);
    }

    #[test]
    fn the_gate_fails_an_audit_that_completes_a_reviewer_run_with_a_failed_agent()
    {
        let mut failed = reviewer_alone(2, "READY TO MERGE", vec![]);
        failed["stats"]["failed"] = json!(["pr-reviewer"]);
        let records = vec![
            (NAME.to_owned(), failed),
            (
                "audit-0a82b0aa.json".to_owned(),
                run("audit", 3, "READY TO MERGE", "AUDIT PASS"),
            ),
        ];
        let found = gate_diags(&records, HEAD);
        assert_eq!(rules(&found), ["gate-review-record"]);
        assert_eq!(found[0].at, NAME);
    }

    #[test]
    fn a_re_audit_after_a_failed_audit_completes_the_same_reviewer_run()
    {
        let records = vec![
            (
                NAME.to_owned(),
                reviewer_alone(2, "BLOCKING ISSUES", vec![finding("a", "unverified")]),
            ),
            (
                "audit-0a82b0aa.json".to_owned(),
                run("audit", 3, "READY TO MERGE", "AUDIT FAIL"),
            ),
            (
                "audit-0a82b0aa-2.json".to_owned(),
                run("audit", 4, "READY TO MERGE", "AUDIT PASS"),
            ),
        ];
        let found = gate_diags(&records, HEAD);
        assert_eq!(rules(&found), ["gate-review-record"]);
        assert_eq!(found[0].at, NAME);
        // A run with the reviewer between them ends the reach: the audit
        // completes nothing, and the delta run's own record stands.
        let mut between = records;
        between.insert(
            1,
            (
                "delta-0a82b0aa-2.json".to_owned(),
                run("delta", 3, "READY TO MERGE", "AUDIT PASS"),
            ),
        );
        between[2].1["stats"]["run"] = json!(4);
        between[3].1["stats"]["run"] = json!(5);
        assert_eq!(gate_diags(&between, HEAD), [] as [Diag; 0]);
    }

    #[test]
    fn the_release_ledger_keeps_the_entries_for_the_files_named()
    {
        let mut other = defect("b", "unverified");
        other["file"] = json!("docs/a.md");
        let entries = vec![defect("a", "unverified"), other];
        assert_eq!(for_files(entries.clone(), &[]).len(), 2);
        let kept = for_files(entries, &["./docs/a.md".to_owned()]);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0]["claim"], "b");
    }
    // A malformed record yields no ledger: `review-ledger` writes nothing from
    // it, where it once read an unparseable file as a record without findings.
    #[test]
    fn a_malformed_record_builds_no_ledger()
    {
        let mut kept = passing();
        kept["recorded"] = json!([finding("off the surface", "unverified")]);
        let ledger = checked_ledger(&[(NAME.to_owned(), kept.clone())]).unwrap();
        assert_eq!(ledger.as_array().map(Vec::len), Some(1));

        let errors = checked_ledger(&[
            (NAME.to_owned(), kept),
            ("full-0a82b0aa.json".to_owned(), Value::Null),
        ])
        .unwrap_err();
        assert_eq!(rules(&errors), ["record-shape"]);

        let mut nameless = passing();
        nameless["stats"]["mode"] = json!("full");
        let errors = checked_ledger(&[(NAME.to_owned(), nameless)]).unwrap_err();
        assert_eq!(rules(&errors), ["record-name"]);
    }

    // A release ledger names the record files that are not JSON objects, and
    // refuses them, rather than reading them as records without findings.
    #[test]
    fn a_release_ledger_refuses_an_unread_record()
    {
        let records = [
            (NAME.to_owned(), passing()),
            ("full-1234abcd.json".to_owned(), Value::Null),
            ("audit-1234abcd.json".to_owned(), json!([])),
        ];
        assert_eq!(
            unread(&records),
            ["full-1234abcd.json", "audit-1234abcd.json"]
        );
        let dir = Path::new("target/xtask/review/release-v0.1.5");
        let err = refuse_unread(dir, &records).unwrap_err().to_string();
        assert!(
            err.contains("full-1234abcd.json, audit-1234abcd.json"),
            "{err}"
        );
        refuse_unread(dir, &records[..1]).unwrap();
    }
}
