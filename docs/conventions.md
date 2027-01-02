# Project Conventions

Conventions for versioning, backlog tracking, commit messages, branch and PR workflow, CI gating,
and release production.

---

## Versioning

Three independent versioning axes; each axis answers a different question and bumps on its own
cadence.

### Project version (Seraph `X.Y.Z`)

The top-level identifier. Workspace-inherited Cargo crate version and git tag at every release point
are three views of the same number.

- `X = 0` — pre-stable notification. Stays `0` until the system is judged stable enough for a 1.0
  commitment.
- `Y` — milestone counter. Each bump corresponds to a named milestone with documented contents.
- `Z` — patches between milestones. Bumps only when there is value in tagging a specific known-good
  point between `Y` releases. Stays at `0` if no patches ship.

The workspace root `Cargo.toml` carries `[workspace.package] version = "X.Y.Z"`. Every workspace
member declares `version.workspace = true` and inherits the project version.

A workspace member MAY declare its own independent `version = "..."` only when **both** of the
following hold:

- The member has distinct identity as a user-facing program that would be recognized as a separate
  thing (shell, terminal, editor, network tool, package manager) — not a demo, benchmark, or test
  fixture.
- The member is not core to the OS: the system boots and runs without it. It is the kind of
  component that could plausibly be optional, swapped for an alternative, or distributed separately
  — now or in the far future — even if today it is tightly interconnected with the rest of the tree
  and still primitive.

OS-internal services, kernel, bootloader, ABI crates, shared utility crates, `xtask`, runtime shims,
and the demo/benchmark/test programs do not qualify and MUST stay workspace-inherited. The opt-out
is a one-time decision per member, recorded with a comment in that member's `Cargo.toml` naming the
criterion that justifies it. A member that stops meeting both criteria returns to the workspace
version, and the comment is removed from its `Cargo.toml`.

An opted-out member's version is independent of the project version and MAY sit below it — a
still-primitive `shell` at `0.0.1` below the project's `0.Y.Z` is expected, not an error.

The opt-out covers the program's whole subtree: any internal library extracted from the program (for
testability or structure) and the program's own test harness carry the **same** explicit version as
the program and bump in lockstep with it. They are not independent version axes. Cargo cannot
enforce this lockstep across separate manifests, so it is maintained by hand and noted in each
child's `Cargo.toml`.

### ABI / wire-protocol versions

The program interface is what a binary built apart from the image relies on: the system calls, the
handover structures, the IPC labels of `shared/ipc` and the protocol crates, the bootstrap rounds,
and the kernel's fault messages. It changes under the rules below, which
[docs/ipc-design.md](ipc-design.md) § Interface Versions applies to each kind of IPC peer.

- A handover structure with one writer and one reader has a hand-maintained integer constant in the
  ABI crate that owns it: `BOOT_PROTOCOL_VERSION`, `INIT_PROTOCOL_VERSION` and
  `PROCESS_ABI_VERSION`. Every breaking change to its layout or field semantics MUST bump the
  constant, and the reader refuses a mismatch where the structure is handed over. From v1.0.0 a
  breaking change to a structure that a binary built apart from the image reads (`ProcessInfo`)
  MUST also raise `MIN_SERVED_RELEASE` to the release that makes it.
- An IPC label, a system call number, a bootstrap round kind and a fault kind each name one request
  shape, one reply shape and one meaning. Before v1.0.0 a change MAY alter one in place. From v1.0.0
  a change to a released one MUST add a new one and leave the old one served, and the old one is
  retired only at a release whose notes announce the retirement and its migration.
- Every binary declares the release it was built for, the project version of its `process-abi`, in
  its `.note.seraph.release` note. procmgr refuses to create a process from a binary without the
  note, or from one that declares a release newer than the image's or older than the oldest release
  the image serves (`MIN_SERVED_RELEASE`). Before v1.0.0 the oldest release served is the image's
  own. From v1.0.0 it rises only at a release whose notes announce it.
- No request carries a version word, no badge carries a version, and no label module has a version
  constant. The payload of a `QUERY_DEVICE_INFO` reply carries the version of its layout, which the
  driver that reads it checks (`shared/ipc/src/devmgr_labels.rs`).
- These versions are independent of Cargo crate versions; the release a binary declares is a
  project version.

### Cargo crate versions

For workspace-inherited crates (the default), crate metadata version moves in lockstep with the
project version. For opt-out crates (see above), the crate's `Cargo.toml` `version = "..."` is the
source of truth and bumps on its own cadence.

## Backlog Tracking

Open Issues on GitHub are the canonical record of outstanding work. The repo URL is the
authoritative listing surface.

### Labels

Every Issue MUST carry at least one **Subsystem** label and at least one **Class** label.

- **Subsystem labels** name a workspace component or area: one label per kernel/service/driver/ABI
  crate/shared crate/tooling area. The canonical set is whatever `gh label list` returns; new
  components add their own label when filed.
- **Class labels** name the work's nature:
  - `bug` — Defect against current code with a reproducer or clear failure mode.
  - `design` — Open question with no decided answer yet.
  - `cleanup` — Refactor, dead-code removal, audit-finding fix, structural realignment.
  - `feature` — Decided new functionality that needs building.
  - `perf` — Performance gap with a measurable target.
  - `security` — Vulnerability, hardening, or threat-model concern.
  - `infra` — CI, build, tooling, xtask, harness; non-shipping.

### Milestones

Each `Y` bump (`v0.1.0`, `v0.2.0`, …) and each `Z` patch (`v0.1.1`, …), shipped or planned, has
a GitHub milestone. The current milestone is the lowest-versioned open one. Only an Issue that
cannot be worked on now MAY stay unassigned: it needs hardware the project does not have, it is
not possible yet, or whether it belongs in the project is itself undecided. Its body MUST state
which. Every other Issue carries a milestone from creation: the current milestone, a later one
when it depends on an Issue of that milestone, or the planned milestone a planning Issue assigns
it, which its body names. A planning Issue's sequence of planned milestones, each with its theme,
is the maintainer's to approve. The size of a milestone and the date of a release are not reasons
for a later milestone or for none, nor for moving an Issue out of its milestone. A follow-up Issue
the pre-merge review files (§ Follow-up Issues) MUST carry the current milestone: it records
findings on work the current release contains, and step 7 of § Release Production settles it
when the release closes. A rolling Issue belongs to that one milestone: step 7 closes it, and it
is never moved to a later milestone. The rule applies to open Issues filed before it: the
maintainer assigns each a milestone or confirms which of the three reasons keeps it unassigned.
An Issue that closes without a milestone, or under one other than the current milestone, MUST
be assigned the current milestone when it closes, apart from a rolling Issue, which step 7 of
§ Release Production closes in its own milestone; step 7 decides the release a closed Issue
settles on. A pull request MUST NOT carry a milestone; milestones are assigned to Issues only.

### Commit and PR cross-references

- Commit messages MAY reference Issues by `#N` where useful.
- A commit or PR description that changes an Issue without closing it (ticking items on a
  follow-up Issue it drains in part) MUST reference it via `Refs #N`, which auto-closes nothing.
  One `Refs` MAY name several Issues as a list on its line (`Refs #N, #M`, or `Refs #N and #M`),
  and every `#N` of the list is a referenced Issue. The list's numbers are joined by commas,
  `and`, or spaces alone; anything else between them (a remark, a semicolon, a line break)
  ends the list, and a number after it needs its own `Refs`.
- A PR that closes an Issue MUST reference it via `Fixes #N` / `Closes #N` in its description, so
  the merge auto-closes the Issue. Manual `gh issue close` after the fact is a procedural miss,
  not a substitute.
- A GitHub closing keyword (`close`, `closes`, `closed`, `fix`, `fixes`, `fixed`, `resolve`,
  `resolves`, or `resolved`, in any letter case) directly before a reference to Issue N (`#N`,
  `<owner>/<repo>#N`, or the Issue's URL), with at most a colon and whitespace between them, MUST
  appear only in the description of a PR that closes Issue N, and MUST NOT appear in a commit
  message. GitHub closes the Issue when that text reaches `master`, whatever words follow the
  reference; an Issue closes by a PR's merge, since no commit reaches `master` without a PR; and
  a keyword in a commit cannot be withdrawn without rewriting the commit. Other forms of those
  verbs (`closing`, `fixing`, `resolving`) are not closing keywords. A keyword separated from the
  reference by other words, as in the `(fixed by PR #M)` marker of § Branch and PR Workflow, is
  not a closing reference.

### Acceptance checklist discipline

- Issue bodies SHOULD list acceptance criteria under `## Acceptance` as GitHub task-list checkboxes
  (`- [ ]`).
- Before closing an Issue (or merging the PR that auto-closes it), every `- [ ]` under
  `## Acceptance` MUST be flipped to `- [x]`. An unticked box at close indicates either incomplete
  work or stale criteria; one of the two MUST be reconciled — finish the work, or edit the Issue to
  drop the obsolete criterion with a one-line rationale in the closing comment.
- Updating the Issue body is `cargo xtask issue-edit <N> --body-file <file>`, which refuses a
  body that lost items and keeps a backup, or the web UI. PRs that close Issues SHOULD include
  the tick-through edit in the same merge action — the closing comment on the Issue MAY also
  confirm "all acceptance criteria met".
- This rule retro-applies: existing closed Issues with unticked boxes MAY be left alone, but no new
  Issue MAY close with unticked acceptance criteria.

### Historical naming

The identifier `usertest` formerly named the services-tier integration test
harness, which lived at `base/usertest/`. The `base/`→`programs/` and
`usertest`→`svctest` rename relocated that harness to `services/svctest/`
(log prefix `[svctest]`), freeing the `usertest` name. The reclaimed name now
identifies the programs-surface orchestrator at `apps/usertest/` (log
name `usertest`) — see [testing.md](testing.md) for the current
tier taxonomy and conventions. References to `usertest` predating the rename
(commit messages, PR descriptions, closed Issues) refer to the historical
services-tier harness, not the current programs-surface one; open Issues
were swept to use `svctest` where they meant the services-tier harness.

## Commit Messages

A small departure from a SHOULD rule of this section (a subject or a body line at most five
columns over its limit, on at most two lines of one commit) is accepted without a history
rewrite: the PR body names the commit and the departure. A larger one is accepted when the PR
body records the maintainer's acceptance of it, as a statement of that decision. A history
rewrite (§ Operations) is for a MUST violation.

### Title

- One line, SHOULD be ≤ 72 characters.
- Form: `<scope>: <summary>`.
- `<scope>` names what the commit touches: a component path (`kernel`, `xtask`, `services/init`), a
  directory (`docs`, `.github`), a workspace-wide topic (`treewide`), or comma-separated
  combinations (`ci, xtask`; `docs, claude`). Use the narrowest scope that covers the change.
- `<summary>` describes what changed and MAY use `;` to delimit independent sub-changes within one
  commit.
- `<summary>` MUST NOT contain planning labels as
  [documentation-standards.md](documentation-standards.md) § Incomplete Work Markers defines
  them. Components and concrete what-changed text only.
- `<summary>` MUST NOT include Issue references, task IDs, branch names, or other transient
  identifiers. Issue references belong in the body.
- A merge commit is exempt from the Title rules: git's default subject for a merge of the base
  branch into a feature branch and GitHub's PR-merge subject both name branches, and GitHub's also
  carries the PR number.

### Body

- Optional for trivial changes (typo fixes, single-line tweaks).
- Expected for substantive changes: explain the why, not the what (the diff shows the what).
- SHOULD wrap at ~72 columns.
- A body MUST NOT carry a closing keyword; the PR description closes an Issue
  (§ Commit and PR cross-references). `Refs #N` names an Issue the commit touches.

### Style

- No emojis.
- No tool or assistant attribution, in a commit message or a PR description: no attribution
  trailer and no link to an assistant session.
- No `Co-authored-by` trailers unless the change was genuinely co-authored.
- No tool output in a PR description, an Issue, or a comment on either: a line a command
  printed for its user (advice on stderr, a status line) is not the author's text. Tool output
  quoted as evidence stands in a fenced code block. `cargo xtask pr-check` checks the PR body
  and the bodies of the Issues it closes or references
  ([xtask/README.md](../xtask/README.md#cargo-xtask-pr-check)).
- No quotation of the maintainer. [documentation-standards.md](documentation-standards.md)
  § Tone and Language owns the rule for every tracked file and for permanent text, commit
  messages included: a decision of the maintainer is stated as a decision, in the project's
  own words, and what the maintainer wrote in a working session is not quoted. A PR
  description, an Issue, and a comment on either MUST follow the same rule.

### Operations

- Commits MUST NOT skip pre-commit hooks (`--no-verify`). Hook failure indicates a real problem; fix
  the underlying issue and commit again.
- Commits on `master` are immutable: no amend, no rewrite, no force push.
- On feature branches before merge, amending and force-pushing your own branch is fine and often
  preferable to a "fix typo" commit. The merge into `master` is the commit that lands.

## Branch and PR Workflow

All work — including single-line fixes and documentation changes — flows
through a short-lived feature branch and a PR. Direct commits to `master`
are forbidden; `master` MUST NOT receive force pushes.

- PRs have no second human reviewer; the file-by-file diff view, line
  comments, and CI status integration are the value, and the pre-merge
  review (§ Pre-merge review) gates the merge alongside CI.
- CI MUST gate merge: a PR merges only with green CI at its head. A PR
  that merges without a sync (§ Syncing with `master`) was not built with
  the commits `master` gained after its merge base, so `master`'s own CI
  run checks each merge (§ CI Gating). Branches MAY have intermediate
  failures.
- PRs that close an Issue MUST carry `Fixes #N` / `Closes #N` in the PR
  description so merge auto-closes the Issue. The acceptance-checklist
  tick-through (§ Acceptance checklist discipline) lands in the same merge
  action.

### Pre-merge review

Merge is gated by the pre-merge review: the `pr-reviewer` and `pr-auditor` agents
(`.claude/agents/`), invoked directly and in parallel, run the adversarial code review and the
closure audit, and their prose verdict lines are the gate. The reviewer reports defects only
(§ Findings), in a bounded number of rounds (§ Rounds); the audit checks the PR's claims against
the diff. `.claude/skills/pr-review/SKILL.md` gives the assistant's procedure.

The review of a head starts once the head is pushed and the local validation the change owes has
passed, apart from a run the `## Validation` section reports as pending, which makes the run one
of the reviewer alone (below). It runs while the head's CI runs and does not wait for the CI
result. A fix round is pushed, and its run started, without waiting for the CI of the head it
replaces. A red CI is read and fixed as before, and what its fix owes follows § Rounds and
§ Auditor-only run. The merge condition still needs green CI at the head.

A run MAY be made with the reviewer alone in two cases. Its record is a `full` or `delta` record
that states the audit as not run (`audit_verdict` `NOT RUN`, `audit` `null`).

- The PR body's `## Validation` section reports a local run as pending, since an audit of that
  head would fail on that report alone. The audit that run leaves owed is made once the runs are
  reported: with the next run when a fix round has moved the head, and otherwise alone at the same
  head, as an `audit` record there that completes the run and carries its verdict and findings.
- Only syncs moved the head since a run whose audit passed, and that audit stands
  (§ Syncing with `master`).

An audit finding is a wording finding when correcting it changes the words of the PR body and none
of the facts the audit checks: a box, an Issue reference or closure, a commit, a head, a command, a
count, an outcome, which runs are owed, and what the change does. The auditor decides which a
finding is, never the PR's author, and lists the wording findings in a section of their own that
does not fail the audit. Each MUST be corrected in the body before the merge, and the correction
owes no new audit run. An edit of the body that changes one of those facts after the audit owes the
audit again. What this gives up: nobody but the gate's reader reads the corrected words before the
merge.

The runs report (§ PR-body checklist discipline) is made from the run records by a command, so the
audit reads it as fact and not as prose. What the audit judges is the host runs in it: whether they
are the ones the PR owes, at heads that cover the merge head, and whether each outcome that is not a
pass blocks. The report states the digest of those rows, the audit's record states the digest the
audit read, and the merge gate refuses an audit whose digest is not the report's now. So a host run
made, or a run that failed, after the audit owes the audit again, and a passing proof or fuzz run
made after it owes only the report's refresh, since a script checks those two kinds.

The reviewer verdict is:

- `BLOCKING ISSUES` when a defect is on the review surface or a reviewer returned no result;
- `READY TO MERGE` otherwise.

A PR meets the merge condition when its CI is green, its head contains `master` at a tip that
admits its merge (§ CI Gating) or meets the conditions to merge without it (§ Syncing with
`master`), and the last run at its head is a completed run (one with the reviewer and the auditor, a
run of the reviewer alone that its audit has completed or over which an earlier audit stands, or the
auditor-only run of § Auditor-only run) with no failed agent, `AUDIT PASS`, and the reviewer verdict
`READY TO MERGE`.

A PR MUST NOT merge before it meets the merge condition. `cargo xtask pr-check <N> --gate`
checks the part of the condition a script can decide and names the rest for its reader, the
release PR's need of an approval included. In an orchestrated batch the orchestrator merges a PR
that meets it, with no further decision of the maintainer. A session working alone with the
maintainer reports that the PR meets the condition, and the maintainer's instruction to merge is
the one decision left. The release PR does not meet the merge condition before the maintainer has
approved the release (§ Release Production, step 6).

Every defect a run reports is fixed or recorded as the subsections below say. A finding MUST NOT
be waived or ruled outside the standards.

### Contested findings

A finding the PR's author disputes, on the facts or on the rule it cites, is contested. It MUST
NOT be waived, and it is decided, not left open:

- In an orchestrated batch the orchestrator decides it. Before deciding, it has the reviewer
  re-read the finding against the author's argument in one delta run, since the author and the
  orchestrator both want the PR merged and the reviewer does not; the re-read informs the
  decision, which stays the orchestrator's.
- The orchestrator's decision is put to the maintainer for approval when it is a major change: a
  major design decision, a change to a standard, or a change to what a rule in `docs/` or an
  instruction file requires. A design question no document settles, a resolution that expands the
  PR's scope, and a disagreement between the author and the orchestrator are not reasons to pass
  the decision on: the orchestrator reads what the finding turns on and decides. In a session
  working alone with the maintainer the finding is put to the maintainer, since the author would
  otherwise decide its own dispute.

The decision resolves the finding:

- On the surface it MUST resolve in the same PR: as a fix; as a clarification of the rule it
  misread; or, when it is found false on the facts, as a clarification of the code or document
  it misread.
- Off the surface it is recorded, with the decision, on the Issue that records it
  (§ Recording findings); or, when it misread a rule, it is resolved by the clarification of
  that rule alone, which is its record.

### Auditor-only run

A fix round MAY be followed by an auditor-only run, the closure audit alone, when both hold:

- the last run with the reviewer completed with no failed agent;
- the round's delta (from the head that run reviewed to the new head) is documentation or
  comments only, as [testing.md](testing.md#coverage-tiers) § Coverage tiers defines it, and holds
  no sync, which owes a run with the reviewer (§ Syncing with `master`).

The audit checks the PR body's claims, the recording of findings, the validated head, and the
closing conditions at the new head. Since no code read covers a changed comment or document in
that run, it owes a contract-drift check: every comment or document statement the PR's own
change in the delta alters is compared against the code it describes, and one the code
contradicts is a FAIL. It reads that
last run's record, confirms that the delta delivers each fix the round claims, and fails a
defect that run left on the surface that the delta does not fix.

The audit states the reviewer verdict: that of the last run with the reviewer, read with the
delta's fixes. It is `READY TO MERGE` when the delta fixes every defect that run left on the
surface, and `BLOCKING ISSUES` otherwise.

Any later delta that changes anything but documentation or comments, or that holds a sync, takes a
run with the reviewer.

The auditor applies the checks of this run, and those of the audit that completes a run of the
reviewer alone (§ Pre-merge review), only when its invocation names that run kind in the fixed
line `.claude/skills/pr-review/SKILL.md` gives; a `since` head or a record path alone never
selects them. `cargo xtask review-ledger` rejects the record of a run with the reviewer whose
audit carries either check.

### Syncing with `master`

A PR's head MUST contain `master` when it merges, unless all of these hold at the merge:

- the PR's head and `master`'s tip have one merge base;
- `master`'s change since that merge base (`git diff --name-only --no-renames <merge base>
  master`, so a rename names both its paths) names no file that the PR's own change from it
  names, apart from Markdown files that no build embeds;
- GitHub reports the PR mergeable without conflict, and, when the two changes share such a
  Markdown file, `master` changed it only since its previous release tag and a trial merge of
  the PR's head into `master`'s tip (`git merge-tree --write-tree`) is clean;
- `master`'s tip admits a merge (§ CI Gating): its CI run has finished green, or the PR joins
  the batch above the newest green run.

The PR's green CI at its head and its run record for the head are owed as for any merge. When
`master`'s change names a file the PR changes other than Markdown that no build embeds, comment-only
or not, or when a shared Markdown file does not merge clean or was changed by `master` before its
previous release tag, the PR syncs before it merges, under the rules below; the gate's
`gate-includes-master` refusal names which. A Markdown file that both changed and that merges clean
owes no sync: the merge combines the two edits without anyone reading them together, so two edits
that contradict each other in one document are caught by the composition check after the merge
(§ Composition check), which reads the files two merges since the previous release tag share, or,
for a Markdown-only merge, which owes no such check, by the release review, which reads the merges
since that tag. A shared Markdown file that `master` changed before that tag is outside the reach of
both, so it owes a sync.
`master`'s change holds every merge of the batch that the PR's head does not contain, so a PR joins
a batch only when no merge of it before the PR's own shares a file with it under these rules, apart
from a merge the head contains, which a sync built the head with; two PRs that share only Markdown
may both join a batch when the second still merges clean onto the tip that holds the first.
`cargo xtask pr-check <N> --gate` checks these conditions and prints which case held.

A sync is a merge of `master` into the PR's branch. Whatever it brings in, it owes two things at
the synced head:

- a passing CI run, which boots the cells the PR's change owes there (§ CI Gating);
- a `delta` run with the reviewer, which judges the sync as § Rounds says.

The validated head before the sync stands, and so does an audit that passed at an earlier head when
only syncs lie between that head and the synced one, so the run MAY be of the reviewer alone
(§ Pre-merge review). Neither stands over a sync whose merge resolved a conflict in code: that sync
owes the PR's validation set ([testing.md](testing.md#coverage-tiers) § Coverage tiers, What a PR
runs locally) again at the synced head, each local host run under its own rule (When the runs are
owed), and an audit of the new report. A conflict is in code when git's merge of the sync's two
parents (`git merge-tree --write-tree`) reports it in any file but Markdown that no build embeds.

One run a sync can owe with no conflict at all is a proof. A harness the PR owes a local run of
(§ PR-body checklist discipline) is proved as the head holds it, and a sync can bring in a change to
what the harness is made of: a helper, a property function or a constant it reads. Its run is then
owed again at the synced head, and the runs report is made again with it; the validated head and the
audit stand, since that run passed and a script checks it. `cargo xtask pr-check` names each such
harness (`pr-proof-runs`). A fuzz run is owed again only by the PR's own change, which a sync
without a conflict in code leaves as it was.

What this gives up: a failure that the PR's change and the incoming one cause together, and that no
CI cell shows, is found at the release host runs and not at the PR; and a claim of the PR body that
the incoming change makes stale is not audited again.

### Findings

A review reports one class of finding, a defect:

- behaviour that is wrong or unsafe: a logic error, unsoundness, a memory or concurrency defect,
  a resource leak, or a structure whose width does not follow the CPU count as
  [coding-standards.md](coding-standards.md) § CPU-Count Width requires;
- a broken contract between components: a caller, an ABI, an IPC protocol, a command line, or
  a documented promise that the code no longer keeps;
- a document statement that would make its reader write wrong code: a statement of behaviour,
  of a contract, or of a rule that the code or the owning document contradicts.

A review reports nothing else. Wording, wrapping, naming, the form of a commit message, the form
of a `## Summarized By` list, a document that could read better, and a test the surrounding
pattern would add are not defects: what a script can decide of them, `cargo xtask` checks in CI
(`lint-docs`, `commit-check`, `pr-check`), and what it cannot is not enforced by review. A
defect on the review surface blocks the merge and is fixed in the PR. A defect off the surface
is recorded (§ Recording findings) before the merge, not fixed.

### Review surface

The review surface of a change is what it touches:

- the changed hunks and the items that contain them (a function, a paragraph, a section, a table
  row, a list; for a hunk inside a file header, the header block of license, path, and
  description);
- everything the change introduces;
- the callers and reverse dependencies of what it changes;
- a defect anywhere in a touched file, unless an open Issue already names it.

Work an open Issue already names, filed with the maintainer's approval, is off the surface of
every other PR; a defect in it is recorded against that Issue. A follow-up Issue
(§ Follow-up Issues) names defects, not work: it takes nothing off any PR's surface, so a
defect it holds is, unless the ledger lists it (§ Ledger), reported and fixed or recorded
wherever this definition puts it.

### Rounds

A PR's review runs in bounded rounds. The first run with the reviewer is a `full` run over the
whole PR. Every later run with the reviewer is a `delta` run since the head the last run with
the reviewer reviewed, and judges only:

- whether each defect an earlier run left on the surface is fixed at the head;
- the delta's own change: its hunks and the callers and reverse dependencies of what it
  changes. The incoming diff of a sync is not the PR's change.

A delta run raises no new finding on code an earlier round passed: a defect outside the delta's
own change that an earlier run did not report does not affect the verdict, whatever its anchor.
The reviewer reports it as out of bound, and it is recorded (§ Recording findings).

The run with the reviewer that a sync owes (§ Syncing with `master`) also judges the sync: how
the incoming change composes with the PR's own change in the files both touch, and any conflict
the merge resolved.

### Follow-up Issues

The follow-up Issue of a scope is the one open Issue of the current milestone (§ Milestones)
whose title is `<scope>: defects found by review`, where `<scope>` is a commit-title scope
(§ Commit Messages), the narrowest that covers the file. It holds defects only (§ Findings),
each found off the surface of the PR whose review found it, and every PR's such defects in that
scope append to it, so it is also called the rolling Issue. A scope has at most one in each
milestone, and the rolling Issues of earlier milestones carry the same title. It is filed only
when the scope has none open in the current milestone, with that milestone and the labels
§ Labels requires. Filing it needs no approval of its own: the maintainer's standing approval
covers the rolling Issue of a scope that has none.

An open Issue whose title begins `<scope>: defects found by PR #N's review`, filed before the
rolling Issues, is a follow-up Issue under every rule of this section; a finding recorded in its
scope goes to the rolling Issue unless the recording PR drains it.

A follow-up Issue is drained in batch, by a PR that changes its scope for another reason or by a
sweep PR that drains several scopes' Issues; no merge requires a drain. A PR that fixes recorded
items:

- ticks each on the Issue in the same push, appending `(fixed by PR #M)` with its own number;
- copies those items, ticked, into its own `## Acceptance` section;
- MUST reference the Issue with `Refs #N`;
- closes an Issue of the earlier pattern (`<scope>: defects found by PR #N's review`) only when
  no item is left open once the findings of its last run are recorded, and then carries
  `Fixes #N` beside the `Refs #N`;
- MUST NOT close a rolling Issue. The rolling Issue is the one recording sink of its scope for
  its milestone, so that a scope has one such Issue per milestone and not one per PR. It
  belongs to that milestone alone: step 7 of § Release Production closes it, and it is never
  moved to a later milestone. An item still open then, or ticked by a PR the tag does not
  contain, is first moved to a new Issue of the next milestone: a standalone Issue, or, when
  the items are minor, the new rolling Issue of the scope in that milestone.

A drain PR MUST NOT file a successor: a defect its run leaves in the same scope is appended to
the Issue it drains, which stays open.

### Recording findings

A defect is recorded as a `- [ ]` task-list item under the Issue's `## Acceptance` section,
carrying file, line, authority, fix, and the PR and head that reported it. The Issue that
records a finding is the first of these that applies:

1. An open follow-up Issue of its scope that already holds it. The finding is not recorded
   again on any Issue, and its fix ticks its item on the Issue that holds it.
2. For a finding off the surface, the open Issue that already names the work.
3. The follow-up Issue the PR drains in that scope (the lowest-numbered, when it drains several
   in that scope).
4. The rolling Issue of its scope.

A defect the release review found and the release ships is recorded as step 3 of § Release
Production says.

A correction to a PR that has just merged, when it changes only Markdown that no build embeds, MUST
NOT get a PR of its own: it is recorded as an unticked item on the rolling Issue of its scope, and
one PR collects that scope's items and ticks them, as any drain does (§ Follow-up Issues). Two
corrections do not wait for it: one that turns `master`'s CI green again (§ CI Gating), and one that
§ Release Production step 3 owes a release fix PR. What this gives up: the wrong statement stands on
`master` until the collecting PR merges.

### Ledger

A later run of the same PR, delta or full, MUST NOT re-raise a finding an earlier run recorded
or dropped, or that was decided as § Contested findings says, unless the hunk it anchors to
changed since the run that reported it, or that run no longer resolves in the clone. The
reviewer reads a ledger built from the saved run records, each entry naming its run; a finding
the ledger holds whose hunk is unchanged since the run its entry names, when that run resolves,
is listed, not counted.

### Composition check

Each PR passed its own review just before it merged, so the merge is not reviewed again. After each
merge but a Markdown-only one, one `pr-reviewer` run checks its composition with the other merges
since the previous release tag: the files the merge's own change (`git diff <merge>^1 <merge>`)
shares with the change of another first-parent merge since that tag, and in them only whether one
change breaks an assumption, an invariant, a lock or ordering rule, or a documented contract that
another relies on. It reports no other defect, and none on code only one PR touched. A defect it
finds goes to the worker of the merged PR while it still holds the context, and is fixed in a new
PR, or collected when § Recording findings has its Markdown-only correction collected; a defect in
work an open Issue names is recorded there. The run's report is saved as
`target/xtask/review/pr<N>/composition-<merge>.md`.

A Markdown-only merge, one whose own change names only Markdown files that no build embeds, owes no
composition check. What this gives up: a contradiction it brings into a document another merge
changed is found at the release review (§ Release Production, step 2), not after the merge.

### Threat audit

The threat audit reviews the code one section of [threat-model.md](threat-model.md) names against
that section's attacker. It is the `threat-audit` workflow (`.claude/workflows/threat-audit.js`),
run on the section an Issue's acceptance or the maintainer names. Its scope is the files the
section's Mitigations and Fuzz targets and proof harnesses name, as `cargo xtask threat-scope`
([xtask/README.md](../xtask/README.md)) resolves them, and it reviews them as `master` holds
them, not a diff. Its `scope` mode states the shards and the agent count first; a `full` run
follows on the maintainer's approval of that count, or the orchestrator's within a batch.

Its reviewers report defects only (§ Findings). Each defect that no open Issue and no gap of the
section names is put to two independent refuters, and one both refute is dropped. The session that
ran it saves the report under `target/xtask/review/threat-<section>/` and records each confirmed
defect as § Recording findings says, the audit and the head it ran at standing in for the PR and
head. A finding one refuter refutes, or none could judge, is decided as § Contested findings
says, the session that ran the audit standing as the author. A defect of the section itself (a
mitigation that names no file, or a statement the code contradicts) is recorded on the `docs`
rolling Issue unless the running PR fixes it. The workflow files no Issue.

### Branch naming

`feature/<slug>`, `fix/<slug>`, `cleanup/<slug>`, `audit/<slug>`.

### Merge method

`master` accepts merge commits only; rebase and squash merge are disabled
at the repo level. Merge via the GitHub web UI ("Create a merge commit")
or `gh pr merge <N> --merge --delete-branch`. `git log --first-parent master`
gives the PR-level linear view.

### Branch protection

`master` is protected by a GitHub branch protection rule enforcing:

- Pull request required before merging.
- Required status checks (not strict: a branch need not be up to date with
  `master`, § Syncing with `master`): `summary`, the `build-test` job that judges every
  other job of the run (§ CI Gating). A check that does not report blocks a merge, and a cell
  runs only when its change owes it, so no cell is a required check of its own.
- Required signed commits.
- Force pushes blocked.
- Branch deletion blocked.
- Rules enforced for administrators.

### PR-body checklist discipline

- PRs are opened from `.github/pull_request_template.md`.
- Before merge, every `- [ ]` in the PR body MUST be `- [x]` or removed
  with a one-line rationale in the same edit. Same shape as the Issue
  acceptance rule under "Backlog Tracking" above.
- Edit via `gh pr edit <N> --body-file <file>` or the web UI.
- Every PR body MUST state the validated head in its `## Validation`
  section: the head at which its validation set ([testing.md](testing.md#coverage-tiers)
  § Coverage tiers, What a PR runs locally) last passed. For a documentation-only or comment-only
  delta since that head, it MUST say so. A sync since that head needs no statement; § Syncing with
  `master` says whether the head stands.
- Every PR body MUST carry, in its `## Validation` section, the runs report: the block
  `cargo xtask runs-report` makes of the records the local runs leave
  ([xtask/README.md](../xtask/README.md#cargo-xtask-runs-report)), which gives each run's command,
  the commit it counts at, its outcome and its measurements. No one writes or edits a line of it:
  it is made again after each run, and `cargo xtask pr-check` fails when it is not what the records
  give. A run counts at the commit that holds what it ran (the one its image was built from, for a
  boot), when no tracked file differed from that commit but Markdown that no build embeds. One that
  counts at no commit of the branch is not in the report and validates nothing of the PR. A run a
  rule asks for at the merge base (a performance purpose's second set, a fuzz failure shown to
  predate the change) is of another commit: the prose gives its command, its commit and its outcome.
- The prose of that section MUST say which local host runs
  [testing.md](testing.md#coverage-tiers) § Coverage tiers owes (each
  boundary run, the memory variation, and each device cell: the storage cells,
  the no-IOMMU variant, the framebuffer cell, the debug-port cell, and the hotplug cell, per
  architecture, and the CET and TPM cells on x86_64), or that
  none is owed and why (that the PR's changes outside Markdown are all inert,
  or that its non-inert lines change none of the CPU-count, memory, and device
  surfaces that section names and it states no concurrency-fix purpose as that
  section defines it). Of a run the PR does not owe that HANGs or fails as that section allows, it
  gives the link to its record. A PR whose lines are inert because its images are
  identical (that section's Identical images) quotes the verdict line of
  `cargo xtask compare-images` and gives the head it ran at and the path of
  the report the command wrote; the pre-merge audit reads that report and
  checks its base, its head, its four cells, and its verdict.
- Every PR body whose PR states a performance purpose, as
  [testing.md](testing.md#benchmarks-bench-cell) § Benchmarks defines it, MUST carry in its
  `## Validation` section the account that section requires of each measurement whose verdict is not
  `ok`. The runs report lists those measurements, from the `cargo xtask bench-check --mode host` of
  the host-mode runs that section owes.
- Every PR whose diff adds a proof harness or changes one's body, bounds or `kani::any`
  sizes, or its property, as `cargo xtask cells` lists them (`==> local proof runs owed`), MUST
  have in its runs report a passing local sizing run of each such harness, as
  [testing.md](testing.md#bounded-verification) § Bounded verification owes it, at a commit that
  holds the harness as the head does. That
  run is the PR's proof of the harness: no CI run of a pull request proves one (§ CI Gating).
- Every PR whose change owes local fuzz runs, as `cargo xtask cells` lists them (`==> local fuzz
  runs owed`, [testing.md](testing.md#fuzzing) § Fuzzing), MUST have in its runs report a passing
  run of each owed target at the default count (`cargo xtask fuzz <target>`), at a commit since
  which the PR's own change does not reach the target: no CI run of a pull request fuzzes (§ CI
  Gating). A target whose run fails on a defect of `master` ([testing.md](testing.md#fuzzing) §
  Fuzzing, Predating defects) is named in the prose with the Issue that records the defect. `cargo
  xtask pr-check` checks both kinds of run.

## CI Gating

CI status checks MUST pass before merge. The authoritative workflow
inventory and per-workflow shape live in
[build-system.md](build-system.md#continuous-integration); local
equivalents are the `cargo xtask` commands documented there.

`master`'s own CI runs on each push to it, and every merge commit gets a run of its own that no
later push cancels, so it checks each merge, among them the merge of a PR that was not built with
the commits `master` gained after its merge base (§ Syncing with `master`); the composition
check (§ Composition check) is the other backstop. A red `master` is a composition defect, and it
is fixed before anything else merges. A release is cut only from a green `master`
(§ Release Production).

A pull request's run proves only the change on its side of the newest `master` commit whose run
passed or is proving it, and a run on a push to `master` proves every commit since the newest one
whose run passed (below). So PRs merge back to back in batches, and the next run of `master` that
passes proves a batch's merges together:

- The batch is `master`'s first-parent merges since the newest commit whose own run passed. It is
  empty when the tip's run passed, and any PR that may merge in every other respect merges then.
- While the tip's run has not finished (or not started), a PR joins the batch as its next merge when
  the batch holds fewer than four merges and no run of a merge of it has finished red or without a
  verdict. Its head contains `master`, or the PR may merge without a sync: `master`'s change since
  its merge base, which holds every merge of the batch the head lacks, shares with the PR's at most
  Markdown that no build embeds, that `master` changed only since its previous release tag, and that
  merges clean (§ Syncing with `master`). A head that contains the tip owes nothing more than one
  that does not: its own run proved its change, and the batch's next passing run proves the
  combination. A batch of four merges takes no more until a run of one of them passes.
- A red run of a merge of the batch, or one that ended without a verdict, is a composition
  defect of the batch: every merge of the batch is a suspect, not only the one whose run failed,
  and nothing merges until it is fixed. While the tip's run has not finished, no PR merges. Once
  the tip's run is red, or ended without a verdict, a PR merges only at a head that contains
  `master` and whose own green CI run selected its cells (the `select` job whose choice its jobs
  ran) after the tip's run ended, so that it proved the tip's change too and shows the
  combination green; the fix of the defect is such a PR.

`cargo xtask pr-check <N> --gate` derives the batch from the repository and the CI runs alone,
with no state of its own, refuses any merge these rules do not admit, and prints which case held
and the batch's merges.

The batch rule compares files, not behaviour. Two PRs that change different files can still
break each other, as a change to a contract in one file breaks its caller in another, and the run
of neither sees the other's change. The batch's next run is the first to build them together: it
finds such a defect as a red run of the batch, under the rule above. The composition check of
§ Composition check reads only the files two merges share, so it does not cover two merges that
share none.

A CI run boots the cells its change owes, not every cell. The `select` job of `build-test.yml`
places each file the change touches by the layer record (`cargo xtask cells`,
[xtask/README.md](../xtask/README.md#cargo-xtask-cells)), and the run owes the cells of the most
demanding file:

- A file of the kernel layer owes every cell: the kernel, the bootloader, ktest, the ABI crates,
  and every crate one of them links. So does an input of every build: the toolchain pin,
  `Cargo.lock`, the workflows, and the parts of xtask that build, stage or boot an image.
- A file of the services layer owes the svctest, one-CPU and usertest cells and the `bench` cell's
  ubench boots, and no ktest cell. This covers the runtime, the std port, and the crates std links
  that no kernel-layer crate links.
- A file of the programs layer owes the usertest cells alone: no ktest, svctest or one-CPU cell and
  no `bench` cell, since no image but usertest's holds a file of the programs layer ([testing.md §
  Harnesses](testing.md#harnesses)), and a programs-layer manifest reaches no services binary, since
  `cargo xtask build` builds each layer in cargo invocations of its own. A crate a service and a
  program both link is in the services layer.
- Markdown, the instruction files, and host tooling that no cell runs owe no boot. `host-tests`,
  which runs on every change, lints the host crates as a build job's build does.

A file the record does not place fails the run.

A run proves the change that no other run proves or is proving. It is measured from a base in the
first-parent history before the run's commit, from the merge base of that base and the run's commit
to its tree. For a pull request the history starts at `master`'s tip, which its merge commit's first
parent is, and the base is the newest commit whose `build-test` run on a push to `master` passed, or
has not finished while no newer commit's run is red or cancelled: `master`'s own run proves its
commit, so a pull request started while that run goes on is not charged its change, but a newer red
or cancelled run took that change in and failed, so it is charged then. A push to `master` takes the
newest commit whose run passed, so `master`'s own runs prove every commit between them. A cell that
a red or cancelled `master` run left unproven therefore stays owed by every later run until a run
proves it. One that a run left unproven when it failed after a pull request's run selected its cells
is proved before that pull request merges when the run failed first, since a failed run of the tip
then admits only a head whose run selected its cells after the failure (the batch rule above). When
the pull request merged into the batch while that run went on, the cell is proved by the next run of
`master` that passes; until a run passes, the failed run is in the batch, so nothing merges but a
fix the batch rule admits. When no such commit is found, or the runs cannot
be read, every cell is owed.

`host-tests` runs on every change. A pull request's run also builds under Kani each crate that holds
a proof harness and that its change, comments and workflows aside, can affect (the `kani-build` job
of `build-test.yml`), which lists the crate's harnesses and proves none; a change that can affect no
such crate gets no Kani job. So a change that breaks a proof crate's build is found before it
merges.

No pull request's run and no push run of `build-test.yml` proves a harness or holds a fuzz job: the
bounded proofs and the fuzz tier run in `kani-fuzz.yml`, on every push to `master` and on a manual
dispatch, and gate no merge, so the length of a proof or a fuzz run holds no merge.
One run of a push runs at a time and none that started is cancelled, so each ends with a verdict:
the run of a newer push waits for it, and a still newer push replaces the waiting run, which ends as
cancelled, without a verdict. The run that starts next is thus of the newest tip, and proves and
fuzzes every merge below it; a dispatched run neither waits nor is replaced. Its proof jobs run at
most two side by side, so a run leaves the repository's other runners to the `build-test` runs that
gate. No check of it enters a pull request's check rollup, and the merge gate admits a merge by
`build-test`'s run of `master`'s tip alone (`cargo xtask pr-check --gate`), so a `kani-fuzz` run
that is pending or failed at the tip holds no merge. The gate prints the newest `kani-fuzz` run of
`master` that ended with a verdict, with the number of merges since its commit, and warns when it
failed (`gate-proof-run`), so the defect is seen at the next merge. There is no scheduled CI run in
the project.

A pull request proves its own harnesses and fuzz targets locally instead: a harness its diff adds or
changes, or whose property its change changes, as `cargo xtask cells` lists them, by the local run
§ PR-body checklist discipline names, and a fuzz target its change reaches (the target, its seeds,
or the code it fuzzes, as `cargo xtask cells` lists them) by a local run of that target at the
default count (`cargo xtask fuzz <target>`), in the runs report of the PR's body
([testing.md](testing.md#fuzzing) § Fuzzing). A proof or a parser defect a
change brings in elsewhere shows on `kani-fuzz.yml`'s run of the merge, or of a newer tip. A failure
of that run is a defect of `master`: it is recorded on the rolling Issue of the scope of the failing
crate or target, or on an Issue of its own, and fixed before the release (§ Release Production).

An input of every proof is what can change a harness's verdict or what is stored as one: Cargo's
configuration, the toolchain pin, the command that holds the Kani pin, the arguments Kani runs with
and the judge of its output, and `kani.yml`, whose `prove` job runs that command and stores its
pass. The workspace manifest and lock file count by each crate's share of them (the lock entries its
build resolves, the manifest less its member lists), so a change to one proves only the crates whose
share it changes, and those a source of whose closure reads it whole. The other workflows decide
whether a job runs, not what a harness proves, so they are inputs of every build but of no proof; a
change to `kani-fuzz.yml`, which calls the `kani` jobs, proves nothing again: its call is exercised
by the next run that owes a `prove` job, or at once by a dispatch with `kani-prove-all`. The
`summary` job reports a `build-test` run: it fails when a job failed or was cancelled, or was
skipped although the change owed it.

A `kani-fuzz.yml` run proves every crate that holds a harness, each job skipped when a run of this
repository stored its pass at the same inputs (testing.md § Bounded verification), and runs every
fuzz target. The `kani-result` job judges the `kani` jobs, failing when a proof job failed, ran past
its timeout or was cancelled; a run whose jobs all have stored passes runs no proof job and passes,
with a notice that no job was owed.

## Release Production

See [docs/releases/README.md](releases/README.md) for per-tag release notes discipline.

Producing a release for tag `v<X>.<Y>.<Z>`:

1. **Start.** The release starts once every Issue of the milestone `v<X>.<Y>.<Z>` is closed, is a
   follow-up Issue (§ Follow-up Issues), or records a slowdown the host-mode set after a merge
   measured ([testing.md](testing.md#benchmarks) § Benchmarks). It needs no approval, and no step
   before step 6 does. An Issue filed in the milestone after the start does not hold the release:
   step 7 moves it on.
2. **Candidate checks.** Until the tag, only release fix PRs (step 3), the release PR and
   documentation-only or comment-only changes merge, so that the checks' results hold for the
   release. Work on every other PR, those of the next milestone included, goes on up to its gate.
   These start together on `master`:
   - the release review: the `release-review` workflow (`.claude/workflows/release-review.js`) in
     `full` mode, from the previous release tag. It reviews the composition of the PRs merged since
     that tag: each code file two or more of them touched, the documents and instruction files, and
     the whole range through its lenses. It reports defects only (§ Findings), under the ledger rule
     of § Ledger (`cargo xtask review-ledger --release`), and puts each defect no open Issue names
     to two independent refuters; one both refute is dropped. A defect an open Issue names is a
     known issue of the release;
   - the release host runs ([testing.md](testing.md#coverage-tiers) § Coverage tiers);
   - the fuzz campaign and the burn-in, dispatches of `fuzz.yml` and `burnin.yml`;
   - the bounded proofs: the `kani-fuzz.yml` run of `master`'s newest tip, which each push starts.
     It begins once an older push's run in progress has ended, so its result can take the time of
     both.

   Each check's command or run, count, outcome and head go into
   `target/xtask/review/release-v<X>.<Y>.<Z>/host-runs.md`.
3. **Fixes.** Every confirmed defect of the review and every failed check is fixed, minor ones
   included, through the normal PR workflow, in release fix PRs. So is a defect that a composition
   check (§ Composition check) or `master`'s CI finds before the tag, in any merge since the
   previous release tag. Who coordinates the release decides the contested and unverified findings
   and the split into PRs. The review of a release fix PR checks that each listed defect is fixed
   with a test ([coding-standards.md](coding-standards.md) § D. Testing Invariants), judges the
   fix's own hunks as § Rounds judges a delta run's own change, and raises no finding on the
   surrounding code. A defect whose fix is too large for the release gets an open Issue, filed
   without asking, and is a known issue. The review has passed once every reviewer of it returned,
   each contested or unverified finding is decided, and each defect, confirmed or so decided, is
   fixed or a known issue; a run a reviewer failed in is completed, and no run is made over the
   fixes.
4. **Rerun.** A failed check is run again alone, on a `master` commit that contains its fix. Every
   other result stands, across the fixes, the version bump and the release notes, except the
   proofs': the run that counts is that of the newest `master` commit the release PR contains. A
   release PR whose commit's run a later push replaced while it waited syncs with `master`.
5. **Release PR.** It bumps `[workspace.package] version` in the root `Cargo.toml` to
   `<X>.<Y>.<Z>` and adds `docs/releases/v<X>.<Y>.<Z>.md`, from the draft the release review
   returned, with every known issue. The release review in `audit` mode runs on its head: the
   release audit of the milestone, version, notes, known issues and candidate checks.
6. **Approval.** The maintainer approves the release notes and their Known Issues, the one approval
   of a release. It is asked at the release PR's merge, once every candidate check, the audit and
   the PR's gate have passed, and covers step 7.
7. **Release.** The release PR is merged, and its merge is tagged once its CI is green:
   `git tag v<X>.<Y>.<Z> && git push origin v<X>.<Y>.<Z>`. The tag starts `release.yml` alone, which
   checks the version and the notes file, builds each architecture's release disk image and symbols
   archive ([build-system.md](build-system.md#symbols-store) § Symbols Store), and creates the draft
   Release with their checksums in `SHA256SUMS`. The draft is published once that run has succeeded
   and the draft holds every asset. The milestone work follows:
   - `v<X>.<Y>.<Z+1>` is created when no `v<X>.<Y>.*` milestone above `v<X>.<Y>.<Z>` is open.
   - Every Issue in `v<X>.<Y>.<Z>` or a lower open milestone, a rolling Issue aside, moves to
     `v<X>.<Y>.<Z>` when it is closed and no commit outside the tag closed it, and otherwise to the
     lowest-versioned open milestone above it. `v<X>.<Y>.<Z>` and every lower open milestone are
     then closed.
   - Each rolling Issue of the closed milestones is closed where it stands. Its items still open, or
     ticked by a PR merged after the tag, are first moved to a new Issue of the current milestone (a
     standalone Issue, or, when they are minor, the scope's new rolling Issue) and leave its body
     (`cargo xtask issue-edit` with `--allow-removal`); its closing comment names that Issue.

---

## Summarized By

[abi/syscall/README.md](../abi/syscall/README.md), [Build System](build-system.md),
[Documentation Standards](documentation-standards.md), [IPC Design](ipc-design.md),
[docs/releases/README.md](releases/README.md), [Testing](testing.md),
[shared/ipc/README.md](../shared/ipc/README.md), [xtask/README.md](../xtask/README.md)
