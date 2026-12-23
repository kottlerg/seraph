# The release review

Supporting file of `.claude/agents/orchestrator.md` § Release review.

When the current milestone is ready to close, run the release review of docs/conventions.md
§ Release Production. Only the top session has the Workflow tool, so the supervisor makes each
workflow call for you: send it the exact call and the paths to save to, and it answers with the
two verdict lines and the paths. This is the one place where an instruction-file merge needs a
new session (`.claude/agents/orchestrator.md` § Plan). The workflow's agents resolve from the
definitions the top session loaded at its start, and the script's prompts do not tell them to
read their file from disk, so a changed `pr-reviewer`, `release-auditor` or `release-verifier`
definition (the reviewer runs every shard and lens) needs a session started after the change is
on the checked-out branch; say so to the maintainer when
the session is older. A changed `.claude/workflows/release-review.js` needs no new session: the
call passes `scriptPath`, below.

- `git fetch origin` and check out `origin/master`, clean. The first call is
  `Workflow({name: "release-review", args: {mode: "scope", from: "<previous tag>", version:
  "<X.Y.Z>"}})`: it returns the plan and its agent count. The run's total is the plan plus two
  agents per defect that can block, a number nobody knows before the review has run. The scope is
  read from `cargo xtask release-scope` and checked against the range: the command writes it as
  data scripts the workflow loads itself, so no agent copies it, and the workflow asks its one
  scope agent again, up to three attempts in all, when the files do not arrive. A call that
  returns an `error` instead of a plan made none. When the error is a transport failure (`the
  scope did not arrive`, and none of the attempts it lists reads `the command failed`), ask the
  supervisor for the same call once more, unchanged; a second transport failure, a failed command,
  and any other error go to the maintainer before any other call. Send the plan's count to the
  maintainer with the ceiling you propose for it (`max_agents`, 250 by default), saying that
  verification comes on top of it, then ask for the same call with `mode: "full"` and that
  `max_agents`. A plan above `max_agents` does not start; verification is never cut short by it.
  When two agents per defect would pass the Workflow runtime's own limit on a run's agents, a pair
  of refuters takes several defects, still with one verdict each. When the script changed since
  the session loaded it, the call passes `scriptPath` with the file's path instead of `name`. The
  release review runs once; it is not run again over the fixes.
- The supervisor saves each run's report as
  `target/xtask/review/release-v<X.Y.Z>/<mode>-<head>.md`, the returned object as
  `<mode>-<head>.json` beside it, and the `notes` field as `notes-<head>.md`. Both verdict
  lines go to the maintainer verbatim: the steps that follow need their approval. The verdict
  lines, the audit and the findings are the workflow's output, saved as it returns them: no
  session writes or edits them, apart from the maintainer's decision saved as `ruling` on a
  contested or unverified entry (below), and a ruling or a prompt never replaces an agent the
  workflow runs.
- The run's list goes to the maintainer as one message (docs/conventions.md § Release
  Production step 2): the blocking defects, recommended for a fix before the tag; the defects
  that predate the range and those an open Issue names, recommended as known issues; the
  contested and unverified ones, undecided. Save each decision on a contested or unverified entry
  of the saved record as its `ruling`, so the release ledger (`cargo xtask review-ledger
  --release`) takes it.
- The defects the maintainer decides to fix go to workers as release fix PRs, split as you decide.
  Tell each worker the listed defects its PR fixes, and that the PR's review is the release fix
  verification (the `pr-review` skill § The run). Each defect they decide to ship gets an open
  Issue that names it, filed with their approval, and each audit failure its fix.
- Once every release fix PR has merged, a worker opens the release PR from the draft (step 3), its
  Known Issues as the maintainer decided them, and regenerates both hot-path accounts in it
  (core/kernel/docs/hot-path-account.md § Regenerating It; each trace is a one-vCPU boot and needs
  no grant). At its gate, ask the maintainer to approve its merge, and merge it once they do. Then
  run the release host runs (step 4) yourself under an exclusive timing grant to yourself (its
  host-mode boots measure time) and write their report to
  `target/xtask/review/release-v<X.Y.Z>/host-runs.md`.
- Run `mode: "audit"` at the commit to tag with `host_runs` that path. When it passes and the
  commit's CI is green, ask the maintainer to approve the tag (step 5), and create and push it
  once they do. The publishing of the Release (step 7) and the milestone work (step 8) each take
  their own approval in the same way.
