# The release

Supporting file of `.claude/agents/orchestrator.md` § Release review: how you carry out
docs/conventions.md § Release Production. Nothing before the release PR's merge waits for the
maintainer.

- **Workflow calls.** Only the top session has the Workflow tool, so the supervisor makes each
  call for you: send it the exact call and the paths to save to. It saves the report as
  `target/xtask/review/release-v<X.Y.Z>/<mode>-<head>.md`, the returned object as
  `<mode>-<head>.json` beside it, and the `notes` field as `notes-<head>.md`, as the workflow
  returns them, and answers with the two verdict lines and the paths. When the script changed since
  the session started, the call passes `scriptPath` with the file's path instead of `name`. A call
  whose `error` is a transport failure (`the scope did not arrive`) is made again.
- **Start the checks** (step 2). `git fetch origin` and check out `origin/master`, clean. Ask for
  `Workflow({name: "release-review", args: {mode: "full", from: "<previous tag>", version:
  "<X.Y.Z>"}})`. Dispatch `gh workflow run burnin.yml --ref master` and `gh workflow run fuzz.yml
  --ref master`. Run the release host runs yourself under an exclusive grant to yourself
  (docs/testing.md § Coverage tiers). `host-runs.md` in the release's directory opens with the time
  the release started and holds every check: its command or run URL, its `--runs` count, its
  outcome, its head, and for a rerun the PR that fixed it. The proofs need no start: enter the
  `kani-fuzz.yml` run of the newest `master` commit the release PR contains once the last fix has
  merged. A release review whose `stats.failed` names a reviewer is completed: ask for the same call
  again, resumed from its run id.
- **What merges meanwhile** (step 2). Hold every PR but the release fix PRs, the release PR and
  documentation-only or comment-only ones at its gate until the tag; work on them, and on the next
  milestone, goes on up to that gate. The fix of a defect a composition check or `master`'s CI finds
  before the tag, in any merge since the previous release tag, is a release fix PR too.
- **Fix** (steps 3 and 4). Send each confirmed defect and each failed check to a worker, split as
  you decide, as soon as it is known. Tell each worker the listed defects its PR fixes, and that the
  PR's review is the release fix verification (the `pr-review` skill § The run); list each such PR
  and its defects in `host-runs.md`. Decide each contested or unverified finding from the code and
  save the decision on its entry of the saved record as `ruling`, which the release ledger reads.
- **The release PR** (step 5). Once the fixes have merged, a worker opens it from the notes draft,
  with the known issues of the review and of step 3. When its CI and review have passed and every
  check in `host-runs.md` has, ask for the workflow with `mode: "audit"`, `tree` the PR's worktree
  and `host_runs` the report's absolute path. An audit failure gets its fix, and the audit runs
  again at the new head.
- **The approval** (step 6). Once the gate passes too, send the maintainer the notes and their Known
  Issues in full, saying that a prompt is now open and that approving it is the approval of the
  release. Run the merge command right after that message: its hook opens the prompt
  (`xtask/README.md` § `cargo xtask hook`). Ask no other question for it. Changes they ask for are
  made first, and the message and the command are then sent again.
- **The release** (step 7). Merge, tag, publish and do the milestone work without another question.
  Come back to the maintainer when one of these steps fails, and otherwise once, when the Release is
  published.
