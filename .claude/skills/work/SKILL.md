---
name: work
description: Drive one Issue (or one scope) to a pull request at its merge gate in this session, following the worker rules without an orchestrator.
---

# Working one Issue

`/work <issue> [<issue> ...] [scope]` makes this session the worker for one PR. The Issue
numbers are the worker prompt's Issues. The scope is the commit-title scope that covers them,
derived from the Issues' files when not given. The branch takes the docs/conventions.md
§ Branch naming prefix that fits the work (`fix/` for a bug or security defect, `cleanup/` for
cleanup and follow-up drains, `feature/` for feature and perf work, `audit/` for an audit) and a
slug naming the scope.

Read `.claude/agents/worker.md` and follow it in **standalone** mode, with these differences:

- The session's own model and effort do the work. The tiers of
  `.claude/agents/orchestrator.md` § Spawn say which fit the task; when the session runs
  above the tier the task needs, say so before starting, so the maintainer can restart it lower.
- There is no exclusive grant. The commands' launch rules (the worker file's § Host runs) are
  the whole protocol, and `nice` is optional.
- Reports and hand-backs are replies to the maintainer in this conversation: the plan before
  coding, the host-run results, each review's verdict lines verbatim, and the gate.
- A decision the worker file routes to the orchestrator goes to the maintainer in the
  conversation, as the owner's one pick for approval (`.claude/CLAUDE.md` § Design decisions).
  `.claude/agents/orchestrator.md` § Rulings lists the recurring ones and which document settles
  each.
- An Issue the worker file says to draft is filed with `cargo xtask issue-file`: the rolling
  follow-up Issue of a scope that has none without asking, any other with the maintainer's
  approval in the conversation.
- Sync onto `master` yourself right before the validation run when `master` has changed a file the
  PR changes since its merge base (apart from Markdown that may merge without a sync), and again if
  `master` changes one before the merge, or the gate's `gate-includes-master` refusal asks for a
  sync (several merge bases, a conflict, shared Markdown changed before the release tag); any other
  PR merges without a sync once `master`'s tip admits it (a green CI run, or a batch with room,
  docs/conventions.md § CI Gating). docs/conventions.md § Syncing with `master` says when a sync is
  needed and what each owes.
- The worker file is a file this session read, not its system prompt, so a compaction drops it.
  After one, read `.claude/agents/worker.md` again before the next step, and take the state of
  the work from the PR body and the branch, not from the summary.

The review records of the PR sit under `target/xtask/review/pr<N>/` in the checkout the session
works in, which is the only copy. When the session runs in a worktree, copy them into the main
checkout at the same path after the merge, since a later PR on the same surface takes them as
its ledger context; when the session cannot write there, tell the maintainer the path. The
worktree holds a built `target/` that nothing removes by itself. Once the copy exists and the
worktree holds nothing unsaved or unpushed (the second check of
`.claude/skills/orchestrate/worktree-removal.md`), the maintainer removes it, or the session
does when asked, as that file describes.

At the gate, give both verdict lines verbatim and say that the PR meets the merge condition
(docs/conventions.md § Pre-merge review). The maintainer's instruction to merge is the one
decision left; merge only on it. For the release PR, which the gate names with
`gate-release-approval`, that instruction approves the release (docs/conventions.md § Release
Production, step 6).

After the merge, when it is not Markdown-only and shares a file with another merge since the
previous release tag, run the composition check of docs/conventions.md § Composition check as
`.claude/agents/worker.md` § Composition check describes, and give its verdict line to the
maintainer. A defect it finds is fixed in a new PR, or recorded, on the Issue that names its work
or, when docs/conventions.md § Recording findings has its Markdown-only correction collected, on the
scope's rolling Issue.
