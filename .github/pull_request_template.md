## Summary
<one to three sentences: what changed and why>

Fixes #<issue>
<!-- For an Issue this PR changes without closing, and for a rolling follow-up Issue, write
`Refs #<issue>`. A PR that drains a follow-up Issue carries `Refs #<issue>` for it, beside
`Fixes #<issue>` when it also closes it. Tick each fixed item on the Issue with
`(fixed by PR #<this PR>)` and copy only those items below (docs/conventions.md § Follow-up
Issues). -->

## Acceptance
<copy the Acceptance section of the linked Issue verbatim (for a follow-up Issue, only the items
this PR fixes); tick items completed by this PR>
- [ ]

## Test plan
<!-- CI's builds and boots need no box (docs/testing.md § Coverage tiers, What a PR runs
locally). -->
- [ ] `cargo xtask lint-docs`
- [ ] `cargo xtask test`
- [ ] each local run the change owes, in the runs report under Validation, or none owed
- [ ] additional component-specific checks: <…>

## Validation
<validated head; for a documentation-only or comment-only delta since it, say so; which local host
runs docs/testing.md § Coverage tiers owes (each boundary run, the memory variation, and each device
cell: the storage cells 4kn, second-disk, shared-line, and oversize-block, no-iommu, framebuffer,
debug-port, and hotplug, per architecture, and cet and tpm on x86_64), or that none is owed and why;
for a run not owed that HANGs or fails as that section allows, the link to its record; for a fuzz
run that fails on a defect of `master`, the target and the defect's Issue; for a PR that states a
performance purpose, the account of each measurement that is not `ok` (docs/testing.md
§ Benchmarks)>

<!-- The runs themselves go here, made by a command and never written by hand, after each run:
fetch this body into a file, run `cargo xtask runs-report --body-file <file>` on the branch, and
write the file back (docs/conventions.md § PR-body checklist discipline). Remove this comment. -->

## Notes
<design tradeoffs; follow-ups filed as Issues; anything reviewers should see>
