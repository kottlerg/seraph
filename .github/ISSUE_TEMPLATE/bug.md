---
name: Bug
about: Defect against current code with a reproducer or clear failure mode
title: ''
labels: bug
---

<!-- Set the milestone: the current one (the lowest-versioned open milestone), a later one when
this defect's fix depends on an Issue of that milestone, or the planned milestone a planning
Issue assigns it, named in the body; unset only when it cannot be worked on now, with a line
`No milestone: hardware`, `not-possible` or `undecided` saying why. A rolling follow-up Issue
(`<scope>: defects found by review`) takes the current one (docs/conventions.md § Milestones). -->

## Summary

<!-- One sentence. -->

## Reproducer

- Command: `cargo xtask ...`
- `init=`: <!-- e.g. ktest, init -->
- Arch: <!-- x86_64 / riscv64 -->
- Profile: <!-- debug / release -->
- Commit: <!-- short SHA -->

## Expected

<!-- What should happen. -->

## Actual

<!-- What does happen. Paste relevant log tail. -->

## Notes

<!-- Bisect range, related Issues, hypotheses. Optional. -->
