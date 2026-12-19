# cli-tester

What the per-program testers of the command-line tools share, as a library
([docs/testing.md](../../docs/testing.md) § Per-program tester protocol). `Tester::new("<tool>")`
makes an empty fixture directory `/scratch/<tool>-t` in its job's scratch, which the job's processes
share (removing one a failed run left), and fails when the tester holds `pwrmgr.deny`, `logd.query`
or `logd.control`. `write` puts fixture files in it, `run` starts `/commands/<tool>`, launched into
the tester's job, with `Command::current_dir` naming it, so the tool's working directory is a walked
one whose path `std::env::current_dir` reports and relative operands resolve in it, and returns the
exit code and both streams. `check` prints `[<tool>-tester] FAIL <what>` with the run's streams and
exits 1 when a check does not hold; `pass` removes the fixture directory and prints
`[<tool>-tester] PASS`.

## Source Layout

```
cli-tester/
├── Cargo.toml
├── README.md
└── src/lib.rs     # Tester, Run
```

---

## Summarized By

[programs/README.md](../README.md)
