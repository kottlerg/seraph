# hello

Hello-world app built against `std` with no `std::os::seraph` imports: it prints one line
through `println!` and exits `0`. Its per-program tester, which the `usertest` orchestrator
launches, checks that line and that exit. It is the executable of the base app `seraph.hello`, which
a session finds as `/commands/hello`.

---

## Source Layout

```
apps/hello/
├── Cargo.toml
├── README.md
├── src/
│   └── main.rs            # Prints the greeting line and returns
└── tester/
    ├── Cargo.toml         # Crate hello-tester
    └── src/
        └── main.rs        # Launches /commands/hello, checks its stdout line and exit, its
                           # named capability, that usertest drains a tester's stderr, and
                           # that /commands/log holds no authority
```

---

## Output

The app writes one line to stdout and returns from `main`:

```
hello from seraph userspace
```

---

## Tester

The `hello-tester` crate installs at `/system/tests/programs/hello`, per the [per-program tester
protocol](../../docs/testing.md#per-program-tester-protocol). It first finds the one named
capability its entry asks for, `pwrmgr.deny`, by name
([apps/usertest/README.md](../usertest/README.md) § Named capabilities), before any write, since
usertest drains a tester's streams only once its spawn has returned, and sends pwrmgr `SHUTDOWN` on
it, which pwrmgr refuses, so the cap found is that one. It then writes four 1024-byte lines
(4096 bytes, twice the 2048-byte pipe ring) to its own stderr while its stdout is open, which checks
that `usertest` drains a tester's two streams at once: an orchestrator that read stdout to EOF first
would leave the tester blocked on the full stderr ring, and the run would hang. It then launches
`/commands/hello` with a piped stdout, reads the stream to EOF, and waits for the child. Last, it
runs `/commands/log -n 1`, which the rules folded along its job leave with neither logd authority,
since its entry's grant is `pwrmgr.deny` alone, and expects exit `1` and the stderr line
`log: no log authority`. A failed stderr write, spawn, read, or wait panics through `expect`, and
the panic's non-zero exit is the verdict.

| Check | On failure |
|---|---|
| `pwrmgr.deny` is found by name | Prints `[hello-tester] FAIL pwrmgr.deny not received`; exits `6` |
| pwrmgr's request gate refuses `SHUTDOWN` on that cap for its missing right | Prints `[hello-tester] FAIL pwrmgr.deny's SHUTDOWN answered …` and exits `7` on another answer; prints `[hello-tester] FAIL pwrmgr.deny's SHUTDOWN call failed: …` and exits `8` when the call fails |
| A stdout line contains `hello from seraph userspace` | Prints `[hello-tester] FAIL expected line missing: …` and the captured stdout; exits `1` |
| The child exited successfully | Prints `[hello-tester] FAIL non-zero exit: …`; exits `2` |
| `/commands/log -n 1` exits `1` with the stderr line `log: no log authority` | Prints `[hello-tester] FAIL log in this job not refused …`; exits `3` |

When every check passes it prints `[hello-tester] PASS` and exits `0`.

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/testing.md](../../docs/testing.md) | Per-program tester protocol, `usertest` harness, sysroot layout |
| [apps/usertest/README.md](../usertest/README.md) | Orchestrator that discovers and spawns the tester |

---

## Summarized By

None