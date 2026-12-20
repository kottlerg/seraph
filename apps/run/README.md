# run

The runner: the entry `run` of the base app `seraph.run`, which runs a file no key signed for a
session's leader ([docs/signing.md](../../docs/signing.md) § Code with no signer). A leader creates
no agent, so when a leader spawns a file on a job badge, std launches this entry in that job with
the arguments `<file> <arguments>...`
([runtime/ruststd/README.md](../../runtime/ruststd/README.md) § Spawning). The runner spawns the
file with `std::process::Command`, which creates it as the runner's agent: an agent of
`seraph.run run`, under the runner's launch view, with the runner's standard streams and
environment. It waits for the agent and exits with its status.

The entry is not hidden, since procmgr creates a hidden entry only for a creator of its own app, so
`/commands` holds `run`, and a leader's shell runs `run <file>` as it runs `<file>`; it admits a
`leader` caller alone, presents
`terminal`, carries `runs-unsealed`, and asks `commands files runtime temp`, of which the console
and recovery profiles' image grants grant `files`, the one ask the default rules leave to consent.
In a tree whose profile leaves `unsealed` at `no`, every shipped profile's, procmgr refuses the
agent, and the runner reports it.

---

## Source Layout

```
apps/run/
├── Cargo.toml
├── README.md
├── src/
│   └── main.rs            # Spawns the named file, waits, exits with its status
└── tester/
    ├── Cargo.toml         # Crate run-tester
    └── src/
        └── main.rs        # Creates an agent of its own entry, and the agent mode that
                           # checks the process it runs in
```

---

## Exit status

| Status | When |
|---|---|
| The agent's | The agent ran and exited with a status of 0 to 255 |
| `1` | The agent ended without a status in that range, killed or faulted |
| `2` | No file named; writes `run: no file named` on stderr |
| `126` | The spawn failed other than `NotFound`: procmgr refused the agent (`PermissionDenied` in a sealed tree) or the file is no executable for this machine; writes `run: <file>: <error>` on stderr |
| `127` | The file names nothing the runner's view holds; writes `run: <file>: <error>` on stderr |

---

## Tester

The `run-tester` crate installs at `/system/tests/programs/run`, per the [per-program tester
protocol](../../docs/testing.md#per-program-tester-protocol). The runner admits only a leader, so
its tester checks in its own process what the runner does: its entry, like the runner's, carries
`runs-unsealed` and asks the runner's asks, and declares `storage` besides, and the test profile
sets `unsealed = yes`. It writes a marker in its container's `/self/state`, copies its own
executable to its job's `/scratch/agent`, and spawns that file with the first argument `agent`,
which creates its agent.

Run as `agent <identifier> <entry> <exe> <check>...`, the executable checks the process it runs
in, prints `[run-tester agent] PASS` and exits `0` when every check holds, and otherwise prints
`[run-tester agent] FAIL <why>` and exits `1`:

| Check | Holds when |
|---|---|
| procmgr's `QUERY_IDENTITY` | The record names the entry `<entry>` of `<identifier>`, with the flags `IDENTITY_RECORDED` and `IDENTITY_AGENT` |
| `std::env::current_exe` | It is `<exe>`, the path the agent was created from |
| `present:<path>` | The view holds `<path>` |
| `absent:<path>` | The view does not hold `<path>`, which is `NotFound` |
| `reads:<path>=<text>` | The file `<path>` holds `<text>` |
| `lists:<dir>=<name>,...` | The directory `<dir>` holds exactly those names |
| `cwd:<path>` | `std::env::current_dir` is `<path>` |
| `spawns:<dir>=<cwd>` | With `<dir>` its working directory, it creates an agent of its own from `<exe>`, which passes the checks of the same `<identifier>` and `<entry>` and `cwd:<cwd>` |

The tester's agent checks that it is an agent of `test.seraph.usertest run` created from
`/scratch/agent`, that its `/self/state` and `/containers/test.seraph.usertest/state` hold the
marker, so its container is its creator's, that `/containers` and `/apps` list its creator's app
alone, that `/settings`, absent from its creator's view, is absent from its own, and that, with
`/self/state` its working directory, it creates an agent in turn, whose working directory is
`/containers/test.seraph.usertest/state`, the name of `/self/state` in the session. The tester
prints `[run-tester] PASS` and exits `0` when the agent exits `0`, and otherwise prints
`[run-tester] FAIL <why>` and exits `1`.

The shell's tester ([apps/shell/README.md](../shell/README.md)) and usertest's spawn cases
([apps/usertest/README.md](../usertest/README.md) § Spawns) copy the same executable from usertest's
app for the agents they check.

---

## Summarized By

[Application Model](../../docs/application-model.md),
[Signing and Chain of Trust](../../docs/signing.md)
