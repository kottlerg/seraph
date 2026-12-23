# shell

Minimal interactive shell: the entry `shell` of the base app `seraph.shell`, which leads the
operator session that sessiond opens for [`services/terminal`](../../services/terminal/README.md)
(the console and recovery profiles,
[sessiond configuration](../../services/sessiond/docs/configuration.md)).
It reads `\n`-terminated lines from stdin, runs its built-ins (`help`, `exit`, `cd`,
`commands`), and otherwise starts an external command: `/commands/<name>` for a bare name, what a
path names for a command holding a `/`. A command is launched through the session's view service
([viewd launch](../../services/viewd/docs/launch.md)); stdin/stdout/stderr are the terminal's stdio
pipes and children are spawned via `std::process::Command`. This is v0.0.1 ([#112]), replacing the
`echosh` placeholder; the feature surface grows in later releases.

The terminal renders no prompt, so the shell owns the `$ ` prompt.

---

## Source Layout

```
shell/
├── Cargo.toml
├── README.md
├── src/main.rs                 # REPL, built-ins, external-command relay
├── src/launch.rs               # launcher, jobs, referral refusal, app identities
├── path/                       # `shell-path` crate: pure host-tested lexical
│                               # path and command resolution, the lines the
│                               # shell writes of an app's identity
└── tester/                     # `shell-tester` crate: per-program tester
                                # (docs/testing.md § Per-program tester protocol)
```

---

## v0.0.1 scope

- **Prompt**: `$ ` written (and flushed) before each line is read.
- **Built-ins**:
  - `help` — list the built-ins.
  - `exit` — exit the shell (the [terminal](../../services/terminal/README.md) opens a new session).
  - `cd <path>` — change directory.
  - `commands` — list each name of `/commands` with the app and entry it runs, and the scope and
    label of the root that app's seal chains to, as
    `<name>: <identifier> <entry>, <scope> root "<label>"`, the label written as the bootloader
    writes one ([docs/signing.md](../../docs/signing.md) § Showing scope): printable ASCII as it is,
    and `\`, `"` and every other character as a `\u{..}` escape.

  Only commands that act on the shell itself, or show what it would run, are built in. `ls`,
  `cat`, `echo`, `pwd` and the other command-line tools are the entries of the base app
  `seraph.commands` ([apps/README.md](../README.md)).
- **Paths**: absolute and cwd-relative paths both work, including `.` and `..`.
  The shell owns an absolute working directory and resolves `cd`'s argument and a
  command path against it lexically (collapsing `.`/`..`) into an absolute path
  before calling `std`. `cd` keeps the process working directory, its capability
  and its recorded path, in lockstep, so each external command starts in it and
  reads its path from `std::env::current_dir` (the runtime passes it to the child,
  [runtime/ruststd/README.md](../../runtime/ruststd/README.md)); the tools resolve
  their relative operands against it. An app's entry whose manifest asks no part of
  the namespace (no ask but `pty` and named capabilities) starts at `/` instead:
  its view holds the shell's working directory in few places, and a launch in a
  directory the view does not hold is refused (`CWD_ABSENT`). An entry that asks
  a part of the namespace that leaves the working directory out is refused so.
- **External commands**: a bare name `<cmd>` resolves to `/commands/<cmd>`, the command of an
  app of the session's sets; a command holding a `/` is a path, resolved against the working
  directory as every path argument is, and runs what it names: an app's executable under
  `/apps/<identifier>/`, or a file. Either is spawned with piped stdin/stdout/stderr. The child's
  stdout/stderr are relayed to the shell's, and subsequent input lines are forwarded to the
  child's stdin until it exits. A command that names nothing reports `shell: command not found:
  <cmd>`; one whose spawn fails otherwise reports the error, `shell: <cmd>: <error>`, and
  starts nothing. Whether an app may run, and what it is given, are the view service's decisions
  under the session's grants; whether a file may run is procmgr's under the signing policy
  ([docs/signing.md](../../docs/signing.md) § Code with no signer). The shell's entry carries
  `runs-unsealed`, as an interpreter's does: in a session whose profile sets `unsealed = yes`, a
  file the shell runs as a job's process runs as the shell's agent, under the shell's view, and a
  file it runs as a leader runs as an agent of the runner `seraph.run`, under the runner's. Every
  shipped profile leaves the tree sealed, so there a file is refused.
- **Launching**: what the shell holds decides how it starts a command:
  - As a session's leader it holds its view service's `viewd.resolver`, and starts each command in a
    job of its own (`JOB_BADGE`): a command under `/commands` or `/apps`, and a file, which std
    launches as the runner (runtime/ruststd/README.md § Spawning). The job's ceiling is the root,
    the leader's whole view, and its `/scratch` is charged to a sub-node of the shell's memory node.
    The shell keeps one job no launch has used for the next command, since a job the view service
    installed no view for never ends. A job whose badge launches nothing more (the view service
    refused it, `JOB_LAUNCHED` or `STALE_JOB`, or revoked it when the job ended) is dropped, and the
    launch made once more on a fresh job when the job was kept from an earlier command; any other
    refusal keeps the job.
  - As a job's process, as when a command started from a leader's shell runs another shell, it
    holds `viewd.job`, which its launches take.
  - Holding neither, it spawns files only.
- **Referrals**: a launch whose ask the session's rules leave to consent waits for the leader's
  answer, and no person can give one at a terminal yet. A leader's shell runs a referral thread
  that refuses each referral as it comes, and logs it, so such a launch fails at once; the image
  grants of the console and recovery profiles give the base apps the asks they need.
- **Display entries**: the shell refuses an app's entry that presents `display` (its manifest
  says so), since a terminal shows none.
- **Identities**: before it launches an app whose root is not of the system scope, the shell
  writes `shell: running <identifier> <entry>, <scope> root "<label>"`, as `commands` writes
  it: the image's apps run without that line.
- **Working directory**: starts at the namespace root (`/`).

## Architecture

A dedicated reader thread owns the process stdin lock and feeds lines to the
main loop over an `mpsc` channel; the main loop never reads stdin directly. A line
is the bytes read, which a child receives unchanged; at the prompt, one that is not
UTF-8 is an error line, and only the end of stdin ends the shell. When
an external command runs, a per-child waiter thread posts the child's exit onto
the same channel and two pump threads relay the child's stdout/stderr to the
shell's own stdout/stderr. The main loop then forwards subsequent input lines to
the child's stdin until the exit edge arrives.

The reader/waiter split is what lets the shell forward stdin without wedging: a
blocked stdin read cannot be cancelled, so a child that never reads stdin (e.g.
`hello`) would otherwise hang the shell until the next input line.

### Placement relative to a real shell

The shell occupies bash's *role* — the interactive REPL, the leader of the terminal's session, that
spawns and reaps its own children — but over a different I/O substrate. A Unix shell does **not**
relay stdin: the shell and its children share one kernel TTY, and the kernel routes input to the
foreground process group (job control). Seraph has no shared tty and no job control yet ([#29]); the
[terminal](../../services/terminal/README.md) relays to exactly one pipe (the shell's stdin) and is
oblivious to grandchildren. So the shell forwarding stdin to its child is the *interim* substitute
for the shared-tty / foreground-group model — not a bash-faithful mechanism. The Unix-faithful
design (the terminal re-pointing input at the foreground grandchild) is [#29] job control,
deliberately deferred. Layering (shell → `ruststd` → IPC) mirrors shell → libc → syscalls; the
shell holds no capabilities but those its session gives its leader.

## Known limitations

- **Lexical path resolution only.** `.`/`..` and relative paths are resolved
  by the shell as text against its cwd; there are no symlinks to follow, and a
  resolved path is validated only when used (`cd` validates the target exists;
  a command reports the namespace error of an operand otherwise).
- **No consent.** A launch referred to the leader is refused; an app needs a grant, of the image or
  of the machine, for every ask the rules leave to consent.
- **stdin-handoff race.** A line typed in the instant between an external
  child's last read and its exit may be delivered to the child rather than the
  shell. A kernel tty would avoid this via atomic foreground-group switching;
  here it is a consequence of the relay stand-in.
- **No pipes/redirection** (`|`, `>`, `<`, `>>`), **no job control**
  (`&`, `fg`, `bg`, `^Z`), **no history or line editing**, **no scripting**
  (`if`, `for`, functions, `source`), **no globbing**, and **no quoting or
  variable expansion** beyond what `std::env` already provides. Line-discipline
  maturity (signals, cooked/raw, job control) is tracked under [#29].

## Testing

Per-program tester at `tester/` (crate `shell-tester`), installed to `/system/tests/programs/shell`
and run by the `usertest` orchestrator. It writes `/scratch/test.txt` (`shell-tester-marker`) and
makes `/files/usertest-shell`, launches `/commands/shell` in its job over piped stdio, and drives it
a command at a time, reading to each next prompt before it writes the next line: `echo hello-shell`;
`pwd` (`/`); `cd /scratch`, then `pwd`, `ls` (`test.txt`), `cat test.txt` and `ls ..` (`scratch`);
`cd ..` and `cd scratch` relative, then `pwd`; `hello`; `/apps/test.seraph.stdiotest/bin/stdiotest`,
fed one line to prove stdin forwarding (`shouted: HELLO-STDIO`, `PASS`); `commands`, whose output
holds a line starting `hello: seraph.hello hello, system root `;
`/apps/test.seraph.shell.targets/bin/display`, refused with a stderr line saying it presents
display; `cd /files/usertest-shell`, then `echo` and `/apps/test.seraph.shell.targets/bin/plain`,
which ask nothing and start at `/`, and `pwd`, which starts in the directory; `cd /commands`, then
`/apps/test.seraph.nested.files/bin/nested-files`, refused `CWD_ABSENT` and not started, since it
asks `files` alone, so its view holds no `/commands`; and an
absent path (`/apps/test.seraph.shell.targets/bin/absent`), an absent bare name (`absent`), a file
that is no program (`/scratch/test.txt`) and a line that is not UTF-8, each of which fails with an
error line while the shell reads on. The shell exits cleanly at end-of-input. `ls /` lists `files`:
a command the shell launches takes the rules folded along the job's path, under which the shell's
`namespace` grant covers a reader's `namespace:read`. It exits non-zero on any mismatch. The
terminal interactive path (the `$ ` prompt rendered via the terminal) and the leader's launches
(`hello` through `/commands`, a name `/commands` does not hold, and `commands`) are covered by
`cargo xtask test terminal`. The pure parts (the command path, the app path and its manifest, the
display decision, the start at `/`, the identity lines and the label escape) are host tests of
`shell-path`. See [docs/testing.md](../../docs/testing.md).

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/console-model.md](../../docs/console-model.md) | Console output ownership; the terminal relays the shell's stdout |
| [docs/process-lifecycle.md](../../docs/process-lifecycle.md) | Process spawn and stdio handover |
| [docs/testing.md](../../docs/testing.md) | Per-program tester protocol and the `usertest` orchestrator |
| [services/terminal/README.md](../../services/terminal/README.md) | Parent process ([#111]) |
| [docs/application-model.md](../../docs/application-model.md) | Apps, `/commands`, launching and grants |
| [services/viewd/docs/launch.md](../../services/viewd/docs/launch.md) | Jobs and badges, referrals, the launch the shell asks for |

[#29]: https://github.com/kottlerg/seraph/issues/29
[#111]: https://github.com/kottlerg/seraph/issues/111
[#112]: https://github.com/kottlerg/seraph/issues/112

---

## Summarized By

[services/fixtures/stdiotest/README.md](../../services/fixtures/stdiotest/README.md)
