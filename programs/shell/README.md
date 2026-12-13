# shell

Minimal interactive shell: the leader of an operator session that sessiond opens for
[`services/terminal`](../../services/terminal/README.md).
It reads `\n`-terminated lines from stdin, runs its built-ins (`help`, `exit`, `cd`), and
otherwise spawns an external command: `/programs/<name>` for a bare name, the
file a path names for a command holding a `/`. Pure `std` — no
Seraph cap awareness; stdin/stdout/stderr are the terminal's stdio pipes and
children are spawned via `std::process::Command`. This is v0.0.1 ([#112]),
replacing the `echosh` placeholder; the feature surface grows in later releases.

The terminal renders no prompt, so the shell owns the `$ ` prompt.

---

## Source Layout

```
shell/
├── Cargo.toml
├── README.md
├── src/main.rs                 # REPL, built-ins, external-command relay
├── path/                       # `shell-path` crate: pure host-tested lexical
│                               # path and command resolution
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

  Only commands that act on the shell itself are built in. `ls`, `cat`, `echo`, `pwd` and the
  other command-line tools are programs under `/programs` ([programs/README.md](../README.md)).
- **Paths**: absolute and cwd-relative paths both work, including `.` and `..`.
  The shell owns an absolute working directory and resolves `cd`'s argument and a
  command path against it lexically (collapsing `.`/`..`) into an absolute path
  before calling `std`. `cd` keeps the process working directory, its capability
  and its recorded path, in lockstep, so each external command starts in it and
  reads its path from `std::env::current_dir` (the runtime passes it to the child,
  [runtime/ruststd/README.md](../../runtime/ruststd/README.md)); the tools resolve
  their relative operands against it.
- **External commands**: a bare name `<cmd>` resolves to `/programs/<cmd>`; a
  command holding a `/` is a path, resolved against the working directory as
  every path argument is, and runs the file it names. Either is spawned with
  piped stdin/stdout/stderr. The child's stdout/stderr are relayed to the
  shell's, and subsequent input lines are forwarded to the child's stdin until it
  exits. A command that names no file reports `command not found`; one whose
  spawn fails otherwise reports the error. Whether a file may run is procmgr's
  decision under the signing policy ([docs/signing.md](../../docs/signing.md));
  the shell adds no rule of its own.
- **Working directory**: starts at the namespace root (`/`).

## Architecture

A dedicated reader thread owns the process stdin lock and feeds lines to the
main loop over an `mpsc` channel; the main loop never reads stdin directly. When
an external command runs, a per-child waiter thread posts the child's exit onto
the same channel and two pump threads relay the child's stdout/stderr to the
shell's own stdout/stderr. The main loop then forwards subsequent input lines to
the child's stdin until the exit edge arrives.

The reader/waiter split is what lets the shell forward stdin without wedging: a
blocked stdin read cannot be cancelled, so a child that never reads stdin (e.g.
`/programs/hello`) would otherwise hang the shell until the next input line.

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
shell holds no capabilities of its own.

## Known limitations

- **Lexical path resolution only.** `.`/`..` and relative paths are resolved
  by the shell as text against its cwd; there are no symlinks to follow, and a
  resolved path is validated only when used (`cd` validates the target exists;
  a command reports the namespace error of an operand otherwise).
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

Per-program tester at `tester/` (crate `shell-tester`), installed to
`/system/tests/programs/shell` and run by the `usertest` orchestrator. It drives one
shell over piped stdio a command at a time, reading to each next prompt before it
writes the next line: `echo`, `pwd`, `ls` and `cat` run as programs in the
shell's working directory after absolute and relative `cd`s, with relative and
`..` operands; an external `/programs/hello` spawn;
`/system/tests/fixtures/programs/stdiotest`, a command given as a path, fed one line to
prove stdin forwarding; and a missing path, a missing bare name and a file that is
no program, each of which fails with an error line while the shell reads on. It
exits non-zero on any mismatch. The terminal interactive
path (the `$ ` prompt rendered via the terminal) is covered by
`cargo xtask test terminal`. See [docs/testing.md](../../docs/testing.md).

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/console-model.md](../../docs/console-model.md) | Console output ownership; the terminal relays the shell's stdout |
| [docs/process-lifecycle.md](../../docs/process-lifecycle.md) | Process spawn and stdio handover |
| [docs/testing.md](../../docs/testing.md) | Per-program tester protocol and the `usertest` orchestrator |
| [services/terminal/README.md](../../services/terminal/README.md) | Parent process ([#111]) |

[#29]: https://github.com/kottlerg/seraph/issues/29
[#111]: https://github.com/kottlerg/seraph/issues/111
[#112]: https://github.com/kottlerg/seraph/issues/112

---

## Summarized By

[Session Supervision](../../docs/session-supervision.md),
[services/fixtures/stdiotest/README.md](../../services/fixtures/stdiotest/README.md)
