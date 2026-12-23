# rm

`rm` removes files, and with `-r` directories: `rm [-r] [-f] path...`. It is an executable of the
base app `seraph.commands`, which a session finds as `/commands/rm`.

---

## Usage

```
[-r] [-f] path...
```

- `-r` removes a directory and what it holds; without it a directory operand is an error
  (`is a directory`).
- `-f` makes an operand that does not exist no error and no line, and makes a command with no
  operand exit `0`; without `-f`, no operand is a usage error.
- An operand whose last component is `.` or `..`, or that resolves to `/`, is refused
  (`refusing to remove '.', '..' or '/'`) before anything is removed.
- An empty operand is one that does not exist.
- It writes nothing to stdout. A failed operand is an error line `rm: <operand>: <error>` on stderr
  and the operands after it are still removed.
- Exit `0` when every operand was removed or passed by `-f`, `1` when one failed or was refused,
  `2` for a command line it does not take.
- It reads no standard input and has none of POSIX `rm`'s options (`-i`, `-v`, `-d`, `-R`).

---

## Tester

The `rm-tester` crate at `apps/rm/tester` installs at `/system/tests/programs/rm`, per the
[per-program tester protocol](../../docs/testing.md#per-program-tester-protocol). It makes a fixture
directory `/scratch/rm-t`, runs `/commands/rm` in it, and checks:

- a file is removed;
- a directory is refused without `-r` and removed with it, with its nested files;
- a missing operand exits `1`, and under `-f` exits `0` with no stderr;
- `-f` alone exits `0`, and no operand exits `2`;
- `rm -rf .` and `rm -rf ..` exit `1` and remove nothing, `/scratch` surviving the second;
- `rm -r ""` exits `1` and `rm -rf ""` exits `0`, and neither removes the working directory.

When every check passes it prints `[rm-tester] PASS` and exits `0`.

---

## Summarized By

[apps/README.md](../README.md)
