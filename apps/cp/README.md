# cp

`cp` copies files: `cp source dest`, or `cp source... directory`. It is an executable of the base
app `seraph.commands`, which a session finds as `/commands/cp`.

---

## Usage

```
source dest | source... directory
```

- `cp source dest` copies the file `source` to `dest`, truncating `dest` when it exists.
- A target that holds the source's bytes already is left as it is, and the copy succeeds: `cp`
  compares a target of the source's length with it before it opens the target to write. Such a
  target can be the source under another spelling, which the paths do not tell (a filesystem may
  match a name in either case, or by a short form), and truncating it would empty the source. A
  target whose state or bytes cannot be read, but for one that is not there, is an error line, and
  nothing is written. A source that is a stream (`/dev/stdin`) is copied without the comparison.
- `cp source... directory` copies each source into `directory` under the last component of its
  name, when the last operand is an existing directory; otherwise exactly two operands are required.
- A source that is a directory is refused (`is a directory; cp copies files only`), and a source
  that resolves to the same path as its target is refused (`is the same file as the target`)
  before anything is opened. With the working directory's path unknown, a relative operand is
  refused, since it cannot be compared with its target's path. An empty operand is refused.
- It takes no flags and writes nothing to stdout. A failed source is an error line
  `cp: <operand>: <error>` on stderr and the sources after it are still copied.
- Exit `0` when every copy succeeded, `1` when one failed, `2` for a command line it does not take
  (fewer than two operands, or more than two with no directory last).
- It reads no standard input and has none of POSIX `cp`'s options (`-r`, `-i`, `-p`, `-n`).

---

## Tester

The `cp-tester` crate at `apps/cp/tester` installs at `/system/tests/programs/cp`, per the
[per-program tester protocol](../../docs/testing.md#per-program-tester-protocol). It makes a fixture
directory `/scratch/cp-t`, runs `/commands/cp` in it, and checks:

- a file copies to a new name, the source unchanged;
- an existing target is overwritten, and not left with the tail of its old bytes;
- several sources copy into a directory;
- a directory source exits `1`;
- one operand exits `2`;
- a file copied onto itself exits `1` and keeps its bytes;
- a file of `/files` copied onto its name in the other case exits `0` and keeps its bytes;
- an empty source or target exits `1`;
- a missing source exits `1` and makes no target.

When every check passes it prints `[cp-tester] PASS` and exits `0`.

---

## Summarized By

[apps/README.md](../README.md)
