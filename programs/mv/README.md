# mv

`mv` moves or renames files and directories: `mv source dest`, or `mv source... directory`. It is
an executable of the base app `seraph.commands`, which a session finds as `/commands/mv`.

---

## Usage

```
source dest | source... directory
```

- `mv source dest` renames `source` to `dest`.
- `mv source... directory` moves each source into `directory` under the last component of its
  name, when the last operand is an existing directory; otherwise exactly two operands are required.
- A source that resolves to the same path as its target is refused (`is the same file as the
  target`).
- It takes no flags and writes nothing to stdout. A failed source is an error line
  `mv: <operand>: <error>` on stderr and the sources after it are still moved.
- Exit `0` when every move succeeded, `1` when one failed, `2` for a command line it does not take.
- A source and its target in one directory are renamed. Seraph's filesystems rename only within a
  directory, so a file whose target is in another directory, on the same filesystem or another, is
  copied there and then removed; the source is removed only once the copy is whole and synced, and a
  copy that fails part-way leaves a partial target beside the source. A directory whose target is in
  another directory is refused (`is a directory; a directory moves only within its directory`).
- With the working directory's path unknown, a relative operand is refused, since it cannot be
  compared with its target's path.
- It reads no standard input and has none of POSIX `mv`'s options (`-f`, `-i`, `-n`).

---

## Tester

The `mv-tester` crate at `programs/mv/tester` installs at `/system/tests/programs/mv`, per the
[per-program tester protocol](../../docs/testing.md#per-program-tester-protocol). It makes a fixture
directory `/scratch/mv-t`, runs `/commands/mv` in it, and checks:

- a file renames, the source gone and the target holding its bytes;
- several sources move into a directory;
- a directory renames with its files;
- a directory moved into another directory is refused, and stays where it was;
- a missing source exits `1`;
- one operand exits `2`.

When every check passes it prints `[mv-tester] PASS` and exits `0`.

---

## Summarized By

[programs/README.md](../README.md)
