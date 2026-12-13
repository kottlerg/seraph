# mv

`mv` moves or renames files and directories: `mv source dest`, or `mv source... directory`. It
installs at `/programs/mv`.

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
- It reads no standard input and has none of POSIX `mv`'s options (`-f`, `-i`, `-n`). It renames
  in place only: it does not copy and remove across filesystems.

---

## Tester

The `mv-tester` crate at `programs/mv/tester` installs at `/tests/programs/mv`, per the
[per-program tester protocol](../../docs/testing.md#per-program-tester-protocol). It makes a fixture
directory under `/data`, runs `/programs/mv` in it, and checks:

- a file renames, the source gone and the target holding its bytes;
- several sources move into a directory;
- a directory renames with its files;
- a missing source exits `1`;
- one operand exits `2`.

When every check passes it prints `[mv-tester] PASS` and exits `0`.

---

## Summarized By

[programs/README.md](../README.md)
