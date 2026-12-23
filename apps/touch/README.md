# touch

Creates empty files. It is an executable of the base app `seraph.commands`, which a session finds as
`/commands/touch`.

---

## Usage

```
touch file...
```

- Each operand that does not exist is created, empty. An existing file keeps its contents, and an
  existing directory is left as it is without error.
- Seraph's filesystems keep no times, so `touch` sets none; it only creates.
- An empty operand, or one that cannot be created, is an error line `touch: <operand>: <error>` on
  stderr; the later operands are still run.
- Exit status: `0`; `1` if any operand failed; `2` for no operand or a flag.
- It takes no flags and reads no standard input. No POSIX option (`-a`, `-m`, `-c`, `-t`, ...) is
  implemented.

---

## Tester

The `touch-tester` crate (`apps/touch/tester`) installs at `/system/tests/programs/touch`, per
the [per-program tester protocol](../../docs/testing.md#per-program-tester-protocol). It checks:

- a new file is created empty
- an existing file keeps its contents
- an uncreatable operand exits `1` and is named on stderr
- an empty operand exits `1`
- no operand exits `2`

---

## Summarized By

[apps/README.md](../README.md)
