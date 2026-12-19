# stat

Writes the kind and size of each operand. It is an executable of the base app `seraph.commands`,
which a session finds as `/commands/stat`.

---

## Usage

```
stat path...
```

- Each operand gives one line, `<operand>: <kind>, <size> bytes`, with the kind `directory`,
  `regular file` or `other`, and the size the length the filesystem reports. The unit is always
  `bytes`, including for a size of one.
- An operand that cannot be read is an error line `stat: <operand>: <error>` on stderr; the later
  operands are still written.
- Exit status: `0`; `1` if any operand failed or stdout could not be written; `2` for no operand
  or a flag.
- It takes no flags and reads no standard input. No POSIX option (`-L`, `-f`, `-c`, ...) is
  implemented, and no time, mode or owner is written.

---

## Tester

The `stat-tester` crate (`programs/stat/tester`) installs at `/system/tests/programs/stat`, per the
[per-program tester protocol](../../docs/testing.md#per-program-tester-protocol). It checks:

- a file's line with its size
- a directory's line
- a missing operand exits `1` and the later operand's line is still written
- no operand exits `2`

---

## Summarized By

[programs/README.md](../README.md)
