# tail

Writes the last lines of files to stdout. It is an executable of the base app `seraph.commands`,
which a session finds as `/commands/tail`.

---

## Usage

```
tail [-n count] file...
```

- `-n count` or `-ncount` sets the number of lines written per file; the default is 10. A count that
is not a decimal number is a usage error, and `0` writes no lines.

Each line is written with its newline; a last line with no newline is a line too, and a file
with fewer lines than the count is written whole. With more than one file, each file's lines
follow a header line `==> <file> <==`, and a blank line separates one file's lines from the next
header.

| Exit | Meaning |
|---|---|
| `0` | every operand was written |
| `1` | an operand could not be read, or stdout could not be written; the later operands are still written |
| `2` | a flag or count `tail` does not take, or no operand |

It reads no standard input: a file operand is required, since there are no pipes and the shell has
no end-of-input key. An operand is opened through `cli_support::resolve`. An error line is
`<tool>: <operand as typed>: <error>` on stderr.

It does not take the POSIX options `-c` and `-f`, nor the `+count` form of `-n`.

---

## Tester

The `tail-tester` crate, `programs/tail/tester`, installs at `/system/tests/programs/tail`, per the
[per-program tester protocol](../../docs/testing.md#per-program-tester-protocol). It writes its
fixtures in a directory of its own under `/scratch`, runs `/commands/tail` there, and checks:

- the last ten lines by default
- `-n 2` and `-n2` both the last two lines
-  - several files under their headers with a blank line between, and a missing operand exiting `1`
  with an error line naming it and the next file still written
- a malformed count exiting `2`

---

## Summarized By

[programs/README.md](../README.md)
