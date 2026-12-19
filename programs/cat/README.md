# cat

Writes the bytes of files to stdout, in the order named. It is an executable of the base app
`seraph.commands`, which a session finds as `/commands/cat`.

---

## Usage

```
cat file...
```

`cat` takes no flags. Each file's bytes are written as they are, with nothing added between files.

| Exit | Meaning |
|---|---|
| `0` | every operand was written |
| `1` | an operand could not be read, or stdout could not be written; the later operands are still written |
| `2` | a flag, or no operand |

It reads no standard input: a file operand is required, since there are no pipes and the shell has
no end-of-input key. An operand is opened through `cli_support::resolve`. An error line is
`<tool>: <operand as typed>: <error>` on stderr.

It does not take the POSIX option `-u`, nor the `-` operand that names standard input.

---

## Tester

The `cat-tester` crate, `programs/cat/tester`, installs at `/system/tests/programs/cat`, per the
[per-program tester protocol](../../docs/testing.md#per-program-tester-protocol). It writes its
fixtures in a directory of its own under `/scratch`, runs `/commands/cat` there, and checks:

- two files written in order, one of them by absolute path
- a missing operand exiting `1` with an error line naming it and the next file still written
- no operand exiting `2` with a usage line

---

## Summarized By

[programs/README.md](../README.md)
