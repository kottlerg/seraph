# ls

Lists directories. It is an executable of the base app `seraph.commands`, which a session finds as
`/commands/ls`.

---

## Usage

```
ls [path...]
```

- With no operand, `ls` lists `.`. A directory operand writes its entry names, sorted by byte
  (so `B` comes before `a`), one per line. Any other operand is written as typed.
- With more than one operand, each directory's names follow an `<operand>:` line, and a blank
  line separates one operand's output from the next.
- An operand that cannot be read is an error line `ls: <operand>: <error>` on stderr; the later
  operands are still listed.
- Exit status: `0`; `1` if any operand failed or stdout could not be written; `2` for a command
  line it does not take.
- It takes no flags and reads no standard input. No POSIX option (`-a`, `-l`, `-R`, ...) is
  implemented, and hidden names are listed like any other.

---

## Tester

The `ls-tester` crate (`programs/ls/tester`) installs at `/system/tests/programs/ls`, per the
[per-program tester protocol](../../docs/testing.md#per-program-tester-protocol). It checks:

- no operand lists the working directory, sorted
- a directory, a file, and a file with a directory under their headers
- a missing operand exits `1`, is named on stderr, and the later operand is still listed
- an unknown flag exits `2`
- `..` resolves through the working directory's path
- `ls /` lists `files` and `commands`

---

## Summarized By

[programs/README.md](../README.md)
