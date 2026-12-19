# grep

Writes the lines of files that contain a fixed string. It is an executable of the base app
`seraph.commands`, which a session finds as `/commands/grep`.

---

## Usage

```
grep [-i] [-v] [-n] [-c] pattern file...
```

The pattern is a fixed string, not a regular expression. A line is selected when it contains the
pattern; an empty pattern is in every line. Lines end at `\n`, a last line with no newline is a line
and is written with one, and the comparison is on bytes, not UTF-8.

- `-i` compares ASCII letters without regard to case.
- `-v` selects the lines that do not contain the pattern.
- `-n` prefixes each selected line with its 1-based line number and `:`.
- `-c` writes only the number of selected lines per file.

With more than one file each output line starts with `<file>:`, before the `-n` number. With `-c`
the line is `<file>:<count>` for several files and `<count>` for one.

| Exit | Meaning |
|---|---|
| `0` | at least one line was selected, and no operand failed |
| `1` | no line was selected |
| `2` | an operand could not be read, stdout could not be written, or the command line is malformed (a flag `grep` does not take, or no pattern or no file); the later operands are still searched |

It reads no standard input: a file operand is required, since there are no pipes and the shell has
no end-of-input key. An operand is opened through `cli_support::resolve`. An error line is
`<tool>: <operand as typed>: <error>` on stderr.

It does not take regular expressions or the POSIX options `-e`, `-f`, `-E`, `-F`, `-l`, `-q`, `-s`
and `-x`.

---

## Tester

The `grep-tester` crate, `programs/grep/tester`, installs at `/system/tests/programs/grep`, per the
[per-program tester protocol](../../docs/testing.md#per-program-tester-protocol). It writes its
fixtures in a directory of its own under `/scratch`, runs `/commands/grep` there, and checks:

- a plain match, and exit `0`
- `-i -n` over two files, with the file and line prefixes
- `-v`, and `-c`
- no match exiting `1` with no output
- a missing operand exiting `2` with the next file still searched
- a pattern with no file exiting `2`

---

## Summarized By

[programs/README.md](../README.md)
