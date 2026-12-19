# wc

Counts the lines, words and bytes of files. It is an executable of the base app `seraph.commands`,
which a session finds as `/commands/wc`.

---

## Usage

```
wc [-l] [-w] [-c] file...
```

- `-l` shows the line count, the number of newline bytes.
- `-w` shows the word count, the number of maximal runs of bytes that are not ASCII whitespace.
- `-c` shows the byte count.
- With no flag all three are shown, always in the order lines, words, bytes.

Each file gets one line on stdout: the selected counts, each right-aligned in 7 columns and joined
by one space, then a space and the operand as typed. With more than one file a last line gives the
sums, named `total`; an operand that failed is left out of the sums.

| Exit | Meaning |
|---|---|
| `0` | every operand was counted |
| `1` | an operand could not be read, or stdout could not be written; the later operands are still counted |
| `2` | a flag `wc` does not take, or no operand |

It reads no standard input: a file operand is required, since there are no pipes and the shell has
no end-of-input key. An operand is opened through `cli_support::resolve`. An error line is
`<tool>: <operand as typed>: <error>` on stderr.

It does not take the POSIX options `-m` and `-L`, and counts bytes, not characters.

---

## Tester

The `wc-tester` crate, `programs/wc/tester`, installs at `/system/tests/programs/wc`, per the
[per-program tester protocol](../../docs/testing.md#per-program-tester-protocol). It writes its
fixtures in a directory of its own under `/scratch`, runs `/commands/wc` there, and checks:

- the three counts of one file in their columns
- `-l` alone, and `-wc` over two files with the `total` line
- a missing operand exiting `1` with the next file still counted
- no operand exiting `2`

---

## Summarized By

[programs/README.md](../README.md)
