# echo

Writes its arguments. It is an executable of the base app `seraph.commands`, which a session finds
as `/commands/echo`.

---

## Usage

```
echo [-n] [string...]
```

- `-n`, as the first argument only, drops the trailing newline.

No other option and no escape sequence is read: `-e`, `--` and `-x` are written as given.

It writes the arguments joined by single spaces, then a newline unless `-n` was given.

Exit status: `0` on success; `1` when stdout cannot be written; `2` for a command line the tool does
not take, with the usage on stderr.

It reads no standard input.

---

## Tester

The `echo-tester` crate (`programs/echo/tester`) installs at `/system/tests/programs/echo`, per the
[per-program tester protocol](../../docs/testing.md#per-program-tester-protocol). It checks:

- arguments are joined by single spaces
- `-n` drops the newline
- no arguments write a bare newline
- `-x` and `--` are written as given

---

## Summarized By

[programs/README.md](../README.md)
