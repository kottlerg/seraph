# pwd

Writes the absolute path of the working directory. It is an executable of the base app
`seraph.commands`, which a session finds as `/commands/pwd`.

---

## Usage

```
pwd
```

It takes no flag and no operand; any argument is a usage error.

It writes the path the process was started in, which reaches it as its `PWD` entry, and a newline.

Exit status: `0` on success; `1` when the working directory cannot be determined, reported as `pwd:
.: <error>`; `2` for a command line the tool does not take, with the usage on stderr.

It reads no standard input and has neither POSIX option `-L` nor `-P`.

---

## Tester

The `pwd-tester` crate (`programs/pwd/tester`) installs at `/system/tests/programs/pwd`, per the
[per-program tester protocol](../../docs/testing.md#per-program-tester-protocol). It checks:

- the fixture directory, a subdirectory of it, and `/` are each written as their path
- an argument exits `2`

---

## Summarized By

[programs/README.md](../README.md)
