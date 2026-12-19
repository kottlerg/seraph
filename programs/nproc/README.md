# nproc

Writes the number of CPUs available to the process. It is an executable of the base app
`seraph.commands`, which a session finds as `/commands/nproc`.

---

## Usage

```
nproc
```

It takes no flag and no operand; any argument is a usage error.

It writes the count from `std::thread::available_parallelism` and a newline.

Exit status: `0` on success; `1` when the count cannot be determined, reported as `nproc:
available_parallelism: <error>`; `2` for a command line the tool does not take, with the usage on
stderr.

It reads no standard input and has neither POSIX option `--all` nor `--ignore`.

---

## Tester

The `nproc-tester` crate (`programs/nproc/tester`) installs at `/system/tests/programs/nproc`, per
the [per-program tester protocol](../../docs/testing.md#per-program-tester-protocol). It checks:

- the count written equals the booted CPU count the kernel reports
- an argument exits `2`

---

## Summarized By

[programs/README.md](../README.md)
