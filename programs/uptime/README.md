# uptime

Writes how long the kernel timer has run. It is an executable of the base app `seraph.commands`,
which a session finds as `/commands/uptime`.

---

## Usage

```
uptime
```

It takes no flag and no operand; any argument is a usage error.

It writes one line, `up HH:MM:SS`, or `up 1 day, HH:MM:SS` or `up N days, HH:MM:SS` from one day on,
from the elapsed microseconds of the system-information call, a part of a second dropped.

Exit status: `0` on success; `1` when the system-information call fails, reported as `uptime: clock:
<error>`; `2` for a command line the tool does not take, with the usage on stderr.

It reads no standard input and writes no load average, user count or clock time.

---

## Tester

The `uptime-tester` crate (`programs/uptime/tester`) installs at `/system/tests/programs/uptime`,
per the [per-program tester protocol](../../docs/testing.md#per-program-tester-protocol). It checks:

- one line, starting `up ` and ending in `HH:MM:SS`
- an argument exits `2`

---

## Summarized By

[programs/README.md](../README.md)
