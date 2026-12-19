# date

Writes the wall clock in UTC. It is an executable of the base app `seraph.commands`, which a session
finds as `/commands/date`.

---

## Usage

```
date
```

It takes no flag and no operand; any argument, including a `+FORMAT`, is a usage error.

It writes one line in the POSIX default format `%a %b %e %H:%M:%S UTC %Y`, for example `Thu Jan  1
00:00:00 UTC 1970`, the day of the month space-padded to two columns.

Exit status: `0` on success; `1` when the wall clock is unavailable, reported as `date: clock: the
wall clock is unavailable`, which includes a clock that reads the Unix epoch; `2` for a command line
the tool does not take, with the usage on stderr.

It reads no standard input, sets no clock and writes no other format or time zone.

---

## Tester

The `date-tester` crate (`programs/date/tester`) installs at `/system/tests/programs/date`, per the
[per-program tester protocol](../../docs/testing.md#per-program-tester-protocol). It checks:

- one 28-character line with a weekday name, a month name, `HH:MM:SS`, `UTC` and a year from 2026
- an argument exits `2`

---

## Summarized By

[programs/README.md](../README.md)
