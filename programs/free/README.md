# free

Writes memmgr's coarse pool status from its `QUERY_PRESSURE` reply
([services/memmgr/docs/ipc-interface.md](../../services/memmgr/docs/ipc-interface.md)): the
memory-pressure level, whether the draw room is open, and whether memmgr evicts for a short
committed draw. Every process holds the memmgr endpoint the call goes to and memmgr serves the label
on every process's badge, so `free` needs no capability of its own. The full pool status, the
machine's memory sizes, is served only to a process outside every session tree, and `free` does
not read it.

## Usage

```
free
```

It takes no flag and no operand. It writes three lines:

- `pressure: <level>`: `normal`, `low` or `critical`, how close memmgr's free pool is to the
  growth floor (`data[0]`).
- `draw room: <state>`: `open` while a fault on a committed page of a process outside the system
  reserve finds room for a demand chunk, `short` otherwise (`data[1]`).
- `evicting: <yes|no>`: whether memmgr evicts for a committed draw it found short since the draw
  room last opened (`data[2]`).

It exits `0`; `1` when memmgr refuses or fails the query, its reply is malformed, or stdout cannot
be written, with an error line `free: memmgr: <reason>` on stderr; `2` for any argument, with the
usage on stderr.

It writes no size: no total, used or free count, and no swap line, and it does not take the POSIX
unit options (`-b`, `-m`, `-h`).

---

## Tester

The `free-tester` crate, `programs/free/tester`, installs at `/system/tests/programs/free`, per the
[per-program tester protocol](../../docs/testing.md#per-program-tester-protocol). It checks the
three lines in order, each with a value of its own set, and an argument refused with exit `2`.

---

## Summarized By

[programs/README.md](../README.md)
