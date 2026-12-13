# free

Writes the system's memory as memmgr accounts it, in KiB, from memmgr's `QUERY_POOL_STATUS` reply
([services/memmgr/docs/ipc-interface.md](../../services/memmgr/docs/ipc-interface.md)). Every
process holds the memmgr endpoint the call goes to, so `free` needs no capability of its own.

## Usage

```
free
```

It takes no flag and no operand. It writes a header line and a `Mem:` line of four counts in KiB,
each right-aligned in 12 columns:

- `total`: the RAM the kernel found at boot (`data[0]`, `system_ram_bytes`).
- `used`: the total less the free and the deferred: the kernel's fixed reserve and every page lent
  to a process.
- `free`: memmgr's free runs, grantable now (`data[3]`, `free_bytes`).
- `deferred`: pages reclaimed but held out of the free runs while another process can still reach
  them (`data[4]`, `deferred_bytes`).

It exits `0`; `1` when memmgr refuses or fails the query, or stdout cannot be written, with an
error line `free: memmgr: <reason>` on stderr; `2` for any argument, with the usage on stderr.

It does not take the POSIX unit options (`-b`, `-m`, `-h`) and writes no swap line.

---

## Tester

The `free-tester` crate, `programs/free/tester`, installs at `/system/tests/programs/free`, per the
[per-program tester protocol](../../docs/testing.md#per-program-tester-protocol). It checks the
header line, a `Mem:` line of four counts with a non-zero total that holds the free count, and an
argument refused with exit `2`.

---

## Summarized By

[programs/README.md](../README.md)
