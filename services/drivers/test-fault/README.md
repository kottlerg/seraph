# test-fault

Test-only fault-injection driver for devmgr's on-demand bind, driver settle, mid-bootstrap
teardown, and withdrawal. Its declaration matches QEMU's `pci-testdev` (PCI `1b36:0005`), which
only the test launches attach (`cargo xtask run --test-devices`), and it is installed in
`/system/tests/drivers/`, which no drivers-directory pass of the boot lists. devmgr binds it only
when svctest sends `BIND_DRIVERS` with a cap on that directory, through its seed-only `devmgr.bind`
cap, so a boot without svctest never starts it. Each instance takes the resource list of
[`driver_binding::resources`](../../../shared/driver-binding/README.md) and its role from its
device's BAR 2 (`ipc::test_fault_labels`):

- No BAR 2: it reports `DRIVER_READY` and serves `FAULT_PING` (reply `SUCCESS`),
  `FAULT_EXIT` (reply `SUCCESS`, then exit after `FAULT_EXIT_DELAY_MS` without receiving
  again, so a call queued after the reply reaches a dead driver until devmgr withdraws it), and
  `FAULT_WORKER` (reply `SUCCESS`, then receive nothing more while a thread it starts faults
  after `FAULT_EXIT_DELAY_MS`, so procmgr tears the driver down with its main thread alive).
- A BAR 2 of `HANG_BAR_BYTES` (4 KiB): it takes the whole list, then holds `HOLD_BYTES`
  (4 MiB) of touched memory, leaves the settle a wake whose call has expired, and neither
  reports ready nor exits, so the bind's settle ends at its bound and devmgr destroys it,
  returning the memory, which svctest observes. For that wake it makes a call the settle
  answers, holds every CPU with threads at its own level, which is above devmgr's, and makes a
  second call bounded at 1 ms, which expires before devmgr runs; it logs `CALL_LAPSED` once it
  has.
- A BAR 2 of `ORPHAN_BAR_BYTES` (8 KiB): once that BAR's round arrives it holds `HOLD_BYTES`
  and answers the next round with a request devmgr's bootstrap server refuses, so devmgr
  withdraws the device and destroys the process before its bootstrap ends, returning the
  memory.
- A BAR 2 of `DIE_BAR_BYTES` (16 KiB): once that BAR's round arrives it exits without
  requesting the next, so devmgr's wait for that request sees the death and abandons the bind,
  and goes on binding the functions after it.

[svctest](../../svctest/README.md)'s devmgr on-demand bind phase drives it. See [devmgr
Responsibilities](../../devmgr/docs/responsibilities.md#responsibilities) for the bind and the
settle, and its [§ Withdrawal](../../devmgr/docs/responsibilities.md#withdrawal) for the withdrawal.

---

## Source Layout

```
test-fault/
├── Cargo.toml
├── README.md
└── src/
    └── main.rs            # Declaration, round-by-round resource list, the four roles
```

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/driver-binding.md](../../../docs/driver-binding.md) | Declarations, the on-demand bind, the test fixtures |
| [devmgr Responsibilities](../../devmgr/docs/responsibilities.md) | Driver settle, its bound, withdrawal, tombstones |
| [docs/device-management.md](../../../docs/device-management.md) | Driver lifecycle and devmgr spawn flow |

---

## Summarized By

[Testing](../../../docs/testing.md), [services/drivers/README.md](../README.md),
[services/svctest/README.md](../../svctest/README.md)
