# power

What a kept driver does in a system sleep (`driver-power`): the gate that keeps its requests off the
device, and the answers to devmgr's `SUSPEND` and `RESUME` on its control endpoint
([docs/power-management.md](../../../docs/power-management.md#devices) § Devices). The kept drivers
use it: [`virtio/blk`](../virtio/blk/README.md), [`cmos`](../cmos/README.md),
[`goldfish-rtc`](../goldfish-rtc/README.md) and [`tpm`](../tpm/README.md).

- **Gate.** The driver keeps its device in a `Gate`, and its service loop runs each request through
  `Gate::pass`, which hands the device to one request at a time and holds a request back while the
  gate is closed. A client therefore gets a late answer, never an error of the driver's.
- **`SUSPEND`.** `Control::suspend` closes the gate and waits up to `DRAIN_BOUND` for the request in
  flight, below the time devmgr waits for the answer. It then calls the driver's `Power::suspend`,
  which leaves the device quiet and may set a timed wake. When the request does not end, or the hook
  fails, the answer is `BUSY` or `FAILED`, and the gate stays closed until the `RESUME` that ends
  the abort.
- **`RESUME`.** `Control::resume` calls `Power::resume` on a device that was suspended and opens the
  gate. After a refused `SUSPEND` it only opens the gate, and without one it does nothing. A device
  that does not come back leaves the gate closed, and devmgr withdraws the driver.
- **Control thread.** `start` serves the control endpoint (`SLOT_CONTROL` of the driver's resource
  list) on a thread that does nothing else, so a `SUSPEND` is taken while the service loop is busy.
  Each request passes the gate table `driver_power_labels::TABLE`. A driver that was given no
  control endpoint, or whose thread does not start, fails its setup.
- **`Refuses`.** The hooks of a driver that cannot suspend its device: every `SUSPEND` is refused,
  which aborts the sleep, and the device serves on.

The gate and the answers are host-tested. The thread makes the syscalls and compiles only for the
Seraph targets.

---

## Source Layout

```
power/
├── Cargo.toml
├── README.md
└── src/
    └── lib.rs                 # Gate, Power hooks, Control, control thread; host-tested
```

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/power-management.md](../../../docs/power-management.md) | The device phase of a sleep and which drivers are kept |
| [docs/driver-binding.md](../../../docs/driver-binding.md) | The declaration's kept field and the resource list |
| [docs/limits.md](../../../docs/limits.md) | `DRAIN_BOUND` and devmgr's bounds on the two requests |

---

## Summarized By

[services/drivers/README.md](../README.md)
