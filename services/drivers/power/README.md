# power

What a kept driver does in a system sleep (`driver-power`): the answers to devmgr's `SUSPEND` and
`RESUME` on its control endpoint, and a gate that keeps requests off the device
([docs/power-management.md](../../../docs/power-management.md#devices) § Devices). Every kept driver
answers through it. [`cmos`](../cmos/README.md), [`goldfish-rtc`](../goldfish-rtc/README.md) and
[`tpm`](../tpm/README.md) use the gate; [`virtio/blk`](../virtio/blk/README.md) does not.

- **`Kept`.** How a driver takes the two verbs. `Control`, below, implements it over a `Gate` and
  suits a driver whose clients can wait for its answer. While the gate is closed the service loop
  answers nobody, so a driver whose clients bound their wait, as vfsd does for a block driver, gives
  a `Kept` of its own, which hands the verbs to a loop that goes on answering.

- **Gate.** The driver keeps its device in a `Gate`, and its service loop runs each request through
  `Gate::pass`, which hands the device to one request at a time and holds a request back while the
  gate is closed. A client therefore gets a late answer, never an error of the driver's.
- **`SUSPEND`.** `Control::suspend` closes the gate and waits up to `DRAIN_BOUND` for the request in
  flight, below the time devmgr waits for the answer. It then calls the driver's `Power::suspend`,
  which leaves the device quiet and may set an alarm for a timed wake. When the request does not
  end, or the hook fails, the answer is `BUSY` or `FAILED`, and the gate stays closed until the
  `RESUME` that ends the abort.
- **`RESUME`.** `Control::resume` calls `Power::resume` on a device that was suspended and opens the
  gate. After a refused `SUSPEND` it only opens the gate, and without one it does nothing. A device
  that does not come back leaves the gate closed, and devmgr withdraws the driver.
- **Control thread.** `start` serves the control endpoint (`SLOT_CONTROL` of the driver's resource
  list) on a thread that does nothing else, so a `SUSPEND` is taken while the service loop is busy.
  Each request passes the gate table `driver_power_labels::TABLE`. A driver that was given no
  control endpoint, or whose thread does not start, fails its setup.
- **Log sender.** `start` starts the process's log sender
  ([runtime/ruststd/README.md](../../../runtime/ruststd/README.md#log-sender) § Log sender), since a
  hook logs before the reply devmgr bounds, and under the gate: a line logged while logd is down
  then delays neither the reply, out of which the delay to the wake runs, nor the clients behind the
  gate. A driver that fails its setup after `start` ends through `setup_failed`, which drains the
  sender.
- **`Kept::begin`, `Power::begin`.** The control thread calls it once, before it takes a request,
  for what only that thread can hold: `cmos` binds its I/O ports to it.
- **Alarm.** `alarm::Alarm` is the hooks of a clock's driver, over the clock's registers
  (`AlarmClock`) and its interrupt line (`Line`; `WakeLine` on Seraph). `SUSPEND` turns the clock's
  interrupts off, acknowledges the line, and sets the alarm last, so an alarm that passes from then
  on leaves the line owing an acknowledgement, on which the kernel refuses the sleep. `RESUME` turns
  the alarm off and logs whether the clock holds the alarm's match and, only when it does, whether
  the line's notification was signalled. No match held (`wake alarm: no match held`) means that the
  alarm has not passed, or that the clock was reset in the sleep the alarm ended, as QEMU resets a
  PC's, and says nothing of the line. The signal shows an interrupt of the line only when the sleep
  ended before the kernel stopped a CPU for it: a CPU that starts again signals its receivers
  whatever their devices did ([docs/device-management.md](../../../docs/device-management.md) §
  Interrupt Delivery), so after a wake it is always there. A clock without a line suspends without
  an alarm.

The gate, the answers and the alarm's order are host-tested. The thread makes the syscalls and
compiles only for the Seraph targets.

---

## Source Layout

```
power/
├── Cargo.toml
├── README.md
└── src/
    ├── alarm.rs               # Alarm of a timed wake, and its interrupt line; host-tested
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
