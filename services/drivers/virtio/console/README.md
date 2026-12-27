# virtio/console

VirtIO console device driver: the debug port. Drives a `virtio-console` device's port 0 as a
byte transport and serves it with the serial protocol (`shared/ipc::serial_labels`), so a
debugger stub, the GDB stub ([services/gdbstub/README.md](../../../gdbstub/README.md)), speaks to a
host debugger over it while the console keeps the UART.

---

## Source Layout

```
virtio/console/
├── Cargo.toml
├── README.md
└── src/
    ├── lib.rs                 # Received-byte queue and a write's waits and answer (host-tested)
    └── main.rs                # Driver entry, PCI bring-up, queues, interrupt service, and the
                               # threads that serve the two endpoints
```

---

## Endpoint

The driver carries a declaration in the ELF note section `.note.seraph.driver` (PCI `1AF4:1003`
and `1AF4:1043`, class `debug-port`, instance limit 1, auxiliary tier). Devmgr binds the first
`virtio-console` PCI device in PCI order as the debug port: it carves
the device's capabilities (an `Mmio` cap for every range of the BARs its VirtIO register regions
name, its interrupt: one MSI-X vector, which the declaration asks for, else its own derivation of
its line's `Interrupt` cap; and the device's DMA capability) and spawns this
driver from the rootfs (`/system/services/drivers/virtio-console`) through its `SET_DRIVERS_DIR`
subtree cap, in the same drivers-directory pass as the virtio-input drivers (see
[docs/device-management.md](../../../../docs/device-management.md)). A further console device
is left unbound. The driver reports `DRIVER_READY` on its devmgr query endpoint once its device
is set up and its receive side is served, immediately before it serves the service endpoint, and
devmgr serves its endpoint only after that
report. Devmgr owns the service endpoint and mints a `WRITE_AUTHORITY | READ_AUTHORITY`-badged
SEND cap on it only through `devmgr_labels::QUERY_DEVICE` on the `debug-port` class SEND, which
only a service whose definition seeds the seed-only `devmgr.class.debug-port` name holds (see
[devmgr Responsibilities](../../../devmgr/docs/responsibilities.md#responsibilities)). A boot
whose machine presents no console device, every boot that does not ask for the debug port, has
no debug port.

The driver serves two endpoints, as the serial driver does
([services/drivers/serial/README.md](../../serial/README.md) § Endpoint): the service endpoint, on
the main thread, and a receive side it makes beneath the service endpoint in the derivation tree, on
a thread of its own, so a read is answered while a write waits for the device.

The driver declares itself undebuggable to procmgr (`procmgr_labels::DECLARE_NO_DEBUG`) first
thing, before its bootstrap and before it spawns a thread: the GDB stub reaches its host through
this driver for every packet, so a stub attached to it would stop the threads it then waits on.
procmgr then refuses an attach to it, and its faults go unreported
([procmgr IPC Interface](../../../procmgr/docs/ipc-interface.md) § Label 21: `DECLARE_NO_DEBUG`).

QEMU presents the device when a launch takes `--debug-port <PORT>`
([xtask/README.md](../../../../xtask/README.md#cargo-xtask-run)): a `virtio-serial-pci` device
with one `virtconsole` port, whose host end is a TCP server on `127.0.0.1:<PORT>`.

The driver serves the serial protocol rather than a protocol of its own, so its consumer does
not learn the transport. A driver of another device that serves the same protocol, a UART
driver on hardware with a second serial port, standing in for it as the debug port is design
intent; not yet implemented.

---

## Messages

The operations of the serial protocol, with the labels, wire shapes, endpoints, and request gate
(`serial_labels::TABLE` on the service endpoint, `RECEIVE_TABLE` on the receive side)
[services/drivers/serial/README.md](../../serial/README.md) § Messages specifies:

- `SERIAL_WRITE_BYTES` sends the bytes through the transmit queue and replies once the device
  has taken them, with `SERIAL_WRITE_SENT` or without: the driver ignores the flag, since its
  reply already waits for the device. The device has `serial_labels::TX_STALL_MS` (1000 ms) to
  return the buffer; past it the write is answered `STALLED` with the count of its bytes the driver
  took, all of them: they are in the buffer, which stays lent to the device and untouched until the
  device returns it. The next write waits for that first, for the same bound, and is answered
  `STALLED` with a count of 0 when the device still holds it. A write of no bytes only waits for the
  write before it. QEMU's `virtconsole` port completes each transmission at once and drops the bytes
  its host end cannot take then (no client connected, or the client's socket buffer full),
  since QEMU holds bytes back only for a port other than port 0, which needs
  `VIRTIO_CONSOLE_F_MULTIPORT`; a host client that reads as the bytes arrive loses none.
- `SERIAL_OPEN_RECEIVE` replies with a capability on the receive side.
- `SERIAL_READ_BYTES` replies at once with the bytes received and not yet read, up to 512,
  possibly none.
- `SERIAL_REGISTER_RX_NOTIFY` has the interrupt-service thread signal the client's notification
  on each interrupt of the device from then on, replacing an earlier registration. It replies
  `REGISTER_FAILED`, and keeps the earlier registration, when the driver has no interrupt, no cap
  came, or the cap is not a notification with the `NOTIFY` right; the client's bounded wait then
  polls.

---

## Queues and DMA Discipline

The driver negotiates `VIRTIO_F_VERSION_1` and `VIRTIO_F_ACCESS_PLATFORM` and none of the
console's own features: without `VIRTIO_CONSOLE_F_MULTIPORT` the device carries port 0 alone,
on the receive queue (virtqueue 0) and the transmit queue (virtqueue 1). It maps the queues'
rings, one page of receive buffers, and one page for the transmit buffer for the device once at
setup, through its DMA capability, and programs the device only with the device addresses
devmgr returns, never with a physical address
([docs/device-management.md](../../../../docs/device-management.md#dma-authorisation)
§ DMA Authorisation).

The receive thread alone owns the receive queue and its buffers, and the main thread the transmit
queue and its buffer.

- **Receive.** Eight 512-byte buffers (fewer when the device's queue is smaller) are posted
  device-writable. A read moves each filled buffer's bytes, its device-written length clamped
  to the buffer, into a 1024-byte queue and re-posts the buffer, then replies from the queue. A
  filled buffer is taken only while the queue has room for all of it, so no received byte is
  dropped: while no client reads, the buffers stay with the device and it stops taking input.
- **Transmit.** One write is in flight at a time, through a one-entry transmit queue; a write
  waits up to `TX_STALL_MS` for its completion before it replies, and a buffer the device has not
  returned is written again only once it has (§ Messages).

With an interrupt, an interrupt-service thread is the only waiter on the notification bound to
it. It runs virtio-core's `isr::serve_interrupts`: on the wired line it reads the ISR and
acknowledges every delivery at once, as a driver on a shared line must
([driver-model.md](../../docs/driver-model.md) rule 5), and reads the ISR on a bounded timeout
too; on an MSI-X vector it relays each delivery. Either way it signals both the driver's own
notification, which a write waits on with a bounded timeout, and the client's RX notification.
Under MSI-X the driver routes both queues to vector 0 and configuration changes to `NO_VECTOR`;
a device that refuses either leaves the driver with no interrupt. Without an interrupt the
write's wait is a timed poll.

---

## Testing

`cargo xtask test debug-port` boots the `debug-echo` fixture
([services/fixtures/debug-echo/README.md](../../../fixtures/debug-echo/README.md)) with the debug
port attached and drives a GDB remote serial protocol exchange with it from the host, and its second
boot boots the GDB stub ([services/gdbstub/README.md](../../../gdbstub/README.md)) with it and runs
a host GDB session over it. The two boots are the driver's device cell, `debug-port`, in
[docs/testing.md](../../../../docs/testing.md#coverage-tiers) § Coverage tiers: no canonical CI boot
attaches the device.

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [services/drivers/docs/driver-model.md](../../docs/driver-model.md) | Driver lifecycle and capability delegation |
| [services/drivers/docs/virtio-architecture.md](../../docs/virtio-architecture.md) | VirtIO transport abstraction, virtqueue internals |
| [docs/device-management.md](../../../../docs/device-management.md) | Driver lifecycle, on-disk loading, DMA safety |
| [docs/console-model.md](../../../../docs/console-model.md) | The console's UART, which the debug port is apart from |
| [docs/capability-model.md](../../../../docs/capability-model.md) | Capability types, rights, delegation, badges |

---

## Summarized By

[Console Model](../../../../docs/console-model.md), [Testing](../../../../docs/testing.md),
[xtask/README.md](../../../../xtask/README.md)
