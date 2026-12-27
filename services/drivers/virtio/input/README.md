# virtio/input

VirtIO input (keyboard) device driver. Decodes `virtio-input` `EV_KEY` events
into a keysym stream and serves it over a blocking-read IPC interface. This is
the virtio-input *backend* for keyboard input; future USB-HID / PS-2 keyboards
are sibling drivers that decode their own raw codes into the same keysym ABI
and register the same devmgr slot, so consumers are transport-agnostic.

---

## Source Layout

```
virtio/input/
├── Cargo.toml
├── README.md
└── src/
    ├── lib.rs                 # Eventq completion length, undelivered batches (host-tested)
    ├── main.rs                # Driver entry, PCI bring-up, IPC service loop
    ├── input.rs              # Event virtqueue receive-buffer ring + event struct
    └── decode.rs             # Keycode → keysym tables + modifier-state FSM
```

---

## Endpoint

The driver carries a declaration in the ELF note section `.note.seraph.driver` (PCI `1AF4:1012` and
`1AF4:1052`, class `input`, interrupt optional, DMA, auxiliary tier). Devmgr binds it to each
matching virtio-input PCI device, carves the device's per-device capabilities (an `Mmio` cap for
every range of the BARs its VirtIO register regions name, its interrupt: one MSI-X vector, which
the declaration asks for, else its own derivation of its line's `Interrupt` cap, a line another
device shares included; and the device's DMA capability), and spawns this driver from the
rootfs (`/system/services/drivers/virtio-input`) — it is not bootstrap-essential, so it loads lazily
through devmgr's `SET_DRIVERS_DIR` subtree cap, like the RTC drivers (see
[docs/device-management.md](../../../../docs/device-management.md)). The driver reports
`DRIVER_READY` on its devmgr query endpoint once its device is set up, immediately before its
service loop, and devmgr serves its endpoint only after that report. Devmgr owns the service
endpoint and mints clients an `input_labels::READ_AUTHORITY`-badged SEND cap via
`devmgr_labels::QUERY_DEVICE` on the `input` class SEND (see [devmgr
Responsibilities](../../../devmgr/docs/responsibilities.md#responsibilities)).

One device, one client for v0.1.0; multi-device fan-out is out of scope.

---

## Messages

Synchronous call/reply (`SYS_IPC_CALL`). Labels and the keysym ABI live in
`shared/ipc::input_labels`, `shared/ipc::input_errors`, and
`shared/ipc::keysym`. The driver's request gate
([docs/ipc-design.md](../../../../docs/ipc-design.md) § Request Contract) checks every request
against `input_labels::TABLE` and answers any other request than the one below
`ipc::gate::REQUEST_REFUSED`, its caps deleted.

### Label 1: `INPUT_READ_EVENTS`

Read a batch of pending keyboard events. **Blocking**: the driver does not
reply until at least one event is available.

**Request:** no data word and no cap, on a badge carrying `READ_AUTHORITY`.
The gate refuses any other request as soon as the driver reaches it, without
waiting for input. The driver serves one request at a time, so a refused
request still waits behind any admitted read already blocked for a key (the
terminal's keyboard loop keeps one pending).

**Reply (`SUCCESS`):**

| Field | Value |
|---|---|
| word[0] | event count `n` (`1..=INPUT_MAX_EVENTS_PER_READ`) |
| word[1 + i] | event `i`, packed by `keysym::pack_event` |

A read's events leave the device's ring for good, so the driver keeps the batch until its reply is
known to have been delivered. A batch whose reader was gone by then answers the next admitted read,
ahead of any newer event.

Each packed event carries `keysym` (bits 0-31), the `modifiers` mask (bits
32-62), and `pressed` (bit 63). Consumers decode with `keysym::unpack_event`.

### Keysym model

Keysyms follow X11 numbering: a printable Latin-1 keysym *is* its Unicode
codepoint (`a` = 0x61, `A` = 0x41); named keys (Enter, Backspace, Tab, Escape,
arrows, …) use the `0xFF00`+ function range. The driver resolves Shift and Caps
Lock into the emitted keysym and reports the full modifier mask (Shift, Caps,
Ctrl, Alt) so a terminal can form Ctrl/Alt combinations — the driver does not
cook bytes or encode terminal/line-discipline policy. US layout only.

---

## DMA Discipline

The driver owns one DMA page of 8-byte event buffers posted to the eventq
(virtqueue 0) as device-writable descriptors. It maps that page and its virtqueue rings
for the device once at setup, through its DMA capability, and programs the device only
with the device addresses devmgr returns, never with a physical address
([docs/device-management.md](../../../../docs/device-management.md#dma-authorisation)
§ DMA Authorisation). The device fills one event per
buffer as keys arrive and raises an interrupt; the driver drains the used ring,
decodes, and re-posts each buffer. A completion whose length is shorter than one event
carries none: its buffer is re-posted unread, since the bytes the device did not write
are the slot's previous event (VirtIO 1.2 §2.7.8.2). A descriptor-head → buffer-slot map locates
the filled buffer on completion. With an interrupt, an interrupt-service
thread is the only waiter on the notification bound to it: it runs
virtio-core's `isr::serve_interrupts`, which on the wired line reads the ISR
and acknowledges every delivery at once, a read in flight or not, as a driver
on a shared line must ([driver-model.md](../../docs/driver-model.md) rule 5),
and reads the ISR on a bounded timeout too, and on an MSI-X vector relays each
delivery; either way it signals the read loop's `wake` notification. Under
MSI-X the driver routes the eventq to vector 0 and configuration changes to
`NO_VECTOR`; a device that refuses either leaves the driver with no interrupt.
The read loop's wait on `wake` carries a bounded timeout and re-drains each
tick, so the read still completes with no interrupt, polling.

---

## Out of Scope (v0.1.0)

Configurable key-repeat, keyboard-layout switching, the statusq (LED feedback —
Caps Lock LED does not light), pointer/mouse/touch events, and multi-device
fan-out. Each is a separate effort if filed.

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [services/drivers/docs/driver-model.md](../../docs/driver-model.md) | Driver lifecycle and capability delegation |
| [services/drivers/docs/virtio-architecture.md](../../docs/virtio-architecture.md) | VirtIO transport abstraction, virtqueue internals |
| [docs/device-management.md](../../../../docs/device-management.md) | Driver lifecycle, on-disk loading, DMA safety |
| [docs/ipc-design.md](../../../../docs/ipc-design.md) | IPC semantics, endpoints, message format |
| [docs/capability-model.md](../../../../docs/capability-model.md) | Capability types, rights, delegation, badges |

---

## Summarized By

None
