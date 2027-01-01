# acpid

The ACPI service: it runs the firmware's AML and gives devmgr what the AML says about each PCI
host bridge.

---

## Source Layout

```
acpid/
├── Cargo.toml
├── README.md
├── docs/
│   ├── startup.md        # The start-up sequence, the interrupt model, failures, restart
│   └── devmgr.md         # Capabilities, region grants, configuration access, pushes, checks
└── src/
    ├── lib.rs            # Host-tested library: `Failure`, `Why`, devmgr's `CallError`
    ├── power.rs          # Power requests: decode, `\_S5_`, `\_PTS`
    ├── events.rs         # The fixed power button and the GPEs: arm, scan, dispatch, re-enable
    ├── event_device.rs   # Generic Event Devices and control-method power buttons: discovery,
    │                     # each line's method, what is armed for a sleep, the last take
    ├── sleep.rs          # Its part of a sleep: `_PRW` wake devices, `_PTS`, arm, the way back
    ├── hotplug.rs        # PCI hotplug: the `Notify` values, the slot's port, `_EJ0` and `_OST`
    ├── walk.rs           # The `_STA` / `_INI` initialization walk
    ├── bridge.rs         # Host bridges: `_HID`/`_CID`, `_SEG`, `_BBN`, `_OSC`, `_CRS`, `_PRT`
    ├── table.rs          # Where a served table sits in its region's mapping, and its copy
    ├── sim.rs            # Test host over the captured QEMU tables (tests only)
    ├── main.rs           # Entry, bootstrap, the evaluation thread, the watch on acpid's threads
    ├── caps.rs           # svcmgr bootstrap: the service endpoint, the `devmgr.acpi` and
    │                     # `logd.flush` seeds
    ├── devmgr.rs         # The calls acpid makes on devmgr
    ├── platform.rs       # The evaluator's `Host`: region grants, configuration access
    ├── startup.rs        # The start-up sequence and the pushes
    ├── event_lines.rs    # The event devices' interrupts: from devmgr, the event-line thread
    ├── server/
    │   ├── mod.rs            # The work loop, the receivers, the event and hotplug threads,
    │   │                     # `WAIT_EVENT`, `QUERY_SLEEP`
    │   └── suspend.rs        # The requests around a sleep: `SLEEP_PREPARE`, `SLEEP_LEFT`,
    │                         # `SLEEP_DONE`
    └── arch/
        ├── mod.rs            # Arch dispatch: `arch::current`
        ├── x86_64/mod.rs     # ACPI mode, port I/O, the APIC model, PM1a_CNT or the
        │                     # sleep control and status registers, RESET_REG,
        │                     # the event blocks and the SCI
        └── riscv64/mod.rs    # No I/O space, one interrupt model, no power registers, no
                              # fixed events
```

The library (`lib.rs`, `walk.rs`, `bridge.rs`, `table.rs`, `power.rs`, `events.rs`,
`event_device.rs`, `sleep.rs`, `hotplug.rs`) holds the evaluation logic and is host-tested over the
QEMU tables `shared/aml/fixtures/` holds; the binary gives it a `Host` that reaches hardware only
through devmgr.

---

## Responsibilities

acpid is a svcmgr service, launched on every boot of both architectures from
`rootfs/system/config/svcmgr/services/acpid.svc` (`restart = on_failure`, `critical = no`). It is
the only process that evaluates AML: devmgr evaluates none
([docs/driver-binding.md](../../docs/driver-binding.md) § Device Records). It loads the DSDT and the
SSDTs devmgr serves, switches an x86-64 platform into ACPI mode, runs the initialization walk, and
evaluates each PCI host bridge's `_OSC`, `_CRS` and `_PRT`, and the `_PRT` of each PCI-to-PCI bridge
below one that has its own ([docs/startup.md](docs/startup.md)). It pushes the results to devmgr,
which keeps those that agree with its boot records and serves them per bridge with
`QUERY_HOST_BRIDGE` ([docs/devmgr.md](docs/devmgr.md) § Pushes). On x86-64 it then takes the SCI and
handles the ACPI events: the fixed power button, which it reports to pwrmgr, and the general-purpose
events (GPEs), whose `\_GPE` methods it runs (§ Events). On both architectures it takes the
interrupts of the machine's Generic Event Devices, runs the method of each that fires, and reports a
press of a control-method power button to pwrmgr as it does the fixed one's (§ Event devices). It
posts the firmware's PCI hotplug events to devmgr and completes each with the slot's `_EJ0` and
`_OST` (§ Hotplug).

acpid is a provider: its recipe's `provides = acpid.power:client+power` makes svcmgr create its
service endpoint and publish on it the seed-only `acpid.power`, carrying the `POWER_AUTHORITY`
right, which only pwrmgr seeds. An svctest image and a test image stage acpid's test recipe, whose
`provides` adds `acpid.deny:client`, so svcmgr also publishes the public `acpid.deny`, a SEND
without that right, and the seed-only `acpid.power.test`, a `SEND|GRANT` with the right, which
svctest's recipe alone seeds. Once its start-up ends, two receiver threads serve the power requests
on that endpoint (§ Power requests); a request sent during start-up waits in the endpoint's queue.

---

## Power requests

acpid serves `ipc::acpid_labels` on its endpoint from two receiver threads, which hand each `SLEEP`,
`QUERY_SLEEP`, `RESET` and request of a system sleep to the evaluation thread and wait for its
answer, so every evaluation runs in turn on the one thread that owns the namespace. Every request
passes the request gate first ([docs/ipc-design.md](../../docs/ipc-design.md) § Request Contract),
with the table `acpid_labels::TABLE`: every label needs the badge's `POWER_AUTHORITY` and its exact
word count, and a refused request's capabilities are deleted. The handler then checks the arguments'
values.

- `SLEEP`, with the state in `data[0]`, of which only S5 (soft-off) is served, and the end in
  `data[1]` (`acpid_labels::END_ORDERLY` or `END_ABRUPT`; `INVALID_REQUEST` for another state or
  another end): acpid evaluates `\_S5_` for `SLP_TYPa` (its first element,
  at most 7), runs `\_PTS(5)` when the tables define it (a fault is logged and the sleep goes
  on), then, with the events armed (§ Events), takes and hands on, as the event thread does,
  each event that has fired and that the event thread has not taken yet, disables every GPE and
  every fixed event but the power button, S5's wake event, and clears every PM1 and GPE0 status,
  `WAK_STS` among them, as ACPI 6.5 § 16.1.6 requires before `SLP_EN` is written. It then
  writes `PM1a_CNT` twice, keeping its other bits: `SLP_TYPa` with `SLP_EN` clear, then with
  `SLP_EN` (bit 13) set, and logs `sleep: entering S5, PM1a_CNT=...` before the writes (§ The last
  line). A hardware-reduced platform has no `PM1a_CNT` and no fixed events: after `\_PTS(5)` acpid
  writes `WAK_STS` (bit 7) to the FADT's `SLEEP_STATUS_REG`, when devmgr serves it, then `SLP_TYPa`
  in bits 4:2 with `SLP_EN` (bit 5) to its `SLEEP_CONTROL_REG` in one byte
  (`ipc::acpid_labels::sleep_control_value`; ACPI 6.5 § 4.8.3.7), and logs
  `sleep: entering S5, SLEEP_CONTROL_REG=...` before the writes (§ The last line). When the writes
  return, acpid waits 10 s (`SLEEP_GRACE`), the wait after which ACPICA takes an S5 write as not
  taken, the events kept quiesced; when the platform still runs then, acpid logs
  `sleep: S5 not entered after 10 s` without armed events, as on a hardware-reduced platform, or,
  with them, enables the GPEs again, logs `sleep: S5 not entered after 10 s, GPEs enabled`, and
  dispatches each GPE that was enabled before the sleep and latched meanwhile. A GPE that had fired
  before the sleep, or that the quiesce took, is left disabled for its queued method, which enables
  it again, and the power button is left as the quiesce left it: a press taken before or during the
  sleep is delivered once, by the `WAIT_EVENT` it is posted to, which enables the button again. So
  each event is handled once.
- `QUERY_SLEEP`, with the state in `data[0]`, of which only S5 is served (`INVALID_REQUEST` for
  another): acpid evaluates `\_S5_` for `SLP_TYPa` as `SLEEP` does and replies `SUCCESS` with a
  derivation of its capability over the register `SLEEP` writes in `caps[0]`, that register's
  port or physical address in `data[0]`, `SLP_TYPa` in `data[1]` and which register it is in
  `data[2]`: a `Use`-only `IoPort` over `PM1a_CNT`, the block's first port; on a
  hardware-reduced platform a `Use`-only `IoPort` over `SLEEP_CONTROL_REG`'s port, or an `Mmio`
  that maps and writes the page holding it, with the register's physical address. It logs
  `sleep: S5 query answered, register=<register> address=... SLP_TYPa=...` and writes nothing: the
  caller enters S5 itself, writing what `SLEEP` writes to that register
  (`ipc::acpid_labels::pm1_control_writes` or `sleep_control_value`), with no call on acpid and
  without `\_PTS`, the quiescing of the events and the clearing of `WAK_STS`. pwrmgr calls it once
  at its start, for its power-off on the death of a core service
  ([pwrmgr](../pwrmgr/README.md#responsibilities)). The derivation is an object of its own, so
  acpid's death, which deletes acpid's capability, leaves the caller's standing.
- `RESET`, with the end in `data[0]` (`END_ORDERLY` or `END_ABRUPT`; `INVALID_REQUEST` for another):
  acpid writes the FADT's `RESET_VALUE` to its `RESET_REG`, a port, or a byte of memory with a
  volatile byte store, and logs `resetting, RESET_REG=...` before the write (§ The last line).
- `WAIT_EVENT`: the receiver holds the call, with no bound, until an event is pending, and
  replies `SUCCESS` with the pending events in `data[0]` (`EVENT_POWER_BUTTON`) (§ Events). One
  call waits at a time: a later `WAIT_EVENT` takes its place and the earlier one is replied
  `SUPERSEDED`, so the other receiver stays free for `SLEEP`, `QUERY_SLEEP` and `RESET`.
  `NO_DEVICE` when acpid has no event to wait for: neither a fixed power button (a FADT that
  declares one, the SCI and the PM1a event block) nor a control-method one whose press can reach
  acpid (§ Event devices). QEMU's `virt` has neither.
- `SLEEP_PREPARE`, `SLEEP_LEFT` and `SLEEP_DONE`: acpid's part of a sleep the machine wakes from
  (§ System sleep).

On the success path of `SLEEP` and `RESET` the platform powers off or resets and no reply arrives. A
`SUCCESS` reply to `SLEEP` means the platform still runs 10 s after the writes, and to `RESET` that
the write returned and the platform still runs; the caller decides how long to wait. `NO_DEVICE`
means the platform lacks what the request needs: `PM1a_CNT` or `SLEEP_CONTROL_REG`, a usable `\_S5_`
or loaded AML for `SLEEP` and `QUERY_SLEEP` (and, for `QUERY_SLEEP`, a derivation that succeeds), a
`RESET_REG` in the memory or the I/O space for `RESET`, and always on RISC-V, whose platforms power
off and reset through SBI. acpid acquires `PM1a_CNT`, or, when devmgr serves none,
`SLEEP_CONTROL_REG` and `SLEEP_STATUS_REG`, and `RESET_REG` from devmgr (`QUERY_ACPI_RESOURCES`) at
the start of its start-up: it binds each port to the evaluation thread and maps a memory register's
page for its lifetime. The endpoint is served even when the DSDT did not load, and, with every
request that passes the checks answered `NO_DEVICE`, when the bootstrap round delivered the endpoint
without the `devmgr.acpi` seed. A receive that keeps failing exits acpid (`ipc::recv_guard`), and
svcmgr restarts it on the same endpoint. pwrmgr bounds each call at 30 s
([pwrmgr](../pwrmgr/README.md#responsibilities)), so a request that acpid, down or blocked, does not
answer fails rather than holding the shutdown.

### The last line

A log call returns once logd holds its line, before the serial console has it, and the write that
follows a `sleep: entering S5` or `resetting` line ends the machine with the lines logd has not
written yet. pwrmgr's wait on logd's flush barrier, made before its request, cannot cover a line
acpid logs after it. So between that line and the write, acpid waits on the barrier itself, a
`LOG_FLUSH` with the `ORDERLY` flag for `END_ORDERLY` (logd then also clears its persistent store)
and a plain flush for `END_ABRUPT`, through its `logd.flush` seed (`seed = devmgr.acpi logd.flush`,
`caps[2]`; [logd IPC interface](../logd/docs/ipc-interface.md#flush-barrier)), for at most 5 s
(`log::LOG_CALL_TIMEOUT_MS`), and writes when the wait ends, however it ends. When logd ends within
the wait, the wait asks its next instance for a new flush of the same kind within the same bound,
and the lines the ended one held unwritten are lost with it. Without the seed it writes at once. The
seed carries the barrier's authority and nothing else.

---

## Events

On x86-64, acpid acquires the PM1a event block, the GPE0 block and the SCI from devmgr
(`QUERY_ACPI_RESOURCES`) at the start of its start-up. devmgr serves the SCI, the FADT's
`SCI_INT` routed through the MADT's interrupt source overrides, as an `Interrupt` capability
derived from the line it holds, and says whether it served the SCI before in the boot, which
tells a restarted acpid from the first one ([docs/devmgr.md](docs/devmgr.md) § Capabilities).
Once the start-up ends, acpid arms the events:

- The fixed power button, when the FADT's `PWR_BUTTON` flag is clear, and each GPE of the GPE0
  block that has a `\_GPE._Lxx` or `_Exx` method. Every other fixed event and GPE is disabled.
  A `_Lxx` or `_Exx` past the GPE0 block, or a second method for the same GPE, is logged and
  not handled.
- acpid binds the event blocks before it asks for the SCI. Unless devmgr's answer says the
  SCI was served before, a failed answer included (devmgr records the SCI as served even when
  its reply does not reach acpid), acpid disables every event and clears every status bit at
  once, before anything else can fail, so the press that turned the machine on is gone before
  devmgr would tell a later acpid that it is a restart. When the events are armed,
  a handled event whose status is set is dispatched: it was latched after that clear, or by a
  dead acpid of the boot that had not handled it, since a status bit is cleared only once its
  event is handled, by a `SLEEP`, by a `SLEEP_PREPARE`, which keeps a press it finds in memory
  alone and is refused for it, by a `SLEEP_LEFT` after a wake (the button's, not a GPE's), or by an
  acpid that cannot take the SCI. An event latched
  before one of those cleared it is not dispatched by a later acpid, even when the acpid that
  took it died before handling it.
- acpid logs `events armed, start=... gsi=... power_button=... gpes=...` with the start, the SCI's
  GSI, whether the power button is on, and the GPEs handled. When the SCI cannot be taken, acpid
  disables every event and clears every status, those a dead acpid of the boot left enabled among
  them, and handles none.

The event thread blocks on the SCI's notification alone. On each SCI it reads the PM1 and GPE status
and enable registers, disables each event whose status and enable are both set, leaving its status
set, hands it on and acknowledges the interrupt; it runs no AML and makes no IPC. The evaluation
thread runs each GPE's method: for `_Exx` it clears the status first, for `_Lxx` after the method,
and then enables the GPE again. A `Notify` the method makes of a PCI hotplug slot is acted on after
it (§ Hotplug), one that reports a press of a control-method power button is posted (§ Event
devices), and any other is logged and dropped ([docs/startup.md](docs/startup.md) § The host). A
press of the fixed power button is posted for `WAIT_EVENT`, and the evaluation thread logs it as
`power button pressed`; its status is cleared and the button enabled again once a `WAIT_EVENT` reply
that carries it is delivered. pwrmgr waits in `WAIT_EVENT` and powers the platform off on a press
([pwrmgr](../pwrmgr/README.md#responsibilities)). A hardware-reduced platform, which every RISC-V
one is, has no fixed events and no GPE; its events are those of § Event devices.

### Event devices

A machine can signal events on interrupts of their own: a Generic Event Device (`ACPI0013`) names
them in its `_CRS`, each with a mark that says whether it can wake the machine, and has the method
that finds out what happened. A hardware-reduced platform has no other events, and a machine with
the fixed registers can have such a device beside them, so acpid serves both the same way on both
architectures (`src/event_device.rs`, `src/event_lines.rs`):

- At start-up acpid finds the present event devices and the control-method power buttons
  (`PNP0C0C`), each by its `_HID` or `_CID`. For each interrupt an event device's `_CRS` names it
  chooses the method: `_Exx` or `_Lxx` for an interrupt below 256 when the device has the one of its
  number and trigger, else `_EVT`. It asks devmgr for the line of each interrupt
  ([docs/devmgr.md](docs/devmgr.md) § Event lines), and binds it to a notification.
- One thread waits on those notifications, and hands each line that fires to the evaluation thread,
  which runs its method, `_EVT` with the interrupt's number. The kernel masks a line at its delivery
  until acpid acknowledges it: a level-triggered line after its method, which quiets the source, and
  an edge-triggered one before it. A method that faults is logged, and its line acknowledged all the
  same. A line holds at most one run waiting, which covers what it signals until the run begins
  ([docs/limits.md](../../docs/limits.md)).
- A `Notify` of a present control-method power button with the value 0x80, by any method acpid runs,
  is a press: acpid logs `power button pressed` and posts it for `WAIT_EVENT` as it does the fixed
  button's. The value 2, that the button woke the machine, is no press. `WAIT_EVENT` can be waited
  in for such a button once acpid has taken an event line or handles a GPE, whose methods can report
  it.

acpid logs each line it takes, and what it leaves out at warn, by device: an interrupt past the 64
lines it takes (`MAX_EVENT_LINES`), one the device has no method for, and one devmgr does not serve.
It takes no line of an event device whose `_HID`, `_CID` or `_CRS` is a control method, since
devmgr, which evaluates none, cannot confirm it; it logs one warning that names the device.

An edge that a line signals while no acpid runs can be lost: the line is masked then, and the x86-64
I/O APIC keeps none pending. A level is still there when the next acpid takes the line. No machine
Seraph boots under QEMU has either device, so this path is host-tested up to the calls on devmgr and
the kernel alone.

### System sleep

pwrmgr takes the machine through a sleep
([docs/power-management.md](../../docs/power-management.md) § Overview), and asks acpid for three
steps of it (`src/sleep.rs`, `src/server/suspend.rs`), the same on both architectures:

1. `SLEEP_PREPARE`, with the wake sources the drivers set in `data[0]`, once the devices are asleep.
   acpid holds the threads that take events, runs `\_PTS(3)` and each wake device's `_DSW` or
   `_PSW`, clears every event's status once, enables the events that wake the machine, and takes
   each interrupt line a last time. The wake events are the power button, the GPE of each device
   whose `_PRW` names one of the GPE0 block for S3, and, when the drivers set it, the clock's alarm;
   and each wake-capable line of an event device. The reply carries what was armed in `data[0]`
   (`ARMED_POWER_BUTTON`, `ARMED_DEVICE_EVENT`) and the operand of the kernel's sleep call in
   `data[1]`: the `SLP_TYP` values of `\_S3_` on x86-64, 0 on RISC-V. An event that has arrived and
   is not delivered or not finished with refuses it, `EVENT_PENDING`, and is handled as any other;
   the clock's alarm on a machine with the fixed hardware whose events acpid could not take, which
   could not end the sleep, refuses it, `ALARM_NOT_ARMED`; tables without `\_S3_`, or no sleep
   register, refuse it on x86-64, `NO_DEVICE`. Nothing stays armed or held then.
2. `SLEEP_LEFT`, with whether the machine slept in `data[0]`, once the kernel's call has returned.
   acpid returns the hardware to ACPI mode, clears the wake status, the button's and the alarm's
   after a wake, turns the devices' wake events off and runs `\_WAK(3)`. The press that woke the
   machine is so cleared and not reported. Without a wake no status is cleared, since the event that
   ended the attempt is still to be handled.
3. `SLEEP_DONE`, once the devices are back. acpid sets the events up as at its start, handles what
   has latched or signalled meanwhile, acknowledges every line and lets the threads go on. pwrmgr
   sends it at its start too, for a sleep its last instance left open.

Between the first and the last acpid acknowledges no interrupt line, by which the kernel sees an
event that comes after the last take and refuses the sleep
([docs/power-management.md](../../docs/power-management.md) § An event that arrives before the
sleep). A method that faults is logged, and the step goes on. acpid logs `sleep: S3 prepared,
armed=...` or why it refused, and `sleep: over, the events are handled again`. Its recipe takes
`reserve = yes`, since its part after the wake runs while the disks are held
([`reserve`](../svcmgr/docs/service-definitions.md#reserve)).

---

## Hotplug

On x86-64 q35 with QEMU's ACPI PCI hotplug on, its default, the firmware drives the hotplug slots
behind its root ports: `_OSC` withholds native hotplug control, and devmgr leaves each such slot to
it ([devmgr's hotplug.md](../devmgr/docs/hotplug.md#acpi-hotplug) § ACPI Hotplug). The firmware's
GPE method (`\_GPE._E01`) notifies the device of each slot that changed. acpid keeps the
`Notify` calls of hotplug events a method makes, once per object and event
([docs/limits.md](../../docs/limits.md)), and after the method acts on each:

- a Bus Check (0) or a Device Check (1) is a device check, an Eject Request (3) an eject request;
  any other value is logged and dropped, but for a power button's press (§ Event devices);
- the slot's port is resolved: the notified device has an `_ADR`, and its parent and each
  device above it up to a host bridge acpid found are PCI-to-PCI bridges, each named by its
  `_ADR`; the port is the parent, on the bus each bridge above it leads to, read from its
  Secondary Bus Number through devmgr. A device on a root bus, or one no such route reaches, is
  logged and dropped;
- an event the slot already holds, the firmware's repeat of it, is dropped; the method notifies an
  eject request again on every GPE until the card is ejected.

acpid logs `hotplug: device check` or `eject request` with the slot's path and port, and posts the
event to devmgr with `ACPI_HOTPLUG`, as `HOTPLUG_ADDED` or `HOTPLUG_REMOVED`. A dedicated hotplug
thread makes the call, one event at a time, so the evaluation thread serves power requests and
GPEs while devmgr runs the job; a slot's next event waits until its previous one ends. devmgr
replies once its job has ended, with the functions it recorded or removed
(`shared/ipc/src/devmgr_labels.rs`, `devmgr_labels::ACPI_HOTPLUG`). The evaluation thread then
completes the event:

- an eject request devmgr ran is ejected: acpid runs the slot's `_EJ0(1)`, on which the firmware
  lets the card go, logged `ejected, functions=` with the count. devmgr has by then
  withdrawn the driver and removed the records;
- where the slot has an `_OST`, acpid runs it with the `Notify` value and the outcome: success,
  ejection not supported (0x80) for an eject request devmgr refused, or failure. QEMU's slots have
  no `_OST`.

An eject request devmgr refused, or whose call failed, is not ejected: the card stays, and a slot
devmgr does not leave to the firmware is never ejected under it.

---

## Region grants

acpid holds no hardware capability of its own. Beside its service endpoint's `RECV` and the
`logd.flush` seed (§ The last line), its one capability, the `devmgr.acpi` seed, carries
`ACPI_AUTHORITY`, under which devmgr serves it the FADT's register blocks and the ACPI interrupts
and grants it, on first use, each `SystemIO` or `SystemMemory` operation region its AML reaches.
devmgr refuses, logged, a range that a device record (a resource container's aside,
[docs/driver-binding.md](../../docs/driver-binding.md) § Device Records), a driver or the kernel
holds (the interrupt controllers and, on x86-64, the legacy ports it drives), the
configuration-mechanism ports 0xCF8-0xCFF, the FACS, and memory outside the `Mmio` apertures it
still holds, which leaves out RAM and ACPI NVS. Memory is granted a page at a time. A field access
in a refused region fails and its method aborts. `PCI_Config` regions are reached one access at a
time through devmgr, which allows reads, and writes only at offset 0x40 and above of a function with
no bound driver, outside the capabilities that choose where its requests go or what it decodes, MSI
and MSI-X among them. The policy is [docs/devmgr.md](docs/devmgr.md) § Region grants and §
Configuration access.

---

## Checks

devmgr keeps a bridge's `_OSC` result as acpid pushes it, the first one for the boot. It keeps
a bridge's `_CRS` windows and `_PRT` routes only when they agree with its boot records: each
boot function's bus inside the bus window, its memory BARs inside a memory window and an
aperture, its I/O BARs inside an I/O window, and its interrupt pin routed (on x86-64 to the line
the firmware programmed, read in the PIC model; on RISC-V to the line the firmware's static
routes give it), each function
by the table of the nearest bridge above it that has one. A push that
disagrees is refused, fail-closed: the bridge then has no windows or routes from acpid for the
boot. The checks are [docs/devmgr.md](docs/devmgr.md) § Pushes.

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/driver-binding.md](../../docs/driver-binding.md) | Device records; devmgr evaluates no AML, acpid does |
| [docs/capability-model.md](../../docs/capability-model.md) | Capability authority; how acpid's capabilities derive from devmgr's |
| [docs/limits.md](../../docs/limits.md) | The evaluator's bounds and acpid's own |
| [shared/aml/README.md](../../shared/aml/README.md) | The parser, namespace and evaluator acpid runs |
| [shared/ipc/src/devmgr_labels.rs](../../shared/ipc/src/devmgr_labels.rs) | The `devmgr_labels` acpid calls and their wire contract |
| [shared/ipc/src/acpid_labels.rs](../../shared/ipc/src/acpid_labels.rs) | The `acpid_labels` it serves and their wire contract |
| [services/pwrmgr/README.md](../pwrmgr/README.md) | The holder of `acpid.power`; powers off and resets x86-64 through acpid, and waits for the power button on both architectures |
| [services/devmgr/README.md](../devmgr/README.md) | The hardware authority that grants acpid's regions and keeps its results |
| [services/svcmgr/README.md](../svcmgr/README.md) | Launcher and supervisor; mints the `devmgr.acpi` and `logd.flush` seeds and publishes `acpid.power` and `acpid.deny` |
| [services/logd/docs/ipc-interface.md](../logd/docs/ipc-interface.md) | The flush barrier acpid waits on before a sleep or reset register write |
| [services/svctest/README.md](../svctest/README.md) | Services harness; checks what devmgr holds from acpid, the `ACPI_AUTHORITY` gate, and acpid's request gate through `acpid.deny` and `acpid.power.test` |

---

## Summarized By

[ACPI Parsing](../../core/boot/docs/acpi.md),
[Firmware Parsing](../../core/boot/docs/firmware-parsing.md),
[Architecture Overview](../../docs/architecture.md),
[Driver Binding](../../docs/driver-binding.md),
[Power Management](../../docs/power-management.md),
[services/pwrmgr/README.md](../pwrmgr/README.md),
[shared/aml/README.md](../../shared/aml/README.md)
