# goldfish-rtc

RISC-V Goldfish RTC driver. Serves
[`rtc_labels::RTC_GET_EPOCH_TIME`](../../../shared/ipc/src/rtc_labels.rs).

The Goldfish RTC is a single-page MMIO device originally from the
Android emulator, present on QEMU's `virt` RISC-V machine model at
fixed physical address `0x101000`. It returns wall-clock time as a
64-bit nanosecond count since the Unix epoch in two 32-bit MMIO
register reads.

Installed to `/system/services/drivers/goldfish-rtc` on the rootfs. Bound
by [devmgr](../../devmgr/README.md) on RISC-V QEMU virt to the platform record of the
`qemu-virt` platform description table,
and created by `procmgr_labels::CREATE_PROCESS` from the run procmgr read and verified
(`procmgr_labels::READ_VERIFIED`, driver role) for the file devmgr walks to from the
`LOOKUP | READ | READDIR` `/system/services/drivers/` subtree cap svcmgr delivers post-handover via
`devmgr_labels::SET_DRIVERS_DIR` (see
[Device Management](../../../docs/device-management.md#driver-binary-sources)). The driver
carries a declaration in the ELF note section `.note.seraph.driver` (platform key
`google,goldfish-rtc`), which the drivers-directory pass matches against that record.
[devmgr](../../devmgr/docs/responsibilities.md#responsibilities) owns the
driver's service endpoint and mints client SEND caps on
`devmgr_labels::QUERY_DEVICE` on the `rtc` class SEND, each badged with
`rtc_labels::READ_AUTHORITY`. The [`timed`](../../timed/README.md) service resolves a SEND at
startup and after each system sleep to read its wall-clock offset.

---

## Source Layout

```
goldfish-rtc/
├── Cargo.toml
├── README.md
└── src/
    ├── lib.rs             # Register sequences of the clock and its alarm; host-tested
    └── main.rs            # Driver entry, IPC service loop, register page, sleep hooks
```

---

## Endpoint

devmgr delivers the record's resource list, decoded with
`driver_binding::resources::PlatformDelivery`: the `Mmio` resource covering one page at
`0x101000`, the `Interrupt` resource of its line (APLIC source 11), which the declaration takes as
optional, and in the end round the service-endpoint RECV and the driver's devmgr query cap, a
SEND badged with its device badge on the private endpoint of its devmgr spawn batch.

The driver reserves one page of VA via `reserve_pages` and maps the `Mmio`
cap into it via `std::os::seraph::mmio_map_funded`, which funds the AS's
page-table growth budget the map needs. It then reports
`devmgr_labels::DRIVER_READY` on the query cap, immediately before its
service loop, and exits when devmgr refuses it: devmgr serves the driver's
endpoint only after the report, and withdraws it when the driver dies.

The driver is kept through a system sleep
([docs/power-management.md](../../../docs/power-management.md#devices) § Devices): its declaration
says so, the end round also carries the RECV of its control endpoint, and each request passes the
gate of [`driver-power`](../power/README.md). It answers `SUSPEND` and `RESUME` as § System
Sleep says.

---

## IPC Interface

* **`rtc_labels::RTC_GET_EPOCH_TIME`** — no data word and no cap. The
  driver re-reads the device on every request. Caller's badge must carry
  `rtc_labels::READ_AUTHORITY` (devmgr stamps it on every SEND minted
  from `QUERY_DEVICE` on the `rtc` class). Reply label is a
  [`rtc_errors`](../../../shared/ipc/src/rtc_errors.rs) status code; on
  `SUCCESS`, `data[0]` is `u64` microseconds since the Unix epoch.

The driver's request gate ([docs/ipc-design.md](../../../docs/ipc-design.md) § Request Contract)
checks every request against `rtc_labels::TABLE` and answers any other request
`ipc::gate::REQUEST_REFUSED`. devmgr's client SENDs carry `GRANT`, so a refused request can carry
caps; the gate deletes them.

---

## System Sleep

The clock's alarm is what ends a sleep with a timed wake. The driver sets it with
[`driver_power::alarm`](../power/README.md):

* **At its start** it binds its interrupt line to a notification, which leaves the line masked.
  Without a line it logs `wake alarm: no interrupt line`, serves the clock, and sets no alarm.
* **`SUSPEND`** turns off the alarm and its interrupt, takes what the line delivered and
  acknowledges it, and only then sets the alarm, if the request carries a delay. From there to the
  `RESUME` it acknowledges nothing, so an alarm that passes before the machine sleeps leaves the
  line owing an acknowledgement.
* **The alarm** is the clock's time plus the delay, to the nanosecond. A time past what the clock
  counts to, a signed 64-bit count, sets none. The answer says whether it was set; whether its line
  can wake the machine is devmgr's to add, from the mark of the platform description table's entry
  ([docs/power-management.md](../../../docs/power-management.md#wake-sources) § Wake Sources).
* **`RESUME`** turns the alarm and its interrupt off, and logs whether the clock held the alarm's
  match and, only when it did, whether the line's notification was signalled
  (the alarm's item in [`driver_power`](../power/README.md)).

A line that cannot be acknowledged refuses the sleep. A sleep that asked for a timed wake and got
no alarm is refused by the one who asked, not by the driver.

---

## Hardware Notes

Register layout, offsets from the MMIO base:

| Offset | Register     | Purpose                                          |
|--------|--------------|--------------------------------------------------|
| `0x00` | `TIME_LOW`   | Read: low 32 bits of nanoseconds since epoch     |
| `0x04` | `TIME_HIGH`  | Read: high 32 bits, latched at the prior `TIME_LOW` read |
| `0x08` | `ALARM_LOW`  | Write: low 32 bits of the alarm's time; sets the alarm |
| `0x0C` | `ALARM_HIGH` | Write: high 32 bits, which the `ALARM_LOW` write takes |
| `0x10` | `IRQ_ENABLED` | Write: bit 0 lets a passed alarm raise the line     |
| `0x14` | `CLEAR_ALARM` | Write: turns the alarm off                          |
| `0x18` | `ALARM_STATUS` | Read: non-zero while an alarm is set and has not passed |
| `0x1C` | `CLEAR_INTERRUPT` | Write: clears the interrupt a passed alarm left |

Read order is `TIME_LOW` first, then `TIME_HIGH`. Reading
`TIME_LOW` snapshots the full 64-bit value into a latch from which
`TIME_HIGH` is then served, giving a consistent reading without a
read-twice loop.

The driver converts nanoseconds to microseconds by integer division
by 1000; sub-microsecond resolution is discarded.

---

## Platform Scope and Discovery

On seraph's RISC-V boot path (EDK2 + QEMU `virt`) the Goldfish RTC
is **not discoverable** at runtime:

- EDK2 consumes the DTB and does not re-publish it via a UEFI
  configuration table on the build seraph targets, so the bootloader
  finds no `EFI_DTB_TABLE_GUID` entry and `BootInfo.device_tree` is
  zero; neither the bootloader's DTB pass nor devmgr sees a DTB (see
  [Firmware Parsing](../../../core/boot/docs/firmware-parsing.md#architecture-dispatch)).
- EDK2 does not emit an ACPI entry for the Goldfish RTC (no
  standard `_HID`).

The device is therefore described by the `qemu-virt` platform description table
(`services/devmgr/platform/qemu-virt.platform`, [Driver
Binding](../../../docs/driver-binding.md#platform-description-tables)), which devmgr reads from the
root filesystem and uses when the XSDT's OEM table ID is `BXPC`, and the driver depends on the
bootloader seeding `(0x101000, 0x1000)` as a platform-default aperture, which its ACPI walker
appends whenever the RSDP and XSDT validate, MCFG present or absent (beside the PCI-ECAM default
that exists for the same firmware-discovery reason; see [ACPI
Parsing](../../../core/boot/docs/acpi.md#tables-consumed)). devmgr carves the record's `Mmio` from
that aperture.

Real RISC-V boards diverge from QEMU `virt`. Per-board RTC support
(I2C chips, vendor-specific MMIO RTCs, boards with no RTC at all)
requires DT parsing infrastructure and per-board drivers; tracked
as a follow-up. This driver covers the QEMU target seraph currently
ships.

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/device-management.md](../../../docs/device-management.md) | Driver binary sources; devmgr spawn and RTC query flow |
| [devmgr Responsibilities and Capabilities](../../devmgr/docs/responsibilities.md) | Per-driver capability carve and `QUERY_DEVICE` |
| [Firmware Parsing](../../../core/boot/docs/firmware-parsing.md) | Why no DTB reaches the RISC-V boot path |
| [ACPI Parsing](../../../core/boot/docs/acpi.md) | Platform-default aperture seeding for this device |
| [services/timed/README.md](../../timed/README.md) | The sole client of this driver |

---

## Summarized By

None
