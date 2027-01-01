# cmos

x86-64 CMOS / MC146818-compatible RTC driver. Serves
[`rtc_labels::RTC_GET_EPOCH_TIME`](../../../shared/ipc/src/rtc_labels.rs).

Installed to `/system/services/drivers/cmos-rtc` on the rootfs. Bound by
devmgr on x86-64 platforms to the platform device record the ACPI namespace gives `PNP0B00`,
`PNP0B01` or `PNP0B02` as its `_HID` or a `_CID`
([Device Management](../../../docs/device-management.md#driver-binary-sources)),
and created by `procmgr_labels::CREATE_PROCESS` from the run procmgr read and verified
(`procmgr_labels::READ_VERIFIED`, driver role) for the file devmgr walks to from the
`LOOKUP | READ | READDIR` `/system/services/drivers/` subtree cap svcmgr delivers post-handover via
`devmgr_labels::SET_DRIVERS_DIR`. The driver carries a declaration in
the ELF note section `.note.seraph.driver` (each of those IDs as `_HID` and as `_CID`), which the
drivers-directory pass matches against that record.
[devmgr](../../devmgr/docs/responsibilities.md#responsibilities) owns
the driver's service endpoint and mints client SEND caps on
`devmgr_labels::QUERY_DEVICE` on the `rtc` class SEND, each badged with
`rtc_labels::READ_AUTHORITY`. The [`timed`](../../timed/README.md) service
resolves a SEND at startup and after each system sleep to read its wall-clock offset.

---

## Source Layout

```
cmos/
├── Cargo.toml
├── README.md
└── src/
    ├── lib.rs             # Register snapshot (bounded UIP wait), decode, epoch, alarm; host-tested
    └── main.rs            # Driver entry, IPC service loop, port I/O, sleep hooks
```

---

## Endpoint

devmgr delivers the record's resource list, decoded with
`driver_binding::resources::PlatformDelivery`: the `IoPort` resource covering the CMOS
index/data ports (the ACPI `_CRS` of `PNP0B00`, `0x70` for 8 ports on QEMU q35), the
`Interrupt` resource of its line when the `_CRS` names one (IRQ 8), and in the end
round the service-endpoint RECV and the driver's devmgr query cap, a SEND badged with its device
badge on the private endpoint of its devmgr spawn batch.

The CMOS RAM indices of three registers come from the FADT: `DAY_ALRM` and `MON_ALRM`, the alarm's
day of the month and month, and `CENTURY`. devmgr attaches the three bytes, each 0 for none, to the
record as device info (`ipc::device_info_kind::RTC_REGISTERS`), which the driver reads with
`QUERY_DEVICE_INFO` on the query cap.

* **`CENTURY`** is used from `0x0E` to `0x7F`: lower ones are the clock and status registers, and
  higher ones lie past the bank its ports reach. With none the driver takes the century 20.
* **`DAY_ALRM` and `MON_ALRM`** are written from `0x0D`, Status D, whose low six bits hold the
  alarm's day on PC chipsets, to `0x7F`, and only when no two of the three are equal. A month
  without a day means nothing and is ignored. When the FADT names one the driver may not write, or
  the answer cannot be read, the alarm may wait for a date nobody set, so the driver sets none.

The driver binds the `IoPort` cap to its main thread via
`syscall::ioport_bind` and uses `in`/`out` to drive the CMOS access
protocol. Once the ports are bound it reports `devmgr_labels::DRIVER_READY`
on the query cap, immediately before its service loop, and exits when
devmgr refuses it: devmgr serves the driver's endpoint only after the
report, and withdraws it when the driver dies.

The driver is kept through a system sleep
([docs/power-management.md](../../../docs/power-management.md#devices) § Devices): its declaration
says so, the end round also carries the RECV of its control endpoint, and each request passes the
gate of [`driver-power`](../power/README.md). It answers `SUSPEND` and `RESUME` as § System
Sleep says.

---

## IPC Interface

* **`rtc_labels::RTC_GET_EPOCH_TIME`** — no data word and no cap. The
  driver re-reads the CMOS hardware on every request (no caching). Caller's
  badge must carry `rtc_labels::READ_AUTHORITY`
  ([devmgr](../../devmgr/docs/responsibilities.md#responsibilities) stamps it
  on every SEND minted from `QUERY_DEVICE` on the `rtc` class). Reply label is a
  [`rtc_errors`](../../../shared/ipc/src/rtc_errors.rs) status code; on
  `SUCCESS`, `data[0]` is `u64` microseconds since the Unix epoch.

The driver's request gate ([docs/ipc-design.md](../../../docs/ipc-design.md) § Request Contract)
checks every request against `rtc_labels::TABLE` and answers any other request
`ipc::gate::REQUEST_REFUSED`. devmgr's client SENDs carry `GRANT`, so a refused request can carry
caps; the gate deletes them.

The driver does not maintain a wall-clock offset or compute drift;
that is `timed`'s responsibility.

---

## System Sleep

The clock's alarm is what ends a sleep with a timed wake. The driver sets it with
[`driver_power::alarm`](../power/README.md), on the control thread, which binds the ports to
itself when it starts:

* **At its start** it binds its interrupt line to a notification, which leaves the line masked. A
  record whose `_CRS` names no line, as some machines' do, gets a driver that logs
  `wake alarm: no interrupt line`, serves the clock, and sets no alarm.
* **`SUSPEND`** turns off the clock's three interrupts, clears those it holds by a read of
  Status C, takes what the line delivered and acknowledges it, and only then sets the alarm, if the
  request carries a delay. From there to the `RESUME` it acknowledges nothing, so an alarm that
  passes before the machine sleeps leaves the line owing an acknowledgement.
* **The alarm** is the time of day at the delay, rounded up to a second, and one second for the
  second under way: it passes up to 2 s late and never early. A clock with date registers (§
  Endpoint) gets the date the delay ends on too, so a date the firmware left there does not hold the
  alarm back. A delay reaches to 2 s short of a day, of 28 days with a day of the month, and of 365
  days with a month too, past which an earlier match could come first; a longer one sets no alarm,
  and neither does a clock that cannot be read. The answer says whether it was set; whether its line
  can wake the machine is devmgr's to add, from the record's mark
  ([docs/power-management.md](../../../docs/power-management.md#wake-sources) § Wake Sources).
* **`RESUME`** turns the alarm off, clears what the clock holds, and logs whether the clock held the
  alarm's match and, only when it did, whether the line's notification was signalled. Without a
  match either the alarm has not passed, or the clock was reset in the sleep the alarm ended, as
  QEMU resets a PC's (the alarm's item in [`driver_power`](../power/README.md)). The time needs
  nothing: the clock's battery keeps it.

A line that cannot be acknowledged refuses the sleep. A sleep that asked for a timed wake and got
no alarm is refused by the one who asked, not by the driver.

---

## Hardware Notes

CMOS is the legacy IBM-AT real-time clock at ISA I/O ports `0x70`
(index) and `0x71` (data). The driver waits for the
update-in-progress bit (Status A, register `0x0A`, bit 7) to clear,
reads seconds/minutes/hours/day/month/year, then re-reads and
compares to guard against an update tick mid-read. Every wait is
bounded: an attempt whose update-in-progress bit does not clear within
`UIP_POLL_LIMIT` polls fails, and when none of `MAX_ATTEMPTS` attempts
yields a consistent reading the driver replies `READ_FAILED` rather
than spinning on a stuck bit.

Status B (register `0x0B`) reports BCD vs binary mode (bit 2: 1 =
binary, 0 = BCD) and 12-hour vs 24-hour mode (bit 1: 1 = 24-hour);
the driver converts both representations to a canonical 24-hour
binary value.

The alarm registers (`0x01`, `0x03`, `0x05`) hold a second, minute and hour in the clock's own
mode. Status B enables the alarm's interrupt (bit 5), the periodic one (bit 6) and the update one
(bit 4); Status C (register `0x0C`) holds those that fired, and a read of it clears them and
releases the line.

Year is two-digit. When the FADT names a century register, the driver
reads the century from it and uses a value of 19 to 99, so the year does
not wrap at 2100. With no century register named, or one reading no such
value, the year is interpreted as `2000 + yy`, which holds through the year
2099; a two-digit year carries no more.

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/device-management.md](../../../docs/device-management.md) | Driver binary sources; devmgr spawn and RTC query flow |
| [devmgr Responsibilities and Capabilities](../../devmgr/docs/responsibilities.md) | Per-driver capability carve and `QUERY_DEVICE` |
| [services/timed/README.md](../../timed/README.md) | The sole client of this driver |

---

## Summarized By

None
