# timed

Userspace wall-clock service. RTC-source agnostic: resolves the
platform RTC via devmgr's
[`devmgr_labels::QUERY_DEVICE`](../../shared/ipc/src/devmgr_labels.rs) on the `rtc` class once
at startup, computes a fixed offset against the kernel's monotonic
clock, then serves
[`timed_labels::GET_WALL_TIME`](../../shared/ipc/src/timed_labels.rs) from
`offset + kernel_elapsed_us()` on every request.

`std::time::SystemTime::now()` resolves through this service (via `SystemTime`'s PAL in
`runtime/ruststd`), by the capability `timed` a session's leader and every process its view service
installs hold by name (`process_abi::TIMED_NAME`), and through the service registry when no name
holds it, outside a session's tree. logd calls it at start, through slot 6 of its `log_sink` round,
and again while it answers that it has no wall clock, for the wall time its sinks show ([logd
sinks](../logd/docs/sinks.md) § Wall time).

---

## Source Layout

```
timed/
├── Cargo.toml
├── README.md
└── src/
    ├── lib.rs             # The wall clock while the RTC is resolved and after; host-tested
    └── main.rs            # Service entry, RTC resolve, event loop
```

No `arch/` subdirectory — no hardware code. The same binary builds and
runs on every supported arch.

---

## Endpoint

Bootstrap caps from svcmgr (one round, `done=true`, carrying the two slots below with the
presence word of [service-definitions.md § `seed`](../svcmgr/docs/service-definitions.md#seed);
recipe `provides = timed`, `seed = devmgr.class.rtc`; its `argv = timed` names the process
for procmgr's `LIST_PROCESSES`):

| Slot      | Cap                                                          |
|-----------|--------------------------------------------------------------|
| `caps[0]` | Service-endpoint RECV (timed receives on this)               |
| `caps[1]` | `devmgr.class.rtc`: the `rtc` class SEND |

No other caps are needed; the class SEND is used once, to resolve the class's
first live driver (`ipc::first_device_from`), which passes an ordinal devmgr answers
`WITHDRAWN`. devmgr serves a restarted driver at the class's next ordinal
([Driver Restart](../devmgr/docs/responsibilities.md#driver-restart)), so a
timed started after an RTC driver restart finds the new instance there.

---

## IPC Interface

timed takes every request through the request gate against `timed_labels::TABLE`
([docs/ipc-design.md](../../docs/ipc-design.md) § Request Contract): one label, on a client badge
whatever its rights, with no data word and no cap. Any other request is refused `REQUEST_REFUSED`.

* **`timed_labels::GET_WALL_TIME`** — no payload. Reply label is a
  [`timed_errors`](../../shared/ipc/src/timed_errors.rs) status code; on
  `SUCCESS`, `data[0]` is `u64` microseconds since the Unix epoch.

  Resolution is microseconds. Computed as `offset + kernel_elapsed_us`
  where `kernel_elapsed_us` is the value of `SystemInfoType::ElapsedUs`
  at request time. `offset` is fixed at startup; future NTP discipline
  will update it in place without any client-side change.

While devmgr has not answered the `QUERY_DEVICE` resolution, timed replies
`timed_errors::WALL_CLOCK_UNAVAILABLE` to a `GET_WALL_TIME`; the first one after the clock is
resolved, however late, has the time. If the resolution or the read of the clock failed, or the read
ran out of its bound (§ Startup Sequence), timed logs it and gives that reply to every request until
its next start.

---

## Startup Sequence

1. Pull the service endpoint and `rtc` class SEND via the
   spawner's bootstrap round, and start the thread that takes steps 2 to 5.
2. `devmgr.QUERY_DEVICE` from ordinal 0, past each `WITHDRAWN` ordinal (`ipc::first_device_from`) →
   `READ_AUTHORITY`-badged SEND on the per-board RTC driver bound by devmgr. A query that finds no
   driver waits for devmgr's drivers-directory job, which reads each driver's image from the disk
   and so has no fixed length. The calls have no bound.
3. `rtc_driver.RTC_GET_EPOCH_TIME` → `rtc_us` (Unix-epoch us), within `RTC_READ_TIMEOUT_MS` (5 s).
   A reply that is not one time and nothing else is a failed read, its capabilities deleted
   (`ipc::reply::take`).
4. Bracket the RTC read with two `system_info(ElapsedUs)` samples; `kernel_us` is their
   midpoint.
5. `offset = rtc_us.wrapping_sub(kernel_us)`.
6. Meanwhile the main thread waits for the offset, at most `CLOCK_WAIT` (60 s), so a client that
   asks early in a healthy boot has the time and not a refusal. It then enters the service loop,
   whatever the thread gave: neither devmgr nor the RTC driver can keep timed from serving.

The offset uses wrapping arithmetic so the same `offset + elapsed`
formula serves every request without branching on whether `rtc_us`
exceeds `kernel_us`. `wrapping_add(wrapping_sub(x, y), y) == x`
holds for unsigned, so the reply value equals `rtc_us` at the
midpoint of the RTC read, plus exactly the elapsed
monotonic time since.

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/architecture.md](../../docs/architecture.md) | System-wide service inventory; timed's role |
| [docs/device-management.md](../../docs/device-management.md) | devmgr's `QUERY_DEVICE` broker and RTC driver binding |
| [Restart Protocol](../svcmgr/docs/restart-protocol.md) | timed's `restart = on_failure`, `critical = no` supervision |

---

## Summarized By

[Architecture Overview](../../docs/architecture.md),
[Device Management](../../docs/device-management.md),
[Process Lifecycle](../../docs/process-lifecycle.md),
[services/drivers/cmos/README.md](../drivers/cmos/README.md),
[services/drivers/goldfish-rtc/README.md](../drivers/goldfish-rtc/README.md),
[services/init/README.md](../init/README.md), [init Bootstrap Stages](../init/docs/bootstrap.md),
[Restart Protocol](../svcmgr/docs/restart-protocol.md)
