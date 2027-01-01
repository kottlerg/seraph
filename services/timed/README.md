# timed

Userspace wall-clock service. RTC-source agnostic: resolves the
platform RTC via devmgr's
[`devmgr_labels::QUERY_DEVICE`](../../shared/ipc/src/devmgr_labels.rs) on the `rtc` class
at startup and after each system sleep, computes its offset against the kernel's monotonic
clock, and serves
[`timed_labels::GET_WALL_TIME`](../../shared/ipc/src/timed_labels.rs) from
`offset + kernel_elapsed_us()` on every request.

`std::time::SystemTime::now()` resolves through this service (via `SystemTime`'s PAL in
`runtime/ruststd`), by the capability `timed` a session's leader and every process its view service
installs hold by name (`process_abi::TIMED_NAME`), and through the service registry when no name
holds it, outside a session's tree. logd calls it at start and after each system sleep, through slot
6 of its `log_sink` round, and again while it answers that it has no wall clock, for the wall time
its sinks show ([logd sinks](../logd/docs/sinks.md) § Wall time).

---

## Source Layout

```
timed/
├── Cargo.toml
├── README.md
└── src/
    ├── lib.rs             # The offset a read of the RTC gives, and when it is read again;
    │                      #   host-tested
    └── main.rs            # Service entry, RTC resolve and read, event loop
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

No other caps are needed. The class SEND is used for each read of the clock, to resolve the class's
first live driver (`ipc::first_device_from`), which passes an ordinal devmgr answers
`WITHDRAWN`; the driver's SEND is deleted after the read. devmgr serves a restarted driver at the
class's next ordinal ([Driver Restart](../devmgr/docs/responsibilities.md#driver-restart)), so timed
finds the instance that serves, whether the driver was restarted before timed's start or since.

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
  at request time. `offset` holds until the machine sleeps (§ After a System Sleep); future NTP
  discipline will update it in place without any client-side change.

While devmgr has not answered the `QUERY_DEVICE` resolution, or the RTC's driver the read, timed
replies `timed_errors::WALL_CLOCK_UNAVAILABLE` to a `GET_WALL_TIME`; the first one after the clock
is read, however late, has the time. If the resolution or the read failed, timed logs the first such
failure since a read that succeeded, and gives that reply; a request that comes 10 s (`RETRY_US`) or
more after the failure has the clock read once more, for the requests after it.

---

## Startup Sequence

1. Pull the service endpoint and `rtc` class SEND via the
   spawner's bootstrap round, start the thread that takes steps 2 to 5 for each order to read the
   clock, and give it the first order.
2. `devmgr.QUERY_DEVICE` from ordinal 0, past each `WITHDRAWN` ordinal (`ipc::first_device_from`) →
   `READ_AUTHORITY`-badged SEND on the per-board RTC driver bound by devmgr. A query that finds no
   driver waits for devmgr's drivers-directory job, which reads each driver's image from the disk
   and so has no fixed length. The calls have no bound.
3. `rtc_driver.RTC_GET_EPOCH_TIME` → `rtc_us` (Unix-epoch us). The call has no bound: the driver is
   kept through a system sleep and holds its requests while the devices are down, for as long as
   that lasts ([docs/power-management.md](../../docs/power-management.md) § What a client sees). It
   ends with an error when devmgr withdraws the driver. A reply that is not one time and nothing
   else is a failed read, its capabilities deleted (`ipc::reply::take`).
4. Bracket the RTC read with two `system_info(ElapsedUs)` samples; `kernel_us` is their
   midpoint. A round trip of more than 1 s (`PROMPT_US`) says too little of when the clock was read,
   so the read is made again, three times (`READS`) at most, and the shortest counts. One the
   machine slept in never does.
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

## After a System Sleep

The kernel's monotonic clock stands while the machine sleeps, so an offset from before a sleep lacks
the time asleep ([docs/power-management.md](../../docs/power-management.md) § The Monotonic Clock).
Before each answer timed compares the uptime at which its clock was read, or the read failed, with
`system_info(WokeAtUs)`, the uptime of the last wake. When the machine has slept since, it has steps
2 to 5 of § Startup Sequence taken again, and the request waits for them at most `CLOCK_WAIT`, as
the requests behind it do. Past that bound they are answered `WALL_CLOCK_UNAVAILABLE` until the
clock is read. timed never answers with a time from an offset it knows to be void. Nobody tells
timed of a sleep. In a device phase that is aborted the machine did not sleep: the offset holds, and
a read the driver held is made again.

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/architecture.md](../../docs/architecture.md) | System-wide service inventory; timed's role |
| [docs/power-management.md](../../docs/power-management.md) | The monotonic clock across a sleep; what a kept driver's client sees |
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
