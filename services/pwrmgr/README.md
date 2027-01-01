# pwrmgr

Userspace power manager. Owns the platform's shutdown, reboot and system sleep.

---

## Source Layout

```
pwrmgr/
├── Cargo.toml
├── README.md
└── src/
    ├── main.rs       # Entry, bootstrap, the receivers' request dispatch, the core-death power-off
    ├── lib.rs        # Host-tested library: the modules below
    ├── guard.rs      # The allocation guard the core-death power-off runs under
    ├── core_death.rs # The core-death queue's entries: the member and the exit reason
    ├── power_off.rs  # The register the x86-64 core-death power-off writes, from QUERY_SLEEP
    ├── power_button.rs # The power-button thread: acpid's WAIT_EVENT, and what a press does
    ├── suspend.rs    # The order of a system sleep and its undoing; what a press means during one
    ├── system_sleep.rs # SUSPEND: the calls on devmgr, acpid and the kernel, and their bounds
    ├── events.rs     # The power-button thread's watch: each WAIT_EVENT answer, the pause
    ├── caps.rs       # svcmgr bootstrap: the service endpoint, five seeds, the core-death queue
    └── arch/
        ├── mod.rs         # Arch dispatch: `arch::current` (Actuator, resolve,
        │                  # shutdown, reboot, PowerOff,
        │                  # resolve_power_off, power_off_now, sleep_authority)
        ├── x86_64/mod.rs  # acpid's SLEEP(5) and RESET;
        │                  # PM1a_CNT or SLEEP_CONTROL_REG from acpid's QUERY_SLEEP
        │                  # and the S5 write
        └── riscv64/mod.rs # devmgr's SbiControl derivation; SBI SRST shutdown + cold reboot
```

---

## Responsibilities

pwrmgr owns the shutdown *interpretation*. devmgr is the hardware authority, and acpid
([services/acpid/README.md](../acpid/README.md)) holds the ACPI registers and runs the AML; pwrmgr
reads no table. The one hardware cap it holds of its own on x86-64 is for the death of a core
service (below) and for the kernel's sleep call (§ Suspend): a derivation of acpid's capability over
`PM1a_CNT`, or over `SLEEP_CONTROL_REG` on a hardware-reduced platform. Each architecture powers off
and reboots through one of its two seeds:

- **x86-64** — pwrmgr powers off with acpid's `SLEEP` of state S5 and reboots with acpid's `RESET`
  (the FADT's `RESET_REG`), through the `acpid.power` seed ([acpid § Power
  requests](../acpid/README.md#power-requests)). Without that seed pwrmgr logs `no acpid.power seed`
  at error level at startup and serves degraded; a harness boot still passes on its marker then, and
  only stays up until its timeout. It deletes the `devmgr.shutdown` seed at startup.
- **RISC-V** — `devmgr_labels::QUERY_SHUTDOWN_DEVICE` on the `devmgr.shutdown` seed serves a
  derivation of devmgr's `SbiControl` cap with the Reset and Suspend rights
  ([devmgr](../devmgr/docs/responsibilities.md#responsibilities)), which authorises forwarding
  `system_reset` through the kernel to M-mode firmware, and the kernel's sleep call (§ Suspend). A
  devmgr that does not answer within 30 s (`DEVMGR_CALL_TIMEOUT_MS`) leaves pwrmgr serving degraded.
  pwrmgr keeps the `acpid.power` seed for the power button (below).

pwrmgr takes each reply of acpid, devmgr and sessiond through the reply gate (`ipc::reply`): a reply
its protocol does not allow is malformed, and every capability it delivered is deleted, so none of
them fills pwrmgr's `CSpace`.

It exposes a small IPC surface (`shared/ipc/src/pwrmgr_labels.rs`):

- `SHUTDOWN` — power off the platform (ACPI S5 through acpid on x86-64, SBI SRST type 0
  on RISC-V). `data[0]`, which every request carries, is its flags: 0 for an orderly end, or
  `SHUTDOWN_AFTER_FAILURE` for a power-off that follows a failure, which svcmgr's graceful
  shutdown sets. Any other flag is refused with `pwrmgr_errors::INVALID_REQUEST`, never read as
  an orderly end. The flag needs no authority beyond `SHUTDOWN_AUTHORITY`: a caller that holds
  it can already end the system, and the flag only keeps more of the record.
- `REBOOT` — cold reboot the platform (the FADT's `RESET_REG` through acpid on x86-64, SBI SRST
  type 1 on RISC-V). `cargo xtask test shutdown --cause reboot` checks it on both
  ([docs/testing.md](../../docs/testing.md#reboot-shutdown-case) § Reboot).
- `SUSPEND` — put the machine to sleep and answer once it is awake with its devices back
  (§ Suspend).

Two receivers (`WORKERS`) serve the endpoint, since a `SUSPEND` keeps its receiver for as long as
the sleep lasts and a `SHUTDOWN` is served meanwhile. One end of the system runs at a time, whoever
asks: a second waits until the first has failed.

pwrmgr also acts on the power button, on both architectures by the same code
(`src/power_button.rs`). A thread of its own calls acpid's `WAIT_EVENT` through `acpid.power` with
no bound ([acpid § Events](../acpid/README.md#events)); on a press it logs
`power button: shutting down` and powers off as `SHUTDOWN` does, unless a sleep is under way
(§ Suspend). A `NO_DEVICE` reply (acpid has no
source that can report a press) ends the thread, logged, and pwrmgr goes on serving its labels;
QEMU's riscv64 `virt` machine, which has no power button, gives that reply. Without the
`acpid.power` seed, or an actuator, pwrmgr starts no thread. Whatever else ends a call (a press
whose power-off did not take effect, acpid dying while holding it, a later `WAIT_EVENT` taking its
place, or a reply that is malformed or names no event), the next one is made one second later
(`WAIT_EVENT_RETRY`), so no answer of acpid's makes the thread spin; acpid keeps an event that comes
in between, and a run of failed calls is logged once. After a press that a sleep dropped or that
ended one, the next call is made after 20 ms (`PRESS_RETRY`): a press is judged when it is
collected, so one made in the pause would else be judged once the sleep's window is over.
`cargo xtask test shutdown --cause power-button` checks the press
([docs/testing.md](../../docs/testing.md#power-button-shutdown-case) § Power button) on x86-64.

For `SHUTDOWN` and `REBOOT`, on the success path the platform powers off or resets and
no reply is delivered. A reply only arrives when the request is rejected (see
the request gate below), when pwrmgr cannot act on it (no actuator was
resolved at startup, so it serves degraded), when acpid refuses it or does not answer it within
30 s (`ACPID_CALL_TIMEOUT_MS`, so an acpid that is down or blocked fails the request instead of
holding pwrmgr and svcmgr's graceful shutdown), or when the platform
fails to act. Both failures reply `pwrmgr_errors::INVALID_REQUEST`, the latter
including a request the platform has not acted on one second (`RESET_GRACE`)
after its actuator returned. On x86-64 acpid answers a power-off only 10 s
after its writes ([acpid § Power requests](../acpid/README.md#power-requests)),
so a power-off the platform does not act on fails about 11 s after it was
issued, and a reboot about one second after.

Before logd's flush on `SHUTDOWN`, `REBOOT` and the power button, pwrmgr calls sessiond's
`END_SESSIONS` (`sessiond_labels::END_SESSIONS`, label 7, no data word, no cap) through its
`sessiond.shutdown` seed, a SEND on sessiond's shutdown endpoint, on which no operator's request can
be ahead of it, bounded by `sessiond_labels::SHUTDOWN_GRACE_CEILING_MS` (2000 ms), and goes on
whether or not sessiond answered. sessiond then refuses every `OPEN_SESSION` with `SHUTTING_DOWN`
(8), posts `TERMINATE_CODE` to each started leader, waits for the sessions to end up to their
profiles' shutdown grace, counted from the step's start and clamped to the ceiling less
`SHUTDOWN_DESTROY_MARGIN_MS` (500 ms), ends each session still running (it destroys the leader,
where procmgr destroys every process below it and posts its relay, and the session's view service),
logs `every session ended for shutdown (<n> ended)` and replies `SUCCESS` with `data[0]` the number
ended, within the ceiling for up to about 100 sessions left past their grace
([docs/session-supervision.md](../../docs/session-supervision.md#session-end) § Session end;
[docs/limits.md](../../docs/limits.md)). pwrmgr logs `sessions ended: <n>` on that reply when it
comes within the ceiling, before it waits on logd's flush, or `sessions not ended, ...` at warn
otherwise. When the power-off or reset then returns and the platform runs on, pwrmgr calls
`RESUME_SESSIONS` (label 8) under the same bound, so sessiond admits opens again (`sessions
resumed`, or `sessions not resumed, ...` at warn). An image without sessiond leaves the seed absent
and pwrmgr skips the step; the core-death power-off does not take it.

Before it acts on `SHUTDOWN`, `REBOOT` or the power button, pwrmgr waits on logd's flush barrier
(`log_labels::LOG_FLUSH`, with the `ORDERLY` flag in `data[0]` for an orderly end, through its
`logd.flush` seed; [logd IPC interface § Flush
barrier](../logd/docs/ipc-interface.md#flush-barrier)) until logd answers that the sinks holding the
log have written the lines it had taken, for at most 5 s (`log::LOG_CALL_TIMEOUT_MS`), so the lines
logged before the request, a harness's pass marker and crash reports among them, reach the serial
console before the platform stops. logd answers at once when no sink holds the log or the one that
does is stalled; without the seed, on a refusal, or with no answer, pwrmgr acts without the wait
(`ipc::log_flush::wait` holds the steps). A logd that ends within the wait is followed by its next
instance: the wait asks that one for a new flush of the same kind within the same 5 s, and the lines
the ended one held unwritten are lost with it. These three, `SHUTDOWN` without
`SHUTDOWN_AFTER_FAILURE`, are an orderly end: the flush carries `ORDERLY`, so logd also clears its
persistent store and the next boot shows none of this boot's lines, and the `SLEEP` or `RESET`
pwrmgr then calls on acpid carries `acpid_labels::END_ORDERLY` as its end. When the power-off or
reset returns and the platform runs on, pwrmgr flushes once more with `RESUME`, so logd reopens its
persistent store and a failure that follows is kept for the next boot. A `SHUTDOWN` with
`SHUTDOWN_AFTER_FAILURE` is not: its flush is a plain one, without `ORDERLY`, so logd keeps its
persistent store and the next boot shows the failure that led to it, and its `SLEEP` carries
`acpid_labels::END_ABRUPT`.

A `SHUTDOWN` that fails is answered `INVALID_REQUEST` or not at all when the platform stops. Its
steps before that answer are each bounded, 45 s together on x86-64 and 15 s on RISC-V, and a
compile-time check in `src/main.rs` holds the sum to half of
`pwrmgr_labels::SHUTDOWN_ANSWER_TIMEOUT_MS` (90 s), which svcmgr waits for the answer.

pwrmgr takes every request through the request gate against `pwrmgr_labels::TABLE`
([docs/ipc-design.md](../../docs/ipc-design.md) § Request Contract): `SHUTDOWN` and `REBOOT` need
`pwrmgr_labels::SHUTDOWN_AUTHORITY` (right 0 of the client kind) and `SUSPEND` needs
`pwrmgr_labels::SUSPEND_AUTHORITY` (right 1), neither right admitting the other's labels. `SHUTDOWN`
and `SUSPEND` carry one word and `REBOOT` none, and none carries a cap. Any other request is refused
`REQUEST_REFUSED`.

pwrmgr owns the death of the core set, svcmgr, memmgr and procmgr
([docs/supervision.md](../../docs/supervision.md#core-set-and-system-death) § Core Set and System
Death). Its main thread serves no request; it waits on one wait set over the notification a failed
wake signals (§ Suspend) and the receive-only derivation of the core-death queue that svcmgr serves
it (Cap flow below), on which svcmgr has bound the death observers of all three
([docs/supervision.md](../../docs/supervision.md#observing-the-core-set) § Observing the Core Set).
An entry on the queue is a core death, and pwrmgr powers the platform off at once, by a path that
needs none of the dead member's pages and no service but a bounded wait on logd:

- svcmgr creates pwrmgr pinned (`CREATE_PINNED`), so none of its pages is demand-paged on memmgr
  or evicted by it.
- At startup pwrmgr resolves its immediate power-off: on RISC-V the same `SbiControl` derivation
  its `SHUTDOWN` uses; on x86-64 acpid's `QUERY_SLEEP` of S5
  ([acpid § Power requests](../acpid/README.md#power-requests)): a derivation of acpid's
  capability over the register its `SLEEP` writes, and the S5 `SLP_TYPa`. The register is
  `PM1a_CNT`, whose port block pwrmgr binds to its main thread, or, on a hardware-reduced
  platform, `SLEEP_CONTROL_REG`, whose port pwrmgr binds or whose page it maps into its own
  address space, the map's page tables funded then (`pwrmgr::power_off` reads the answer). With
  the queue observed, the power-off held and no pager advertised, it logs
  `core-death power-off armed`; otherwise it logs why the power-off is not armed at error level.
  It logs either line once every thread of its own is started, since a thread's start waits on
  memmgr and procmgr with no bound; from the armed line on, nothing stands between the main thread
  and its wait.
  Without a sleep register or a usable `\_S5_`, it is not armed.
- On an entry pwrmgr arms its allocation guard against its main thread, drains the queue, and
  powers off: SBI SRST on RISC-V; on x86-64 it reads `PM1a_CNT` and writes the S5 sleep type to
  it, then with `SLP_EN`, as acpid's `SLEEP` does, or writes the one byte that enters S5 to
  `SLEEP_CONTROL_REG`, a port write or a store to the page mapped at its start, but without the
  `\_PTS(5)`, the event quiescing and the clearing of `WAK_STS` acpid runs first. Before the
  power-off it waits on logd's flush barrier, a plain flush, not `ORDERLY`, so logd keeps its
  persistent store for the next boot to show, for at most logd's stall bound of 1 s
  (`SINK_STALL_MS`), the one service the path calls; a failure or no answer only ends that wait.
  Nothing on the path allocates, frees or logs; an allocation there fails, which ends pwrmgr without
  a power-off.
- Only when the platform keeps running, or no immediate power-off is held, does pwrmgr drain what
  was posted since, log `<member> died` at emergency level, then each entry of the dead member as
  the end it is, `end=main-thread exit_reason=<reason>` or `end=address-space exit_reason=<reason>`,
  and power off as `SHUTDOWN` does, its flush a plain one, not `ORDERLY`. An entry states only what
  the kernel posted: the two ends can carry different reasons, a main thread's
  `sys_thread_exit` ending no address space, and nothing gives a core member one exit reason
  ([docs/process-lifecycle.md](../../docs/process-lifecycle.md#exit-reason) § Exit reason). A
  power-off that does not take effect, or the absence of an actuator, is logged, and pwrmgr serves
  on.

Without the queue, or when the wait set cannot be made, pwrmgr logs that a core death is unobserved.
With nothing left to wait for, the main thread is a third receiver. `cargo xtask test shutdown
--cause svcmgr,memmgr,procmgr` kills svcmgr, memmgr and procmgr, the last two once pwrmgr has logged
that its power-off is armed, and checks the power-off
([docs/testing.md](../../docs/testing.md#core-death-shutdown-case) § Core death).

### Suspend

`SUSPEND` puts the machine to sleep, ACPI S3 on x86-64 and SBI System Suspend on RISC-V, by the same
code on both. [docs/power-management.md](../../docs/power-management.md) is authoritative for the
order of a sleep and for what each party does in it; this section states pwrmgr's part.

`data[0]` is the time to a timed wake in milliseconds, 0 for none. pwrmgr (`src/suspend.rs` the
order, `src/system_sleep.rs` the calls):

1. waits on logd's flush barrier, a plain flush, since the console goes down next;
2. takes devmgr's `SLEEP_STEP` through its `devmgr.sleep` seed until devmgr reports the last, which
   returns the wake sources the drivers set. With a delay, a sleep whose clock set no alarm is
   refused;
3. has acpid prepare the hardware (`SLEEP_PREPARE` through `acpid.power`), which answers the events
   it armed and the operand of the kernel's call. Without a delay, a sleep for which neither the
   button nor a device event was armed is refused; with one, a sleep whose alarm acpid cannot let
   wake the machine is (`ALARM_NOT_ARMED`);
4. makes the kernel's call, `SYS_SYSTEM_SLEEP`, with its own authority: the `SbiControl` derivation
   on RISC-V, and on x86-64 the capability over the register its core-death power-off writes. It
   makes it only within 45 s (`ENTRY_BOUND_MS`) of devmgr's last answer, since devmgr takes a phase
   nobody continues for 60 s for abandoned and brings the devices back;
5. tells acpid the call is over (`SLEEP_LEFT`), takes devmgr's `WAKE_STEP` until the last, and tells
   acpid that the devices are back (`SLEEP_DONE`).

An attempt that fails before the sleep is undone from where it stood, with `ABORT_STEP` in place of
`WAKE_STEP`. The reply tells how it ended (`pwrmgr_errors`):

| Status | Meaning |
|---|---|
| `SUCCESS` | The machine slept and woke, and its devices are back |
| `BUSY` | Another `SUSPEND` is under way, the system is ending, or acpid has not answered pwrmgr since its start |
| `NO_WAKE_SOURCE` | Nothing would have ended the sleep |
| `INTERRUPTED` | A press, another event, a `SHUTDOWN` or a `REBOOT` came before the sleep |
| `DEVICES_REFUSED` | A driver or devmgr refused a step before the sleep |
| `NOT_SUPPORTED` | The platform has no sleep, or pwrmgr lacks a seed or the kernel's authority |
| `FAILED` | acpid or the kernel failed, or the root disk's driver was lost after the wake, upon which svcmgr shuts the system down |

**A press during a sleep** (`Presses`). Before the kernel's call a press ends the attempt, and the
machine stays up. From the call until one second (`PRESS_WINDOW`) after acpid has let the events go,
a press is the one that woke the machine or came while the devices were down, and is dropped. A
`SHUTDOWN` or a `REBOOT` ends an attempt that has not reached the call too, and goes on.

**Devices that do not come back.** devmgr alone can bring them back. When it refuses a step after
the wake or of an abort, or does not answer one within 180 s (`STEP_BOUND_MS`), pwrmgr powers the
machine off: its main thread, to which the port is bound on x86-64, makes the core-death power-off,
without a flush, since the disk and the console can be down. When the machine still runs a second
later pwrmgr takes the ordinary shutdown, its end abrupt. A lost root disk is svcmgr's to act on
([docs/power-management.md](../../docs/power-management.md) § Failure after the wake).

**A pwrmgr that starts again.** Its first call on acpid is `SLEEP_DONE`, by which acpid lets go of
what it held for a sleep the last instance did not finish; `SUSPEND` is answered `BUSY` until acpid
has answered. devmgr ends the last instance's phase itself.

svctest's `system_sleep` phase sleeps the machine through this path on both architectures, its
`system_sleep_abort` phase has the kernel refuse the sleep, and `cargo xtask test shutdown --cause
power-button,wake-devmgr` checks the presses and the power-off
([docs/testing.md](../../docs/testing.md#system-sleep-svctest-cells) § System sleep,
[§ Refused sleep](../../docs/testing.md#refused-sleep-svctest-cells),
[§ Power button](../../docs/testing.md#power-button-shutdown-case) and
[§ Failed wake](../../docs/testing.md#failed-wake-shutdown-case)).

---

## Cap flow

1. svcmgr launches pwrmgr post-handover from its `pwrmgr.svc` recipe. The `provides =
   pwrmgr.shutdown:client+shutdown pwrmgr.suspend:client+suspend` directive makes svcmgr create
   pwrmgr's service endpoint, serve its RECV as bootstrap `cap[0]`, and publish the
   `SHUTDOWN_AUTHORITY`-carrying SEND `pwrmgr.shutdown` and the `SUSPEND_AUTHORITY`-carrying SEND
   `pwrmgr.suspend` into the discovery registry. An svctest image and a test image stage pwrmgr's
   test recipe, whose `provides` adds `pwrmgr.deny:client` and
   `pwrmgr.shutdown.test:client+shutdown:grant`, so svcmgr also publishes `pwrmgr.deny`, a no-right
   twin, and the seed-only `pwrmgr.shutdown.test`. The endpoint persists across restarts. Both
   behaviours are specified in [`provides`](../svcmgr/docs/service-definitions.md#provides).
2. `seed = devmgr.shutdown acpid.power logd.flush sessiond.shutdown devmgr.sleep` delivers, per
   [`seed`](../svcmgr/docs/service-definitions.md#seed), a
   `REGISTRY_QUERY_AUTHORITY | SHUTDOWN_DEVICE_AUTHORITY`-badged SEND on devmgr's registry as
   bootstrap `cap[1]`, and the `POWER_AUTHORITY`-badged SEND on acpid's endpoint as `cap[2]`, and
   the `LOG_FLUSH_AUTHORITY`-badged SEND on logd's master log endpoint as `cap[3]`, the flush
   barrier pwrmgr waits on before a sleep and before every power-off and reset but the one after a
   sleep whose devices did not come back (§ Suspend), and the SEND on sessiond's shutdown
   endpoint carrying `sessiond_labels::SHUTDOWN_AUTHORITY` (right 1) as `cap[4]`, for `END_SESSIONS`
   and `RESUME_SESSIONS`, which no other recipe of the default image seeds, and the
   `SLEEP_AUTHORITY`-badged SEND on devmgr's registry as `cap[5]`, for the steps of a sleep's device
   phase, which svctest's recipes alone seed besides; pwrmgr is the only recipe seeding the first
   two. RISC-V powers off and reboots through the first and x86-64 through
   the second, and both watch the power button through the second (see Responsibilities). svcmgr
   publishes `acpid.power` once acpid has launched, and launches acpid before pwrmgr because pwrmgr
   seeds it ([Reconciliation](../svcmgr/docs/service-definitions.md#reconciliation)).
3. Consumers permitted to power the platform off seed `pwrmgr.shutdown`
   (e.g. svctest); the badge rides through the registry lookup unchanged,
   and the name is seed-only, so `QUERY_ENDPOINT` does not hand it out
   ([`provides`](../svcmgr/docs/service-definitions.md#provides)). svcmgr's
   own critical-service-death escalation derives an equally badged SEND from
   pwrmgr's endpoint, because `pwrmgr.svc` declares
   `shutdown_actuator = pwrmgr.shutdown`
   ([`shutdown_actuator`](../svcmgr/docs/service-definitions.md#shutdown_actuator)). svctest
   also resolves the public `pwrmgr.deny`, the negative-test twin its test recipe publishes, to
   assert the gate refuses a cap without the right, and seeds `pwrmgr.shutdown.test`, which carries
   the right and `GRANT`, to assert it refuses a request of the wrong shape
   ([`provides`](../svcmgr/docs/service-definitions.md#provides);
   [svctest Capabilities](../svctest/README.md#capabilities)).
4. svcmgr creates pwrmgr, the recognised shutdown actuator, pinned, and serves
   it a RECV-only derivation of the core-death queue, which the death
   observers of svcmgr's, memmgr's and procmgr's main threads and address
   spaces post to, as bootstrap `cap[6]`, on its first launch and on every
   restart
   ([`shutdown_actuator`](../svcmgr/docs/service-definitions.md#shutdown_actuator)).
   The queue is svcmgr's, so its death observers outlive every pwrmgr
   instance, and the derivation keeps the queue alive past svcmgr's death.
   On x86-64 pwrmgr's `QUERY_SLEEP` call through `acpid.power` returns a
   derivation of acpid's `IoPort` over `PM1a_CNT`, or of its capability
   over `SLEEP_CONTROL_REG` on a hardware-reduced platform, an object of its
   own that outlives acpid's restarts.
5. svctest, at the end of `main()` after `ALL TESTS PASSED`, or from its
   failure hooks after `SOME TESTS FAILED`, sends
   `pwrmgr_labels::SHUTDOWN` through the authorised cap, per
   [Cross-harness conventions](../../docs/testing.md#cross-harness-conventions)
   and [svctest Run Sequence](../svctest/README.md#run-sequence).
   pwrmgr executes the platform shutdown sequence. QEMU exits cleanly,
   ending the staged `cargo xtask run` without a wall-clock wait.

---

## Restart semantics

pwrmgr is a `restart = on_failure` svcmgr service. Because it holds no
unique source caps, a crashed pwrmgr is recoverable: svcmgr re-creates it
from `/system/services/pwrmgr` and re-serves a fresh RECV on the persistent
service endpoint, so a `pwrmgr.shutdown` cap cached against the published
name survives the restart (see
[Supervision hierarchy](../svcmgr/docs/restart-protocol.md#supervision-hierarchy)).
The restarted instance is seeded again: `acpid.power` resolves to the same endpoint, which
outlives acpid's restarts too, and on RISC-V `QUERY_SHUTDOWN_DEVICE` re-derives the
`SbiControl` derivation on every call from the cap devmgr holds, so nothing is consumed
([devmgr](../devmgr/docs/responsibilities.md#responsibilities)).

Its recipe sets `reserve = yes`, as a shutdown actuator's must, so pwrmgr's budget node is a node of
memmgr's system reserve: a wake from a system sleep runs through pwrmgr, and while the disks are
held no page can leave memory for swap to make room for it
([`reserve`](../svcmgr/docs/service-definitions.md#reserve)). With the whole reserve spent, the
create of pwrmgr's next instance is refused, and svcmgr leaves pwrmgr down.

`critical = no`: a permanently-dead pwrmgr (restart budget exhausted, or its create refused memory)
cannot power the platform off, so the graceful-shutdown-via-`pwrmgr.shutdown`
escalation would be circular. The honest terminal state is logged and the
system continues degraded
([`critical`](../svcmgr/docs/service-definitions.md#critical)), matching
`timed`
([Supervision hierarchy](../svcmgr/docs/restart-protocol.md#supervision-hierarchy)).

---

## Future scope

Out of scope for v0.1.0; deferred until concrete consumers exist:

- **Hibernate** (ACPI S4): RAM-image persistence.
- **Runtime power management** — per-device D-states, CPU C-states / idle
  governors, frequency scaling.
- **Battery and thermal monitoring** — ACPI `_BST` / `_TZ`, RISC-V
  platform sensors.
- **Operator UX** — `shutdown` / `reboot` CLI wrappers calling pwrmgr.
- **Cmdline-driven test-vs-shell mode** — naked `cargo xtask run` could
  drop into an interactive userspace shell instead of running
  tests-then-shutdown.

No code paths or labels are reserved for these. Each lands when its
acceptance criteria are written.

---

## Relationship to ktest

`core/ktest/src/arch/x86_64/acpi_shutdown.rs` and
`core/ktest/src/arch/riscv64/sbi_shutdown.rs`
hold ktest's own shutdown: the S5 write from the FADT and the `\_S5_` package on x86-64, which
pwrmgr leaves to acpid but for the write of its core-death power-off, whose port block and sleep
type acpid hands it, and the SBI call on RISC-V, which pwrmgr also makes. They are kept
deliberately separate so the kernel-validation harness, which runs no service, does not depend
on any userspace-service crate. The ktest copies are a frozen, single-purpose `shutdown(info)`.
There is no shared crate and no cross-reference between the two trees.

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/architecture.md](../../docs/architecture.md) | System-wide service inventory; pwrmgr's role |
| [docs/power-management.md](../../docs/power-management.md) | The system sleep: its order, each party's part, the wake sources and the failures |
| [docs/supervision.md](../../docs/supervision.md) | Supervision hierarchy; pwrmgr as the observer of the core set |
| [docs/testing.md](../../docs/testing.md) | Cross-harness completion convention; harnesses request pwrmgr shutdown when they finish; the boots that check a press and a failed wake |
| [shared/ipc/src/pwrmgr_labels.rs](../../shared/ipc/src/pwrmgr_labels.rs) | Authoritative IPC label definitions (`pwrmgr_labels`) |
| [shared/ipc/src/pwrmgr_errors.rs](../../shared/ipc/src/pwrmgr_errors.rs) | Authoritative IPC error definitions (`pwrmgr_errors`) |
| [shared/ipc/src/devmgr_labels.rs](../../shared/ipc/src/devmgr_labels.rs) | The `devmgr_labels` pwrmgr calls |
| [services/acpid/README.md](../acpid/README.md) | Evaluates the firmware's AML; serves the power-button request pwrmgr calls and its part of a system sleep, and on x86-64 its sleep, sleep-register and reset requests |
| [services/devmgr/README.md](../devmgr/README.md) | Hardware authority; the `QUERY_SHUTDOWN_DEVICE` broker pwrmgr acquires its RISC-V cap through, and the device phase of a sleep |
| [services/svcmgr/README.md](../svcmgr/README.md) | Launcher + supervisor; the provider path that publishes `pwrmgr.shutdown`, `pwrmgr.suspend` and `pwrmgr.deny` |
| [services/svctest/README.md](../svctest/README.md) | Services-tier harness; seeds `pwrmgr.shutdown`, resolves the public `pwrmgr.deny` through `QUERY_ENDPOINT`, asserts the deny path, sleeps the machine through `pwrmgr.suspend`, and requests the terminal shutdown |

---

## Summarized By

[Architecture Overview](../../docs/architecture.md),
[init Bootstrap Stages](../init/docs/bootstrap.md),
[Restart Protocol](../svcmgr/docs/restart-protocol.md),
[`.svc` Service Definitions](../svcmgr/docs/service-definitions.md),
[services/svctest/README.md](../svctest/README.md)
