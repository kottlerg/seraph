# init Bootstrap Stages

Authoritative enumeration of the work init performs between kernel
handoff (`_start`) and `sys_thread_exit`, organised into three
stages: **Raw bootstrap**, **Root acquisition**, **Handover**. The
names used in source `log()` strings — `"phase 1 bootstrap complete"`,
`"phase 2 bootstrap complete"`, `"phase 3: ..."` — are the searchable
equivalents and remain stable.

---

## Stages

### Raw bootstrap

Init reaches `run()` (`../src/main.rs`) with the kernel-supplied
`InitInfo` populated and the initial CSpace seeded (see
[Capability flow](#capability-flow)). It performs the work required to
stand memmgr and procmgr up via raw syscalls, then delegates further
process creation to procmgr IPC.

- Version-check `InitInfo` against `INIT_PROTOCOL_VERSION` and exit
  on mismatch (`INIT_PROTOCOL_VERSION` check in `run()`, `../src/main.rs`).
- Build the `MemoryAlloc` bump allocator over the kernel-provided
  memory pool (`MemoryAlloc::new`, `../src/main.rs`).
- Carve init's bootstrap arena (`bootstrap::BootArena::carve_reserve`,
  `../src/main.rs`): one contiguous Memory cap whose front reserve
  absorbs init's own `CSpace` fund and its endpoint and init-logd thread
  retypes, and whose backing is offset-mapped as init's IPC buffer, the
  init-logd stack, and the init-logd IPC buffer. `finalize_memmgr`
  forwards it to memmgr as an in-use run.
- Fund init's own `CSpace` from the arena's front in one
  `SYS_POOL_DONATE` (`bootstrap::fund_own_cspace`, `../src/bootstrap.rs`).
  The donation, `bootstrap::init_cspace_fund_pages`, is sized from this
  boot's `InitInfo`: an arena page per `syscall_abi::CSPACE_BODIES_PER_PAGE`
  of the bodies init's `CSpace` backs from here on (the split tails of its
  later `MemoryAlloc` carves, the baseline `SchedControl` band, and the
  `Interrupt`, `IoPort`, and per-aperture `Mmio` derivations it serves
  devmgr), the port-binding tables of init's two threads where an `IoPort`
  cap exists (`syscall_abi::IOPORT_BINDING_TABLE_PAGES` each), and a page
  for a directory page. The kernel seeds only the arena page of the carve's
  own split ([core/kernel/docs/initialization.md](../../../core/kernel/docs/initialization.md)
  § Phase 7). The fund's pages stay accounted with the arena, parked in
  memmgr's pool after init's reap returns them.
- Initialise the per-arch serial path used for FATAL pre-IPC errors
  (`arch::current::serial_init`, `../src/main.rs`); a failure of the
  Thread retype size query the arena's reserve needs, or of the carve or
  the fund, is reported FATAL once it is up. Serial writes before it, and
  on x86-64 every write once init-logd could not bind COM1's ports, are
  dropped, as a port access without the thread's binding faults.
- Map the arena-backed IPC buffer page at `init_protocol::INIT_IPC_BUFFER_VA`,
  the address the kernel created init's thread with (`../src/main.rs`).
- Mint endpoint objects: init's bootstrap endpoint, procmgr's
  service endpoint, memmgr's service endpoint, svcmgr's service
  endpoint (`syscall::cap_create_endpoint`, `../src/main.rs`; minted here so procmgr can receive
  an un-badged SEND on it during procmgr's bootstrap), the master log endpoint and init-logd's
  handover endpoint, on which real-logd alone calls it, and the wait set init-logd waits on both
  through (`logging::create_endpoints`). A failure to create any of them is reported FATAL and ends
  the boot, the wait set's included: init-logd has one thread, which without the set could serve
  either the senders or the handover, never both, so there is no lesser service to fall back to.
- Spawn the init-logd thread — a second thread of the init process
  that drains the master log endpoint and writes lines to the serial
  UART directly (`logging::spawn_log_thread`, `../src/main.rs`, with the receive loop in
  `../src/logging.rs`). Before this point init's main thread writes
  its own `log()` lines to the UART itself, in the shape init-logd
  gives them (`[<t>] LEVEL  [init] <text>`, `logging::serial_line`);
  after it they ride IPC through init-logd to the serial UART. init-logd outlives
  init's main thread: it covers the console across the init→svcmgr
  handover and svcmgr's reconcile, until the svcmgr-launched
  real-logd pulls its captured history via `HANDOVER_PULL` and
  init-logd self-terminates (see [Handover](#handover) and the
  [logd handover protocol](../../logd/docs/handover-protocol.md)). That history is bounded, and a
  full one drops the oldest lines of the sender holding the most of it, so no sender's volume costs
  another its boot lines (§ `LINE` there states the rule). init-logd is also the kernel
  log's first reader: it uses init's root `KernelLog` cap, creates a notification from init's
  arena, the
  third member of its wait set, writes each kernel record to
  the UART as a `[kernel]` line between the senders' lines, keeps it in its history under
  `LOG_BADGE_KERNEL`, and stops reading at real-logd's first `HANDOVER_PULL`
  ([console-model.md](../../../docs/console-model.md) item 3). It writes every line it receives,
  whatever its level: it reads no recipe, so the sender's level ([Log levels](#log-levels)) alone
  filters what reaches the UART before the handover, and logd's serial level applies from the
  handover on ([logd sinks](../../logd/docs/sinks.md) § Settings).
- Read the log-level configuration from the `/system/config/init/log-levels.conf` boot module
  (`log_levels::read`, `../src/log_levels.rs`; see [Log levels](#log-levels)), taking its body
  through `init_log_levels::parse_module` (`objsig::split`, parse-only); a module whose trailer
  does not parse is logged and sets no level.
- Bootstrap memmgr via raw `cap_create_aspace` / `cap_create_cspace`
  / `cap_create_thread`, ELF-load it from the `memmgr` bundle
  entry, prepare its `ProcessInfo` page, and configure its main
  thread but defer `thread_start`
  (`bootstrap::bootstrap_memmgr` in `../src/bootstrap.rs`,
  called from `run()` in `../src/main.rs`).
- Bootstrap procmgr the same way; procmgr's `ProcessInfo` receives
  the memmgr SEND cap so its std heap reaches memmgr on the first
  allocation, and, when the configuration sets procmgr's level, an env
  of its `SERAPH_LOG` entry in the argv/env region
  (`bootstrap::bootstrap_procmgr` in
  `../src/bootstrap.rs`, called from `run()` in `../src/main.rs`).
- Allocate the page the create requests of devmgr, vfsd, and svcmgr
  carry their argv and env in: each service's name as its argv, and its
  `SERAPH_LOG` entry when the configuration sets its level
  (`log_levels::SpawnEnv::new`, `../src/log_levels.rs`). Without the
  page, logged, the three are created unnamed and log at info.
- Move the remaining RAM Memory caps into memmgr's CSpace via
  `finalize_memmgr`, up to the forwarding stop, which ends the forwarded
  prefix at the first cap that has no `InitInfo` descriptor, that comes
  once memmgr's `CSpace` headroom is already below its limit, or whose
  move is refused. The descriptor-bearing caps from the
  stop on reach memmgr's pool through the reap donation
  ([Handover](#handover)) instead; a cap with no descriptor is not
  donated (the kernel halts the boot rather than truncate the
  descriptors, so that stop does not arise). Serve a single bootstrap-IPC
  round carrying the pool's memory-cap range + a read-only phys-table cap
  (so memmgr can ingest its pool) (`finalize_memmgr`, served via
  `ipc::bootstrap::serve_round_watched`, as is every round init serves (see
  [A death during the bootstrap](#a-death-during-the-bootstrap)); `../src/main.rs`).
  Init retains every boot-module Memory cap (its self-loaded
  memmgr/procmgr ELFs plus the devmgr/vfsd/driver modules) as sole
  owner; those donate to memmgr's pool on the reap-handoff route, not
  here (`../src/main.rs`).
- Start procmgr's thread and serve procmgr's bootstrap IPC, handing
  it the log endpoint SEND and svcmgr's service endpoint SEND and, when init holds the
  `trust-store` boot module, a map-only (`RIGHTS_MEM_MAP`) derivation of its cap as `caps[3]` with
  the store's length in bytes as `data[0]`. procmgr maps it read-only, copies the store, unmaps
  and deletes the cap, parses it once (logging the anchor count and security floor) and keeps it
  for its life; a store absent or unparseable makes procmgr exit at startup, so it creates no
  process (`bootstrap::start_procmgr`, `../src/main.rs`).
- Request procmgr to create devmgr via boot-module
  `CREATE_PROCESS` (phys-class, `CREATE_PHYS_ACCESS`, so its grants keep the
  Memory `Phys` right) and serve devmgr's multi-round bootstrap
  (hardware caps: MMIO apertures, Interrupt range, ACPI Memory caps,
  DTB Memory cap on riscv64, cap-less `RAM_EXTENT` rounds naming the
  extent of every Memory cap init holds but the firmware tables', which
  devmgr checks firmware-reserved regions against, and a `FRAMEBUFFER_INFO` round carrying
  the bootloader-discovered `boot_protocol::FramebufferInfo` so devmgr
  can spawn the userspace framebuffer driver)
  (`run()` in `../src/main.rs` + `service::create_devmgr_with_caps` in
  `../src/service.rs`).
- Request procmgr to create vfsd the same way and serve its
  bootstrap (`run()` in `../src/main.rs` +
  `service::create_vfsd_with_caps` in `../src/service.rs`).
- Closing marker: `"phase 1 bootstrap complete"`
  (`../src/main.rs`).

### Root acquisition

vfsd self-mounts the root partition at `/` on its own startup, then
mounts the ESP at `/esp` and the data partition at `/data/owners` (both
best-effort), identifying the root partition by GPT type-GUID on the
boot disk (`boot_protocol::role_guids::SERAPH_ROOT_<arch>`; see
[Storage](../../../docs/storage.md)). Init issues no `MOUNT`; its only
contribution is the seed-cap pull, which doubles as init's
wait-for-root barrier.

- Pull the seed system-root cap via `GET_SYSTEM_ROOT_CAP`
  (`mount::request_system_root`; protocol in the
  [vfsd service interface](../../vfsd/docs/vfs-ipc-interface.md)).
  vfsd self-mounts root before any service thread serves its endpoint,
  so the call blocks until the root filesystem is up. vfsd replies
  `NO_MOUNT` only when the self-mount failed; init treats the resulting
  zero cap as FATAL. The success reply is a badged SEND on vfsd's
  namespace endpoint at the synthetic root with full namespace rights
  — every later child receives a `cap_copy` of it via
  `procmgr_labels::CONFIGURE_NAMESPACE`, and init derives the
  `rootfs.root` SEND from it for svcmgr's endowment, which svcmgr
  publishes as-is.
- real-logd is a svcmgr-launched service, not an init responsibility.
  init-logd continues to serve the master log endpoint and write
  serial directly; svcmgr brings up real-logd post-handover from the
  reserved log-sink sources init endows in the Handover stage (the
  `LOGD_SOURCES` round below), and real-logd then pulls init-logd's
  captured state via `HANDOVER_PULL`. See
  [`../../logd/docs/handover-protocol.md`](../../logd/docs/handover-protocol.md).
- Closing marker: `"phase 2 bootstrap complete"`
  (`../src/main.rs`).

### Handover

`service::phase3_svcmgr_handover` (in `../src/service.rs`, called
from `../src/main.rs`) loads svcmgr, serves it the handover endowment,
moves init's kernel-object caps to procmgr (the first
`REGISTER_INIT_TEARDOWN` round, which binds procmgr's death observers),
signals `HANDOVER_COMPLETE`, streams init's reclaimable Memory caps to
procmgr in later `REGISTER_INIT_TEARDOWN` rounds, sends
`INIT_TEARDOWN_DONE`, and exits. svcmgr — not init — publishes the
well-known caps, registers services, and talks to devmgr, all from the
endowment (see the [svcmgr IPC interface](../../svcmgr/docs/ipc-interface.md)).

- Spawn svcmgr from `/system/services/svcmgr` with the `Universal` namespace
  policy (`create_svcmgr_from_file`), then serve it the handover
  endowment over the bootstrap-round protocol (`endow_svcmgr`):
  - **`CAPS` rounds** (four for these fourteen slots, each with a rounds-left count) — svcmgr's
    service + bootstrap endpoints (full rights), plus the publish-role source caps: a `SEND` on
    vfsd's synthetic root derived from the system-root cap (svcmgr publishes it as `rootfs.root`)
    and a badge-0 `SEND|GRANT` source on `devmgr_registry_ep` (svcmgr mints the `devmgr.registry`,
    `devmgr.shutdown`, `devmgr.bind`, `devmgr.acpi`, `devmgr.sleep`, and `devmgr.phase` publish
    caps, the `CLASS_AUTHORITY` `MINT_CLASS_SEND` cap it configures devmgr's device classes with,
    and the `DRIVERS_DIR_AUTHORITY` `SET_DRIVERS_DIR` cap from it; see [Publish
    authority](../../svcmgr/docs/ipc-interface.md#publish-authority)), and five SENDs on vfsd's
    service endpoint init mints from `vfsd_service_ep`: one badged `MOUNT_AUTHORITY` alone
    (published seed-only as `vfsd.mount`), one badged `DENY_BADGE` (published seed-only as
    `vfsd.deny`), one badged `SWAP_AUTHORITY` alone (published seed-only as `vfsd.swap`), and one
    badged `vfsd_labels::SESSION_MINTER_BADGE`, of vfsd's session-minter kind (CAPS slot 10, a
    `SEND|GRANT` published seed-only, its seeds keeping `GRANT`, as `vfsd.sessions`), one badged
    `vfsd_labels::SESSION_MINTER_TEST_BADGE`, a second such `SEND|GRANT` over identity 1 (CAPS slot
    11, `vfsd.sessions.test`), and a copy carrying `Contribute` of the `EntropyControl` root, which
    svcmgr never publishes and derives the
    [`entropy_authority`](../../svcmgr/docs/service-definitions.md#entropy_authority) service's copy
    from, a copy carrying `Configure` of the `PmuControl` root, which svcmgr never publishes,
    derives the [`pmu_authority`](../../svcmgr/docs/service-definitions.md#pmu_authority) service's
    copy from and deletes when no recipe it keeps sets the key, and two `SEND|GRANT`s init mints on
    `memmgr_service_ep`, badged with client badges over identity 0, one carrying
    `memmgr_labels::SWAP_AUTHORITY` (published seed-only as `memmgr.swap`) and one
    `memmgr_labels::HOLD_AUTHORITY` (CAPS slot 12, published seed-only as `memmgr.hold`), and an
    un-badged SEND on init-logd's handover endpoint, which svcmgr never publishes and mints
    real-logd's one-shot SEND from (CAPS slot 13). An absent source is left off its round and its
    bit in the `data[1]` presence word clear, since the kernel refuses a null cap slot (the encoding
    is in the [svcmgr IPC
    interface](../../svcmgr/docs/ipc-interface.md#handover-endowment-bootstrap-rounds)).
  - **`SUBSTRATE` rounds** (after the `CAPS` rounds) — one `(name, thread_cap, observer)` per
    init-bootstrapped substrate service: `memmgr`, `procmgr`, `devmgr`,
    `vfsd`. The observer is a Control-only address-space cap for memmgr and procmgr, and the
    process handle for devmgr and vfsd. svcmgr parks them; it binds memmgr's and procmgr's
    death observers at its start on the core-death queue pwrmgr receives on
    ([Supervision § Observing the Core Set](../../../docs/supervision.md#observing-the-core-set)),
    and devmgr's and vfsd's at reconciliation, pairing against the matching `<name>.svc`
    recipe in `/system/config/svcmgr/services/` — see
    [`../../svcmgr/docs/service-definitions.md`](../../svcmgr/docs/service-definitions.md)
    and [Death notification](../../svcmgr/docs/ipc-interface.md#death-notification).
    logd is not among them: it is a svcmgr-launched service (from the
    `LOGD_SOURCES` round below), not a parked substrate.
  - **Terminal round (`LOGD_SOURCES`)** — the reserved log-sink
    source caps svcmgr holds for the system's lifetime so it can
    launch and restart real-logd: `master_log_source`, a `RIGHTS_ALL` derive of init's master log
    endpoint (svcmgr mints real-logd's master-log RECV from it on every
    (re)launch; see
    [`log_sink`](../../svcmgr/docs/service-definitions.md#log_sink); and the
    `LOG_QUERY_AUTHORITY`, `LOG_FOLLOW_AUTHORITY`, `LOG_CONTROL_AUTHORITY` and `LOG_FLUSH_AUTHORITY`
    caps it publishes as `logd.query`, `logd.follow`, `logd.control` and `logd.flush`, and the
    `log_labels::SESSION_MINTER_BADGE` and `SESSION_MINTER_TEST_BADGE` caps it publishes
    seed-only, their seeds keeping `GRANT`, as `logd.sessions` and `logd.sessions.test`), and
    `procmgr_death_auth_source`, a badge-0
    `RIGHTS_EP_SEND_GRANT` derive of procmgr's service endpoint (svcmgr
    mints real-logd's `DEATH_EQ_AUTHORITY` `SEND|GRANT` cap from it for per-sender
    death-EQ registration, and a debug-authority holder's `DEBUG_AUTHORITY`
    cap), and, at slot 2, an optional `kernel_log_source`, a `KernelLog` cap carrying `Read`
    derived from the root `KernelLog` capability the kernel mints into init (svcmgr keeps it for the
    system's life and mints real-logd's slot-5 `KernelLog` cap from it at each launch and restart;
    presence bit `logd_present::KERNEL_LOG`), and, at slot 3, an optional `pstore_memory_source`,
    the persistent-store `Memory` cap init holds (`InitInfo.pstore_memory_cap`) moved to svcmgr, `0`
    when the boot has none (svcmgr derives real-logd's slot-8 `Memory` cap from it with
    `RIGHTS_MEM_MAP_RW` at each launch and restart; presence bit `logd_present::PSTORE_MEMORY`).
    Holding `master_log_source` keeps the log endpoint
    object alive across a logd crash, so log senders are agnostic to which process holds
    the RECV (per
    [`log_sink`](../../svcmgr/docs/service-definitions.md#log_sink)). An absent source is
    left off the round and its bit in the `data[1]` presence word clear.
- After draining the endowment, **svcmgr** (not init) publishes the
  well-known names it owns into its own registry and installs devmgr's
  drivers dir (see the [svcmgr IPC interface](../../svcmgr/docs/ipc-interface.md)):
  - `rootfs.root` — the endowed `SEND` on vfsd's synthetic root,
    derived from the system-root cap: the namespace root, which crosses
    mounts.
  - `svcmgr` — SEND on svcmgr's own service endpoint, badged
    `svcmgr_labels::PUBLISHED_SEND_BADGE` (client kind, no rights).
  - `devmgr.registry` — `REGISTRY_QUERY_AUTHORITY`-badged SEND minted
    from the endowed devmgr-registry source. Its badge is of the client kind, so
    the request gate refuses `QUERY_DEVICE` on it; it gates `QUERY_ACPI_TABLE`
    (future: any non-init caller of devmgr's discovery surface seeds this
    name). A consumer resolving a device driver itself seeds a class
    publication instead (`devmgr.class.<stem>` below, `<stem>` being the class file's name without
    `.class`). The badge bit survives svcmgr's plain `cap_derive` in `registry_lookup_derived`.
  - `devmgr.shutdown` — the same SEND with `SHUTDOWN_DEVICE_AUTHORITY`
    added, gating `QUERY_SHUTDOWN_DEVICE`; pwrmgr is the only recipe
    seeding it.
  - `devmgr.bind` — the same SEND with `BIND_AUTHORITY` added, gating `BIND_DRIVERS`; seed-only,
    and seeded as `SEND|GRANT`, since
    `BIND_DRIVERS` moves a directory cap and the kernel requires `GRANT` for a cap transfer
    ([svcmgr IPC interface § Label 4](../../svcmgr/docs/ipc-interface.md#label-4-query_endpoint)
    lists every name seeded so). svctest
    is the only recipe seeding it.
  - `devmgr.acpi` — the same SEND with `ACPI_AUTHORITY` added, gating the labels acpid calls;
    seed-only, and acpid's recipe is the only one seeding it.
  - `devmgr.sleep` — a SEND with `SLEEP_AUTHORITY` alone, gating the steps of a system sleep's
    device phase; seed-only, and pwrmgr's recipe, svctest's and that of its `device-sleep` role are
    the only ones seeding it.
  - `devmgr.phase` — a SEND with `PHASE_QUERY` alone, gating the question whether a system sleep's
    device phase is open; seed-only, seeded by the recipes of sessiond, crashd and svctest.
  - `devmgr.class.<stem>` — one class per class file of `/system/config/devmgr/classes/`, its badge
    given by devmgr on `MINT_CLASS_SEND`, each seed a class SEND svcmgr derives from the endowed
    source, published seed-only ([svcmgr service definitions § Device class
    files](../../svcmgr/docs/service-definitions.md#device-class-files)): `services/terminal` seeds
    `devmgr.class.input`, `devmgr.class.framebuffer`, and `devmgr.class.serial`; timed seeds
    `devmgr.class.rtc`; the `debug-echo` fixture, which only the `debug-port` case stages, and the
    GDB stub, which only the `--debug-target` option of `cargo xtask run`, and the `debug-port`
    case's GDB stub boot, stage, are the only recipes seeding `devmgr.class.debug-port`.
  - `vfsd.mount` / `vfsd.deny` — the endowed `MOUNT_AUTHORITY`-badged and
    `DENY_BADGE`-badged SENDs on vfsd's service endpoint, published as
    they arrive; svctest is the only recipe seeding them.
  - `vfsd.swap` — the endowed `SWAP_AUTHORITY`-badged SEND on vfsd's service endpoint, the
    `GET_SWAP_PARTITION` surface, published as it arrives; swapd's recipe seeds it, and svctest's
    recipe seeds it too, to drive only the request gate's refusal of `GET_SWAP_PARTITION`, which
    hands nothing out, since a hand-out to svctest would revoke swapd's partition cap.
  - `memmgr.swap` — the endowed `SWAP_AUTHORITY`-badged `SEND|GRANT` on memmgr's endpoint, the
    swap labels of memmgr's disk tier, published as it arrives with `GRANT` kept for its seeds; the
    swapd's recipe seeds it, and svctest's recipe seeds it too, as a second swap client beside
    swapd that takes and restores chunks of its own and registers nothing, since a registration
    would replace swapd's.
  - `memmgr.hold` — the endowed `HOLD_AUTHORITY`-badged `SEND|GRANT` on memmgr's endpoint, the
    registration of the endpoint memmgr redirects the faults it has no memory for to, published as
    it arrives with `GRANT` kept for its seeds; crashd's recipe alone seeds it.
  - `logd.query` — `LOG_QUERY_AUTHORITY`-badged `SEND|GRANT` minted from the
    endowed master-log source, gating logd's `QUERY_SLOTS`, `QUERY_HISTORY` and `LOG_SUBSCRIBE` from
    the `SUBSCRIBERS_MAX` pool ([logd IPC interface](../../logd/docs/ipc-interface.md#queries));
    seeded with `GRANT`, since `LOG_SUBSCRIBE` moves a signal to logd; svctest is the
    only recipe seeding it.
  - `logd.follow` — `LOG_FOLLOW_AUTHORITY`-badged `SEND|GRANT` minted from the endowed
    master-log source, for external sinks: the same reads and `LOG_SUBSCRIBE` from the
    `SINK_SUBSCRIBERS_MAX` pool ([logd IPC
    interface](../../logd/docs/ipc-interface.md#subscriptions)); svctest is the only recipe
    seeding it.
  - `logd.control` — `LOG_CONTROL_AUTHORITY`-badged SEND minted from the endowed
    master-log source, gating logd's `SINK_LIST` and `SINK_SET` ([logd IPC
    interface](../../logd/docs/ipc-interface.md#sink-control)); svctest is the only recipe seeding
    it.
  - `logd.flush` — `LOG_FLUSH_AUTHORITY`-badged SEND minted from the endowed master-log source,
    gating logd's `LOG_FLUSH` barrier ([logd IPC
    interface](../../logd/docs/ipc-interface.md#flush-barrier)); pwrmgr's, acpid's, crashd's and
    svctest's recipes seed it.
  - `SET_DRIVERS_DIR` — svcmgr walks its universal root to `/system/services/drivers/` at
    `LOOKUP | READ | READDIR` and hands devmgr the subtree cap, with the directory's absolute path
    as a name block, on a `DRIVERS_DIR_AUTHORITY`-badged copy of the devmgr-registry source, and,
    when the walk finds it, the platform description tables' directory
    (`devmgr_labels::PLATFORM_TABLES_PATH`) at the same rights as an optional second cap. Devmgr
    replies SUCCESS *before* any spawn work, then reads the directory's signed `index`, has procmgr
    read and verify each entry it names (`READ_VERIFIED` in the driver role) and reads its driver
    declaration from the verified body whose SHA-512 is the index's, binds the PCI devices still
    unbound, and spawns the console drivers and the per-arch RTC driver on its control thread after
    the reply (procmgr `CREATE_PROCESS` from the verified run — the binaries live on the rootfs, not
    in the boot bundle; see [Driver binary
    sources](../../../docs/device-management.md#driver-binary-sources)). Best-effort: a failure
    leaves the system without a wallclock — timed degrades to `WALL_CLOCK_UNAVAILABLE` (see
    [timed](../../timed/README.md)). All four `devmgr.*` names, the four `vfsd.*` names,
    `logd.query`, `logd.follow`, `logd.control`, `logd.flush` and the two `logd.sessions*` names are
    seed-only:
    svcmgr's
    `QUERY_ENDPOINT` refuses them, so each badge reaches only the recipes that seed the name
    ([svcmgr IPC interface § Label 4](../../svcmgr/docs/ipc-interface.md#label-4-query_endpoint)).
    `QUERY_ENDPOINT` never yields `GRANT` for any name; a seed is `SEND`, and
    `SEND|GRANT` for the names that section lists.

  `pwrmgr.shutdown`, `acpid.power`, `timed`, and, only in an image that stages pwrmgr's and acpid's
  test recipes (an svctest image or a test image), `pwrmgr.deny`, `acpid.deny` and the seed-only
  `pwrmgr.shutdown.test` and `acpid.power.test` are published by svcmgr's provider path on each
  provider's launch (see [`provides`](../../svcmgr/docs/service-definitions.md#provides)). Name
  constants are centralised in `ipc::published_names`.
- The wallclock chain and pwrmgr are **not** spawned by init. `timed`
  and `pwrmgr` are svcmgr-launched providers (`timed.svc` / `pwrmgr.svc`),
  brought up post-handover; each resolves its authority from devmgr at
  startup (`QUERY_DEVICE` on the rtc class SEND for [timed](../../timed/README.md);
  `QUERY_SHUTDOWN_DEVICE` on RISC-V, acpid's `SLEEP` / `RESET` on x86-64, for
  [pwrmgr](../../pwrmgr/README.md)). The RTC chip driver (cmos-rtc on
  x86-64, goldfish-rtc on RISC-V) is spawned by devmgr from
  `/system/services/drivers/<chip>` after svcmgr's `SET_DRIVERS_DIR` handshake
  (see [Driver binary sources](../../../docs/device-management.md#driver-binary-sources)).
- Move init's kernel-object caps (`AddressSpace`, `CSpace`, main
  `Thread`, init-logd `Thread`) to procmgr in the first
  `REGISTER_INIT_TEARDOWN` round (`register_init_reap_objects` in
  `../src/service.rs`). IPC cap-transfer MOVES the caps, so they leave
  init's CSpace while the objects keep backing init's running threads.
  This round runs before `HANDOVER_COMPLETE` so procmgr's death
  observers are bound before real-logd can release init-logd.
- Notification `HANDOVER_COMPLETE`, called through a SEND badged with
  the `svcmgr_labels::HANDOVER_BADGE` (the client kind carrying `HANDOVER_AUTHORITY` over
  identity 0) that init derives for the call and deletes after; svcmgr honours the label once, and
  only from a badge carrying that right (see
  [Label 2](../../svcmgr/docs/ipc-interface.md#label-2-handover_complete)).
  svcmgr reads the recipes the signed index of `/system/config/svcmgr/services/` names,
  reconciles the parked substrate against the recipes, and launches the
  defined-but-unparked services (`logd`, `timed`, `pwrmgr`, `entropyd`, `terminal`,
  staged harnesses) from disk (see
  [Reconciliation](../../svcmgr/docs/service-definitions.md#reconciliation)).
- Stream every reclaimable Memory cap init solely owns (ELF segments,
  user stack pages, `InitInfo` pages, the bootloader/bundle reclaim
  ranges, the boot-module ELF sources, the
  descriptor-bearing usable-RAM caps the bootstrap round did not forward
  (from the forwarding stop on: the first cap with no `InitInfo`
  descriptor, headroom of memmgr's `CSpace` already below its limit, or a
  refused move; see [Raw bootstrap](#raw-bootstrap)),
  `MemoryAlloc`'s orphaned remainders, and the log-level env page when
  there is one) to procmgr in further
  `REGISTER_INIT_TEARDOWN` rounds, then send `INIT_TEARDOWN_DONE`
  (`finish_init_reap_handoff` in `../src/service.rs`). The usable-RAM
  prefix already forwarded to memmgr (below the reap floor), the
  firmware read-only caps, the persistent-store cap, and init's own bootstrap backing
  (arena-forwarded to memmgr at `finalize_memmgr`) are excluded.
- Call `sys_thread_exit`. Procmgr's `INIT_REAP_CORRELATOR` death
  observers are bound on both init threads by the first
  `REGISTER_INIT_TEARDOWN` round (see the
  [procmgr IPC interface](../../procmgr/docs/ipc-interface.md)). Each
  init-thread death runs
  [`init_reap::run_reap`](../../procmgr/src/init_reap.rs), which counts
  deaths down and tears init down on the second (normally init-logd's
  death, after real-logd's `HANDOVER_RELEASE`), armed by
  `INIT_TEARDOWN_DONE` or not: both Thread caps are deleted, init's `AddressSpace` is
  revoked + deleted, the accumulated Memory caps are `DONATE_MEMORY_CAPS`'d to
  memmgr, and procmgr's cap on init's `CSpace` is revoked + deleted. The
  deletes only start the teardown, which the kernel's reaper finishes some
  time later, so init's mappings can still name the donated pages when memmgr
  receives them; memmgr defers each run until no mapping names it.
  procmgr's cap is the last reference to init's `CSpace`, so its deletion ends
  the `CSpace`, whose teardown releases the caps init still holds
  ([Process Lifecycle](../../../docs/process-lifecycle.md#init-reap)
  § Init reap describes the order and those caps). Every page init owned was
  forwarded or donated to memmgr's pool, so no `owns_memory` cap reaches its last
  reference and nothing frees to the sealed buddy. Procmgr logs a summary
  line. No init-related kernel object remains, except that the kernel-direct
  page-table nodes behind init's bootstrap mappings stay consumed, an
  accepted cost (see
  [Memory Subsystem Internals](../../../core/kernel/docs/memory-internals.md)
  § Page Table Node Ownership). Svcmgr is the resident supervisor from
  this point on.

memmgr and procmgr are the only two processes init creates via
raw syscalls. Every later service spawn goes through procmgr IPC.
After the raw bootstrap completes, the only `no_std` userspace
services in the running system are init and
[memmgr](../../memmgr/README.md); everything else is std-built.

### A death during the bootstrap

init serves every bootstrap round it owes a child, memmgr's and procmgr's in the raw bootstrap,
devmgr's and vfsd's, and svcmgr's endowment, through `serve_child` (`../src/main.rs`), which
serves with `ipc::bootstrap::serve_round_watched`: the wait for the child's request is a receive
bounded at `ipc::bootstrap::WATCH_POLL_MS`, and after each one that expires or takes another
child's request, which is answered `NO_CHILD` and ends no round, init reads the child's main thread
through the thread cap it holds (`ipc::bootstrap::thread_cap_death`): memmgr's and procmgr's from
their raw creation, devmgr's, vfsd's and svcmgr's from procmgr's create reply. init deletes
svcmgr's once the endowment ends; devmgr's and vfsd's reach svcmgr in the `SUBSTRATE` rounds.

A child that dies before its round reaches it is system death, which before svcmgr's handover is a
logged halt ([Supervision § Core Set and System
Death](../../../docs/supervision.md#core-set-and-system-death)): init logs
`FATAL: <service> died in bootstrap, exit reason 0x<reason>` (`bootstrap_death`,
`../src/main.rs`), serves nothing more, and its main thread exits. init-logd keeps serving the
master log endpoint, so the line reaches the serial console, and nothing powers the system off.
init reads only the child whose request it waits for: memmgr's or procmgr's death after its own
rounds is not seen, and init's next call that reaches the dead service waits for good.
A round that fails with the child alive keeps its own handling: memmgr's or procmgr's is FATAL,
devmgr's or vfsd's ends that service's rounds, and svcmgr is endowed without its substrate round,
and svcmgr's ends the endowment as [Handover](#handover) describes. init's own setup failure in
the Handover stage, svcmgr's bootstrap endpoint not created or svcmgr's create failed, is the same
logged halt: init logs the reason at the emergency level and its main thread exits ([Supervision §
Setup Failure](../../../docs/supervision.md#setup-failure)).

---

## Log levels

A std process logs at the level of its `SERAPH_LOG` environment entry ([logd IPC
interface](../../logd/docs/ipc-interface.md) § Levels, "Filter"). The std services init spawns
(procmgr, devmgr, vfsd, svcmgr) take theirs from the log-level configuration,
`services/init/log-levels.conf`, which xtask installs at `/system/config/init/log-levels.conf` (or
the file `cargo xtask mkdisk --log-levels` names in its place) and every pack of the disk image
copies from there into the boot bundle as the module of that name, so an edit needs no rebuild.
memmgr is `no_std` and has no level.

- **Format.** Text, one setting per line, `<service> = <level>`: a service
  of the four above and a level `log::parse_level` accepts (`emergency`, `alert`,
  `critical`, `error`, `warn`, `notice`, `info`, `debug`). A `#` starts a comment to the end of
  its line; blank lines and the whitespace around each field are ignored. A later
  setting of a service replaces an earlier one. The parser is the
  host-tested `init-log-levels` crate (`../log-levels/`).
- **Default.** The committed file holds comments only, and a bundle without
  the module sets nothing: every service logs at info. A line that is not a
  setting is logged by init and ignored.
- **Reading.** init maps the module read-only at its scratch address before
  the memmgr bootstrap, parses it, and unmaps it again
  (`log_levels::read`). The module is in init's bootstrap set, so it is not
  forwarded to devmgr, and it reaches memmgr's pool through the reap
  donation with the other boot-module caps.
- **Delivery.** The entry is `SERAPH_LOG=<level>` (`log::level_entry`).
  procmgr's is placed in the argv/env region that follows its `ProcessInfo`
  page (`process_abi::ARGV_ENV_REGION_OFFSET`), on a page init maps there
  in the raw bootstrap. devmgr's, vfsd's, and svcmgr's ride their create
  requests with `procmgr_labels::CREATE_ARGV_ENV`, beside each service's
  name as its one argv string, which every create request of the three
  carries, a level set or not: procmgr lists the process under it
  (`LIST_PROCESSES`), so a debugger finds it by name. init writes the argv
  and the entry into one page it allocated before `finalize_memmgr` and
  transfers a map-only derivation of it, from which procmgr copies them into
  the child's argv/env region, and deletes its own handle after the call. A
  page init could not allocate leaves the three unnamed, at info. The page
  is init's to the reap, which donates it.
- **Inheritance.** A process devmgr or vfsd spawns on the system's behalf (a
  driver, a fatfs instance) is created with its spawner's own level as its
  one env entry, read back with
  `std::os::seraph::log::inherited_level_entry`, so setting devmgr's or
  vfsd's level sets its drivers' too. A spawner at info passes no env.
  svcmgr passes nothing on: a service it launches takes its env from its
  `.svc` recipe alone.
- **Check.** The usertest cell packs `services/init/log-levels-vfsd-debug.conf` (`cargo xtask mkdisk
  --repack-only --usertest --log-levels`), boots the bundle with vfsd at debug and logd's serial
  sink at debug ([logd sinks](../../logd/docs/sinks.md) § Settings), and checks that vfsd's and
  fatfs's debug lines appear and devmgr's and procmgr's do not
  ([docs/testing.md](../../../docs/testing.md#log-levels-usertest-cell)).

---

## Capability flow

### Initial CSpace at `_start`

The kernel populates init's CSpace before transferring control (see
[Capability Model](../../../docs/capability-model.md)). Init holds:

| Class | Content |
|---|---|
| Self-objects | `Thread`, `AddressSpace`, `CSpace` caps for init itself |
| Memory | `Memory` caps covering every usable physical memory page |
| MMIO | One `Mmio` cap per coarse MMIO aperture |
| Interrupts | One root `Interrupt` range cap (devmgr derives each line's cap from it) |
| I/O ports (x86-64) | `IoPort` cap covering the full 64 KiB port space |
| SBI (RISC-V) | `SbiControl` cap |
| Firmware tables | Read-only `Memory` caps covering the ACPI RSDP page, each `AcpiReclaimable` region, and the DTB blob |
| Scheduler | `SchedControl` cap |
| Entropy | `EntropyControl` cap (`Contribute`) |
| Performance counters | `PmuControl` cap (`Configure`) |
| Boot modules | `Memory` caps for each boot-module image inside `bootstrap.bundle` (procmgr, memmgr, devmgr, vfsd, …) — resolved by name via the `init_protocol` module-name table |

The roots of the hardware and control authority init delegates stay in
init's CSpace (the list is in
[Process Lifecycle](../../../docs/process-lifecycle.md#kernel--init)
§ Kernel → init); at the reap handoff init moves only its kernel-object
caps and the reclaimable Memory caps it solely owns to procmgr (see
[Handover](#handover)). RAM forwarded to memmgr is moved into memmgr's
CSpace, so from the handover memmgr is the sole holder of each free run, the
authority [Userspace Memory Model](../../../docs/userspace-memory-model.md#ownership-boundaries)
§ Ownership Boundaries assigns it; the in-use bootstrap arenas are copied
from a derived intermediary, since init's arena caps carry the arenas'
retypes. devmgr's hardware
caps are single derivations of init's roots moved over IPC, revocable
only through the root (derivation-tree mechanics in
[capability internals](../../../core/kernel/docs/capability-internals.md)).

### Per-stage authority transfers

The system-wide capability flow across these stages is owned by
[Process Lifecycle](../../../docs/process-lifecycle.md); the table below
enumerates init's side of it.

| Stage | Recipient | Authority transferred |
|---|---|---|
| Raw bootstrap | memmgr | RAM `Memory` cap pool (every Memory cap not consumed by init/procmgr setup) |
| Raw bootstrap | procmgr | memmgr SEND cap, log endpoint SEND, svcmgr service endpoint SEND, a map-only `trust-store` boot-module cap (with the store's length), boot-module `Memory` caps for downstream `CREATE_PROCESS`; a second round with a SEND on devmgr's registry endpoint badged `PHASE_QUERY` alone, on which procmgr asks whether a system sleep holds the disks. init makes that endpoint before procmgr's bootstrap; devmgr receives on it once it runs |
| Raw bootstrap | devmgr | MMIO apertures, Interrupt range, ACPI/DTB Memory caps; cap-less rounds with the physical extent of every Memory cap init holds but the firmware tables' (usable RAM, boot modules, reclaim ranges, init's own segment, stack, and `InitInfo` pages), the RAM memmgr pools now or at init's reap; `MODULE` rounds of one Memory cap each, a copy of every boot module outside init's bootstrap set (init, procmgr, memmgr, devmgr, vfsd, blockd, fatfs, the log-level configuration, trust-store), untagged, with the module's size in bytes and its bundle entry name, its install path (32 words): the driver images, any platform description table, and the boot-time policy; a full-rights `IoPort` derivation (x86-64) or an `SbiControl` derivation narrowed to Reset and Suspend (RISC-V) via the terminal `SVCMGR_BUNDLE` round, the roots staying with init — the hardware + shutdown authority [devmgr](../../devmgr/docs/responsibilities.md#capabilities-received) brokers to drivers and to pwrmgr |
| Raw bootstrap | vfsd | Round 1: a full-rights copy of vfsd's own service endpoint, a SEND on devmgr's registry endpoint badged `PHASE_QUERY` alone, on which vfsd asks whether a system sleep holds the disks, and the `block` class SEND, which init requests from devmgr with `MINT_CLASS_SEND`, and on which devmgr serves each block driver's whole-disk cap (`QUERY_DEVICE`) and which vfsd keeps and hands each blockd a copy of (the only other `block` class SEND is svcmgr's seed-only `devmgr.class.block` publication, which no shipped definition seeds), with six data words, the boot device record from `InitInfo.boot_device`, laid out by [`shared/ipc/src/vfsd_bootstrap.rs`](../../../shared/ipc/src/vfsd_bootstrap.rs); round 2: the fatfs and the blockd module `Memory` caps, with `data[0]` and `data[1]` each module's size in bytes, and no cap when init has not both, on which vfsd ends. Init keeps a `SEED_AUTHORITY`-badged SEND on vfsd's endpoint for its own `GET_SYSTEM_ROOT_CAP` call. vfsd self-mounts root, so init issues no `MOUNT` and keeps no FS access of its own. |
| Handover | svcmgr | `Universal` namespace seed (full `system_root_cap`) installed via `procmgr_labels::CONFIGURE_NAMESPACE` before `START_PROCESS`; then the handover endowment over the bootstrap protocol — the `CAPS` rounds: full-rights (`RIGHTS_ALL`, incl. RECV) caps on its own service + bootstrap endpoints, a `SEND` on vfsd's synthetic root derived from `system_root_cap` (svcmgr publishes as `rootfs.root`) and a badge-0 `SEND\|GRANT` source on `devmgr_registry_ep` (svcmgr mints the `devmgr.registry`, `devmgr.shutdown`, `devmgr.bind`, `devmgr.acpi`, `devmgr.sleep` publish caps, the `MINT_CLASS_SEND` cap, and the `SET_DRIVERS_DIR` cap), and a `MOUNT_AUTHORITY`-badged, a `DENY_BADGE`-badged, a `SWAP_AUTHORITY`-badged and a `vfsd_labels::SESSION_MINTER_BADGE`-badged `SEND\|GRANT` on vfsd's service endpoint (svcmgr publishes as `vfsd.mount`, `vfsd.deny`, `vfsd.swap` and `vfsd.sessions`) and a `vfsd_labels::SESSION_MINTER_TEST_BADGE`-badged `SEND\|GRANT` (`vfsd.sessions.test`), an `EntropyControl` copy carrying `Contribute`, derived from init's root (svcmgr derives the `entropy_authority = yes` service's copy from it per launch), a `PmuControl` copy carrying `Configure`, derived from init's root (svcmgr derives the `pmu_authority = yes` service's copy from it per launch), and a `SWAP_AUTHORITY`-badged and a `HOLD_AUTHORITY`-badged `SEND\|GRANT` on memmgr's endpoint (svcmgr publishes as `memmgr.swap` and `memmgr.hold`), and an un-badged `SEND` on init-logd's handover endpoint, which svcmgr never publishes and mints real-logd's `HANDOVER_PULL` SEND from on the first launch and on a restart until procmgr reports init reaped, unless init-logd has exited and so revoked it; then the `SUBSTRATE` rounds: one `(name, thread_cap, observer)` per substrate service for death-supervision binding (the observer a Control-only address-space cap for memmgr and procmgr, the process handle for devmgr and vfsd); terminal round (`LOGD_SOURCES`): a `RIGHTS_ALL` master-log endpoint source, a badge-0 `SEND\|GRANT` procmgr source, an optional `KernelLog` source carrying `Read` and an optional persistent-store `Memory` source carrying Map and Write, all reserved for the system's lifetime so svcmgr can launch and supervise real-logd, minting its master-log RECV and `DEATH_EQ_AUTHORITY` `SEND\|GRANT` cap per launch, restart included, minting from the master-log source the `LOG_QUERY_AUTHORITY`, `LOG_FOLLOW_AUTHORITY`, `LOG_CONTROL_AUTHORITY` and `LOG_FLUSH_AUTHORITY` caps it publishes as `logd.query`, `logd.follow`, `logd.control` and `logd.flush` and the `log_labels::SESSION_MINTER_BADGE` cap it publishes as `logd.sessions`, and minting from the procmgr source a `debug_authority = yes` service's `DEBUG_AUTHORITY` `SEND\|GRANT` cap per launch. svcmgr publishes all well-known names itself, configures devmgr's device classes and publishes each class SEND as `devmgr.class.<stem>`, sends `SET_DRIVERS_DIR` from these sources, and launches real-logd; init publishes nothing and does not talk to devmgr (see the [svcmgr IPC interface](../../svcmgr/docs/ipc-interface.md)). |
| Reap | procmgr | Init's `AddressSpace`, `CSpace`, main `Thread`, init-logd `Thread`, every reclaimable Memory cap it solely owns (ELF segments, user stack, `InitInfo` pages, bootloader/bundle reclaim ranges, boot-module sources, the log-level env page) |

---

## Summarized By

[ELF Loading](../../../core/boot/docs/elf-loading.md),
[Capability Subsystem Internals](../../../core/kernel/docs/capability-internals.md),
[Kernel Initialization Sequence](../../../core/kernel/docs/initialization.md),
[System Bootstrap](../../../docs/bootstrap.md),
[Device Management](../../../docs/device-management.md),
[Process Lifecycle](../../../docs/process-lifecycle.md),
[Supervision](../../../docs/supervision.md),
[devmgr Responsibilities and Capabilities](../../devmgr/docs/responsibilities.md),
[services/init/README.md](../README.md), [logd IPC interface](../../logd/docs/ipc-interface.md),
[memmgr Memory Pool](../../memmgr/docs/memory-pool.md),
[services/procmgr/README.md](../../procmgr/README.md),
[procmgr IPC Interface](../../procmgr/docs/ipc-interface.md),
[svcmgr IPC Interface](../../svcmgr/docs/ipc-interface.md),
[vfsd Service Interface](../../vfsd/docs/vfs-ipc-interface.md)
