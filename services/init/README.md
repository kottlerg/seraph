# init

Bootstrap service and first userspace process. The kernel starts init at the end
of its initialization sequence. Init runs a three-stage
[bootstrap](docs/bootstrap.md) — raw memmgr / procmgr creation, root
acquisition, then handover to svcmgr — and exits. It is not a long-lived
service manager.

---

## Source Layout

```
init/
├── Cargo.toml                  # Workspace member; no_std binary
├── clippy.toml                 # Clippy settings; frame threshold of init's 16 KiB stack
├── README.md
├── log-levels.conf             # Log level of each service init spawns; installed at, and
│                               # bundled as, /system/config/init/log-levels.conf
│                               # (docs/bootstrap.md § Log levels)
├── log-levels-vfsd-debug.conf  # The configuration CI's usertest cell packs: vfsd at debug
│                               # (docs/testing.md § Log levels (usertest cell))
├── docs/
│   └── bootstrap.md            # Authoritative stage enumeration;
│                               # init's side of the capability flow
├── log-levels/                 # `init-log-levels` crate: the log-level configuration's
│                               # parser (host-tested)
├── modules/                    # `init-modules` crate: the boot modules' names, and which
│                               # of them vfsd and devmgr receive (host-tested)
├── sender-table/               # `init-sender-table` crate: init-logd's per-sender
│                               # slot table, which numbers each instance of a
│                               # display name (host-tested)
└── src/
    ├── main.rs                 # _start, run() orchestration across the three stages
    ├── bootstrap.rs            # Raw memmgr / procmgr ELF-load + kernel-object setup
    ├── service.rs              # IPC-driven spawns (devmgr, vfsd, svcmgr)
    │                           # and phase3_svcmgr_handover
    ├── log_levels.rs           # Log-level configuration read and the spawned
    │                           # services' `SERAPH_LOG` env
    ├── mount.rs                # GET_SYSTEM_ROOT_CAP pull (vfsd self-mounts root)
    ├── logging.rs              # init-logd thread
    │                           # (serves the log endpoint until real-logd takes over)
    ├── walk.rs                 # Re-exports `ns_client`'s `walk_to_dir` / `walk_to_file`
    └── arch/                   # Per-arch serial init (x86-64, riscv64)
```

Init depends on [`shared/elf`](../../shared/elf/README.md) for ELF parsing (used to load
memmgr and procmgr from their bundle entries) and
[`shared/syscall`](../../shared/syscall/README.md) for raw syscall wrappers (used to create
memmgr and procmgr without IPC). init-logd packs its handover replies
with the wire contract in [`logd-codec`](../logd/codec/README.md), the crate
real-logd decodes them with (see the
[logd handover protocol](../logd/docs/handover-protocol.md)). init encodes
svcmgr's handover endowment with the
[`svcmgr-endowment`](../svcmgr/endowment/README.md) codec, the crate svcmgr
decodes it with (see the
[svcmgr IPC interface](../svcmgr/docs/ipc-interface.md#handover-endowment-bootstrap-rounds)).

---

## Bootstrap

Init runs three stages between `_start` and `sys_thread_exit`:

1. **Raw bootstrap** — version-check `InitInfo`, set up the IPC buffer, mint
   endpoints, spawn init-logd, read the log-level configuration, bring up
   memmgr and procmgr via raw syscalls, then drive procmgr IPC to create
   devmgr and vfsd, each spawned service with its configured log level (see
   [docs/bootstrap.md § Log levels](docs/bootstrap.md#log-levels)). A
   service that dies before the bootstrap round init owes it, here or in
   the Handover stage, halts the boot with a FATAL line (see
   [docs/bootstrap.md § A death during the bootstrap](docs/bootstrap.md#a-death-during-the-bootstrap)).
2. **Root acquisition** — vfsd self-mounts the Seraph root partition at `/`
   on its own startup; init issues no `MOUNT` (see
   [vfsd service interface](../vfsd/docs/vfs-ipc-interface.md)). Pull the seed
   `system_root_cap` via `GET_SYSTEM_ROOT_CAP` (which vfsd serves only once
   root is mounted, so the call blocks until root is up). The init-logd
   thread keeps serving the master log endpoint and writing serial directly;
   the svcmgr-launched real-logd takes over the endpoint and pulls init-logd's
   captured history via `HANDOVER_PULL` post-handover (see
   [logd handover protocol](../logd/docs/handover-protocol.md)).
3. **Handover** — load svcmgr and serve it the handover endowment over
   the bootstrap-round protocol: its own endpoints, the publish-role
   source caps (`rootfs.root` SEND, devmgr-registry `SEND|GRANT` source,
   and the `MOUNT_AUTHORITY`-, `DENY_BADGE`-, `SWAP_AUTHORITY`- and session-minter-badged SENDs on
   vfsd's service endpoint), a `Contribute` copy of the `EntropyControl` root (svcmgr derives the
   `entropy_authority` service's copy from it), a `Configure` copy of the `PmuControl` root (svcmgr
   derives the `pmu_authority` service's copy from it), the `SWAP_AUTHORITY`- and
   `HOLD_AUTHORITY`-badged `SEND|GRANT`s on memmgr's endpoint, a `SEND` on init-logd's handover
   endpoint, one `(name, thread_cap, observer)`
   round per init-bootstrapped substrate service (the observer is an address-space cap or a process
   handle), and a terminal round carrying the reserved log-sink sources (master-log endpoint +
   procmgr `SEND|GRANT` + `KernelLog` + the persistent-store `Memory` cap) svcmgr keeps to launch
   and supervise real-logd. Move init's own kernel objects to procmgr in the first
   `REGISTER_INIT_TEARDOWN` round, which binds [procmgr](../procmgr/README.md)'s death-EQ on both
   init threads (main + init-logd) before real-logd can release init-logd; notify
   `HANDOVER_COMPLETE`; stream init's reclaimable Memory caps to procmgr in later
   `REGISTER_INIT_TEARDOWN` rounds; send `INIT_TEARDOWN_DONE`; call `sys_thread_exit`. Procmgr runs
   the reap path once both threads have exited — purely death-driven, with no force-stop; a handover
   that never completes leaves init-logd serving and init's memory caps held until shutdown (a
   benign hold, not a wedge). svcmgr publishes the well-known names it now owns (`rootfs.root`,
   `svcmgr`, `devmgr.registry`, `devmgr.shutdown`, `devmgr.bind`, `devmgr.acpi`, `devmgr.sleep`,
   `devmgr.phase`, `vfsd.mount`, `vfsd.deny`, `vfsd.swap`, `memmgr.swap`, `memmgr.hold`,
   `logd.query`, `logd.follow`, `logd.control`, `logd.flush`), configures devmgr's device classes
   and publishes each as `devmgr.class.<stem>` (the class file's name without `.class`), and
   installs devmgr's `/system/services/drivers/` cap via `SET_DRIVERS_DIR` from the endowment (see
   [svcmgr IPC interface](../svcmgr/docs/ipc-interface.md)); it then launches the non-bootstrap
   services itself — real-logd (the log sink), `timed` and `pwrmgr` (providers), `entropyd`,
   `terminal`, the staged test harnesses — and publishes their names (see
   [svcmgr](../svcmgr/README.md)). The per-arch RTC chip driver is spawned lazily by devmgr after
   `SET_DRIVERS_DIR` (see [devmgr
   responsibilities](../devmgr/docs/responsibilities.md#responsibilities)) and resolved by
   [timed](../timed/README.md) via `QUERY_DEVICE` on the rtc class SEND.

See [docs/bootstrap.md](docs/bootstrap.md) for the authoritative
stage-by-stage enumeration, source citations, and per-stage capability
transfer table.

---

## What init does NOT do

- Does not supervise services or restart them on crash (svcmgr's
  responsibility).
- Does not retain raw process-creation capabilities — the kernel-object
  retypes (`cap_create_aspace` / `cap_create_cspace` / `cap_create_thread`)
  used to bring up memmgr and procmgr happen only in init's
  [Raw bootstrap stage](docs/bootstrap.md#raw-bootstrap); after that, every
  process is created via procmgr IPC.
- Does not read a service dependency graph file at runtime (bootstrap order
  is compiled in).
- Does not remain resident after bootstrap completes —
  [procmgr](../procmgr/README.md) reaps init's address space and threads
  after `sys_thread_exit`, and its deletion of its capability on init's
  CSpace frees that CSpace, releasing the caps left in it (see
  [docs/process-lifecycle.md](../../docs/process-lifecycle.md#init-reap)
  § Init reap).

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/architecture.md](../../docs/architecture.md) | Bootstrap sequence, init/memmgr/procmgr/svcmgr roles |
| [docs/bootstrap.md](../../docs/bootstrap.md) | System-scope end-to-end boot lifecycle |
| [docs/process-lifecycle.md](../../docs/process-lifecycle.md) | Userspace boot order, ProcessInfo/InitInfo handover, authority transfer |
| [docs/capability-model.md](../../docs/capability-model.md) | Initial capability distribution |
| [docs/namespace-model.md](../../docs/namespace-model.md) | Namespace-cap distribution invariants |
| [abi/boot-protocol/](../../abi/boot-protocol/) | `BootInfo`, `bootstrap.bundle`, initial CSpace |
| [abi/init-protocol/](../../abi/init-protocol/) | Kernel-to-init handover (`InitInfo`, module-name table) |
| [services/memmgr/README.md](../memmgr/README.md) | First service init creates; receives the RAM Memory cap pool |
| [services/procmgr/README.md](../procmgr/README.md) | Owns process creation post-bootstrap; runs init's reap path |
| [services/svcmgr/README.md](../svcmgr/README.md) | Takes over as resident supervisor after `HANDOVER_COMPLETE` |
| [services/logd/README.md](../logd/README.md) | Master log endpoint owner; svcmgr-launched, pulls init-logd's history at handover |
| [services/pwrmgr/README.md](../pwrmgr/README.md) | svcmgr-launched post-handover; acquires its shutdown authority from devmgr (RISC-V) or acpid (x86-64), not from init |
| [services/svcmgr/endowment/README.md](../svcmgr/endowment/README.md) | `svcmgr-endowment`: the handover-endowment wire codec init encodes with |
| [docs/coding-standards.md](../../docs/coding-standards.md) | Formatting, naming, safety rules |
| [docs/documentation-standards.md](../../docs/documentation-standards.md) | Document hierarchy, authority, backlinks |

---

## Summarized By

[Architecture Overview](../../docs/architecture.md)
