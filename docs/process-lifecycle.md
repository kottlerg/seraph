# Process Lifecycle

System-wide model of userspace process creation, identity, and destruction from init onward.

---

## Scope

This document is authoritative for:

- The boot ordering of userspace tier-1 services
  ([`init`](../services/init/README.md) → [`memmgr`](../services/memmgr/README.md) →
  [`procmgr`](../services/procmgr/README.md) → [`svcmgr`](../services/svcmgr/README.md)).
- The capability flow at each step — who hands what to whom.
- The `ProcessInfo` / `InitInfo` handover discipline: which fields are
  parent-chosen runtime values and which are ABI constants.
- The steady-state process-creation flow under procmgr, and creation from an app.
- Jobs and job control, and the attributes procmgr keeps for a process tree.
- The process-death notification flow that drives memmgr reclamation.

Component-internal details (memmgr's pool structure, procmgr's ELF
loader, init's per-stage code) live in those components' own docs. Who
supervises which service, and what the death of memmgr or procmgr does to
the system, is specified in [Supervision](supervision.md).

---

## Userspace Boot Order

```
kernel (Phase 9 handoff)
   │
   ▼
init                  no_std; receives the full initial CSpace
   │
   ├── spawns memmgr   no_std; receives all RAM Memory caps
   │     │
   │     └── ready to serve REQUEST_MEMORY_CAPS
   │
   ├── spawns procmgr  std-using; bootstraps its heap via memmgr
   │     │
   │     └── ready to serve CREATE_PROCESS
   │
   ├── requests procmgr to spawn devmgr, vfsd, svcmgr
   │
   ├── delegates per-service capability subsets via IPC
   │
   ├── endows svcmgr (its endpoints + publish-source caps + substrate
   │     thread caps + log-sink sources) over the bootstrap-round handover endowment
   │
   └── exits
       │
       ▼
svcmgr is the resident supervisor (steady state)
```

After the split between memmgr and procmgr, the only `no_std`
userspace services in the system are `init` and `memmgr`. Every other
service (procmgr, svcmgr, devmgr, drivers, vfsd, fs drivers, base
applications) is std-built and bootstraps its heap via memmgr.

### Kernel → init

The kernel hands init the maximal capability set in init's CSpace
(see [`capability-model.md`](capability-model.md) §"Initial Capability
Distribution") and an `InitInfo` page — mapped at a kernel-chosen VA delivered
in init's entry register — describing it. `InitInfo.memory_base` and
`InitInfo.memory_count` identify the contiguous slot range in init's CSpace
holding the RAM Memory caps. The kernel coalesces physically-adjacent drained
RAM into the fewest contiguous extents and places the largest at `memory_base`,
so the first cap is the largest; consumers that take the whole range read each
cap's size individually and do not depend on the order of the rest.

Init moves the RAM it forwards into memmgr's CSpace, so from the handover memmgr is the sole holder
of each free run, the authority [userspace-memory-model.md § Ownership
Boundaries](userspace-memory-model.md#ownership-boundaries) assigns it; the bootstrap arenas it
forwards as in-use runs are copies of a derived intermediary, since init's arena caps carry the
arenas' retypes. devmgr's hardware caps are single derivations of init's roots moved over IPC,
revocable only through the root; the per-service detail is in
[services/init/docs/bootstrap.md](../services/init/docs/bootstrap.md#per-stage-authority-transfers)
§ Per-stage authority transfers. At the init-reap handoff init moves only its kernel-object caps and
the reclaimable Memory caps it solely owns to procmgr (see "Init reap" below). The persistent-store
cap is not init's by then: the terminal `LOGD_SOURCES` round of the svcmgr handover (below) moves it
to svcmgr, which holds it for the system's life, and it is left to init's reap only when that round
moved nothing (a failed endowment). The remaining root caps stay in init's CSpace: the firmware
caps; the `Interrupt`, `IoPort`, `SbiControl`, `EntropyControl`, `KernelLog`, `PmuControl`, and
`Mmio` roots; and the `SchedControl` root with the baseline band init derived from it and delegated.
The kernel keeps no reference on that CSpace once init runs: it is an ordinary CSpace held by its
capabilities (see [capability-internals.md § Initial CSpace
Population](../core/kernel/docs/capability-internals.md#initial-cspace-population)), so procmgr's
deletion of the last one at the reap frees it and releases those caps (see [Init reap](#init-reap)).

### Init → memmgr

Init creates memmgr's `AddressSpace`, `CSpace`, and `Thread` via raw
syscalls. It loads memmgr's ELF (from a boot module Memory cap), maps
the segments into memmgr's address space, populates memmgr's
`ProcessInfo`, moves the RAM Memory caps left after init's own
bootstrap allocations into memmgr's CSpace (every one while memmgr's
CSpace keeps the headroom the caps that must ride the round need; the
remainder reaches memmgr via the init-reap donation), forwards the
memmgr/procmgr/init bootstrap arenas as in-use runs, and starts memmgr's
thread (`finalize_memmgr`).

Init then serves a single bootstrap-IPC round to memmgr carrying the
Memory slot range `(memory_base, memory_count)` so memmgr
knows where in its own CSpace the pool lives. The round carries no per-cap
size or base: memmgr reads both from the kernel (`cap_info`), so the round
bounds neither the cap count nor a cap's size (layout in
`ipc::memmgr_bootstrap`).

After this step, memmgr is ready to serve its labels, including
`REQUEST_MEMORY_CAPS`, `RELEASE_MEMORY_CAPS`, and the procmgr-only
`REGISTER_PROCESS`, `PROCESS_DIED`, `DONATE_MEMORY_CAPS`, and
`DELEGATE_ASPACE` (see
[`memmgr/docs/ipc-interface.md`](../services/memmgr/docs/ipc-interface.md)).

memmgr is `no_std` and inherits the constraint that motivated the split:
it cannot bootstrap a heap against itself while owning frame allocation.

### Init → procmgr

Init creates procmgr's `AddressSpace`, `CSpace`, and `Thread` and loads
procmgr's ELF identically to memmgr. Before starting procmgr's thread,
init:

1. Mints a badged `SEND|GRANT` cap on memmgr's endpoint (`cap_derive_badge`
   with a client badge (kind 0) over 48 random bits of nonzero identity whose
   one right is `memmgr_labels::PROCESS_AUTHORITY`, which memmgr's gate
   requires of its procmgr-only labels; without `memmgr_labels::PHYS_CLASS`,
   procmgr's own grants lack the Memory `Phys` right) identifying procmgr, and
   passes that badge to memmgr in memmgr's bootstrap round, so memmgr keeps
   procmgr's process record under it.
2. Installs that cap into procmgr's `ProcessInfo.memmgr_endpoint_cap`
   so procmgr's std `_start` finds memmgr on its first IPC.
3. Starts procmgr's thread. Procmgr's heap-bootstrap path issues
   `REQUEST_MEMORY_CAPS` on `ProcessInfo.memmgr_endpoint_cap` and the
   `System` allocator comes online.

Procmgr is the first std-using process in the system. Every later
process spawned by procmgr inherits the same `memmgr_endpoint_cap`
mechanism — but procmgr is the chooser from that point forward (see
"Steady-state process creation" below).

### Init → remaining services

Init requests procmgr to start only the bootstrap-essential services
— devmgr and vfsd (`CREATE_PROCESS`, from boot modules), then svcmgr
(`CREATE_FROM_FILE`, from `/system/services/svcmgr`) — by IPC to procmgr's service
endpoint. The
non-bootstrap services (`logd`, `timed`, `pwrmgr`, `crashd`, `entropyd`, `terminal`, the staged test
harnesses) are not in this list: svcmgr launches them itself
post-handover from
their `/system/config/svcmgr/services/*.svc` recipes. Nor is the per-arch RTC
chip driver: devmgr spawns it from `/system/services/drivers/` once svcmgr installs
the drivers-dir cap (`devmgr_labels::SET_DRIVERS_DIR`), and
[timed](../services/timed/README.md) resolves it via
`devmgr_labels::QUERY_DEVICE` on its rtc class SEND at startup. For each
service init starts, it delegates the appropriate capability subset (see
[`capability-model.md`](capability-model.md) §"Initial Capability
Distribution"). svcmgr is configured with the universal
`system_root_cap` so it can read `/system/config/svcmgr/services/*.svc`
post-handover.

Init then serves svcmgr the **handover endowment** (see
[`services/svcmgr/docs/ipc-interface.md`](../services/svcmgr/docs/ipc-interface.md) § Handover
endowment) over the bootstrap-round protocol: the `CAPS` rounds (as many as its slot list takes, one
per window of `MSG_CAP_SLOTS_MAX` slots) carry svcmgr's own endpoints plus the publish-role source
caps (a `SEND` on vfsd's synthetic root, derived from init's system-root cap, a badge-0 `SEND|GRANT`
source on devmgr's registry endpoint, three badged SENDs on vfsd's service endpoint, and a
`SWAP_AUTHORITY`- and a `HOLD_AUTHORITY`-badged `SEND|GRANT` on memmgr's endpoint), the
`EntropyControl` source svcmgr derives the entropy authority service's copy from, and the
`PmuControl` source it derives the `pmu_authority` service's copy from; each subsequent `SUBSTRATE`
round carries one `(name, thread_cap, observer)` triple for a substrate service init bootstrapped
(`memmgr`, `procmgr`, `devmgr`, `vfsd`), and a terminal `LOGD_SOURCES` round carries the master-log
endpoint source and a badge-0 `SEND|GRANT` source on procmgr's endpoint, and, when the boot has a
persistent-store region, a Memory source over it, from which svcmgr launches and restarts real logd
(per [Restart Protocol](../services/svcmgr/docs/restart-protocol.md#supervision-hierarchy)
§ Supervision hierarchy). svcmgr — not init — then publishes the well-known names it owns into its
own registry (`ipc::published_names::ROOTFS_ROOT`, `SVCMGR`, `SVCMGR_GRANT` (seed-only, its seeds
keeping `GRANT`), `DEVMGR_REGISTRY`, `DEVMGR_SHUTDOWN`, `DEVMGR_BIND` (seed-only, a name whose seeds
receive `SEND|GRANT`), `DEVMGR_ACPI`, `DEVMGR_SLEEP`, `DEVMGR_PHASE`, the `DEVMGR_CLASS_PREFIX`
class names, `VFSD_MOUNT`, `VFSD_DENY`, `VFSD_SWAP`, `VFSD_SESSIONS`, `VFSD_SESSIONS_TEST`,
`MEMMGR_SWAP` and `MEMMGR_HOLD` (seed-only, their seeds keeping `GRANT`), `LOGD_QUERY`,
`LOGD_FLUSH`, `LOGD_SESSIONS`, minted from the endowed sources) and installs devmgr's
`/system/services/drivers/` cap via `devmgr_labels::SET_DRIVERS_DIR`. The provider names (`timed`,
`pwrmgr.shutdown`, `pwrmgr.suspend`, `acpid.power`, and, only in an image that stages pwrmgr's and
acpid's test recipes, an svctest image or a test image, `pwrmgr.deny`, `acpid.deny` and the
seed-only `pwrmgr.shutdown.test` and `acpid.power.test`, and only in an svctest or ubench image,
`sessiond.deny`) are published by svcmgr's provider path on each provider's launch. Recipes for all
svcmgr-supervised services live on disk at `/system/config/svcmgr/services/<name>.svc`, not on the
wire — see
[`services/svcmgr/docs/service-definitions.md`](../services/svcmgr/docs/service-definitions.md).

A boot module runs only during bootstrap: devmgr starts its driver modules in its IOMMU and boot
passes, and vfsd its `blockd` module at its start and its `fatfs` module for the root mount, each
deletes its copy of a module once it has started the process, and init donates the modules' sources
at its reap (below). Every later start of a process, a further instance of one that booted included,
is from its installed path on the root filesystem, apart from a restart of the IOMMU driver, which
devmgr starts from the copy of the driver's image it keeps for the boot
([boot-media.md](boot-media.md) § Bootstrap-Only Boot Copies).

### Init reap

Before signalling `svcmgr_labels::HANDOVER_COMPLETE`, init moves its own
kernel-object caps (`AddressSpace`, `CSpace`, main `Thread`, init-logd
`Thread`) to procmgr in the first `procmgr_labels::REGISTER_INIT_TEARDOWN`
round, so procmgr's death observers are bound before real-logd can release
init-logd. After the handover reply (svcmgr replies immediately, then reads the signed recipes of
`/system/config/svcmgr/services/`, binds the endowed substrate bind-only, and
launches every defined-but-unparked service — `logd`, the `timed` and
`pwrmgr` providers, `entropyd`, and `terminal` on a normal boot, plus any staged test
recipes such as `svctest.svc` and the co-staged
`crasher.svc`, `crasher-worker.svc`, `crasher-boot.svc` and `crasher-once.svc` restart fixtures),
init streams
every reclaimable Memory cap it solely owns (ELF segments, user stack pages, `InitInfo` pages, the
bootloader/bundle reclaim ranges, and the
boot-module ELF sources) in further `REGISTER_INIT_TEARDOWN` rounds, sends
`INIT_TEARDOWN_DONE`, then
`sys_thread_exit`s. The usable-RAM prefix init consumed or forwarded at
`finalize_memmgr` (already memmgr's), apart from the one page named below, and
the firmware read-only caps (RSDP/ACPI/DTB) and the persistent-store cap are excluded; the
usable-RAM tail init did not forward in memmgr's bootstrap round, the free remainders
`MemoryAlloc` abandoned while carving bootstrap arenas, and the page
`MemoryAlloc` gave before `finalize_memmgr` for the spawned services'
`SERAPH_LOG` entries, when the log-level configuration set a level
([init bootstrap](../services/init/docs/bootstrap.md#log-levels) § Log levels),
are donated with the set above. That page is consumed but not memmgr's: init
does not forward it, so the reap is its only route to memmgr's pool. init's own
bootstrap backing — its own `CSpace`'s fund, its endpoint and log-thread
retype slabs, and the offset-mapped IPC buffer and log-thread stack/IPC — is
not in this set:
it lives in a single contiguous arena Memory cap that init forwards to
memmgr as an in-use run at bootstrap (`finalize_memmgr`), so those pages
are already accounted in memmgr's pool and never reach the reap route.

Procmgr binds a death-EQ observer on **both** init threads (main + init-logd) and reaps only once
both have exited — init is threadless. The main thread exits at the end of init's Handover stage,
but init-logd keeps serving the master log endpoint until the svcmgr-launched real-logd pulls its
handover, so it outlives main; reclaiming init's address space while a thread still runs in it would
fault that thread. On the last death procmgr tears down init's kernel objects in order (Threads →
AddressSpace → donate Memory caps to memmgr → revoke and delete its CSpace capability). Init sent
procmgr these capabilities, so the kernel's reaper tears the objects down after procmgr's deletes
have returned, in the order of the deletes ([capability-model.md §
Auto-reclaim](capability-model.md#auto-reclaim)). Procmgr's CSpace capability is the last reference
to init's CSpace (the kernel keeps none once init runs; see [capability-internals.md § Initial
CSpace Population](../core/kernel/docs/capability-internals.md#initial-cspace-population)), so its
deletion ends the CSpace, whose teardown releases every cap init still holds: the remaining root
caps (see [Kernel → init](#kernel--init)), the endpoints init created, its caps on the kernel
objects it created for memmgr and procmgr, the intermediate caps it derived, and the bootstrap-arena
Memory caps it forwarded to memmgr. Releasing a cap is a delete, not a revoke: what other processes
derived from it is reparented and survives, and an object another holder still references (memmgr's
arena copies, devmgr's hardware derivations, the memmgr and procmgr kernel objects) stays alive; the
RAM runs init moved to memmgr hold no slot in init's CSpace. An `owns_memory` Memory object whose
last reference sat in init's CSpace would free into the sealed buddy; none does, since init forwards
or donates every page it owns to memmgr's pool, which holds an `owns_memory` cap on each (the
all-RAM-accounted identity of [userspace-memory-model.md § Ownership
Boundaries](userspace-memory-model.md#ownership-boundaries) checks it). The one init residue is the
kernel-direct page-table nodes behind its bootstrap mappings, which stay consumed after init's
AddressSpace is gone, an accepted cost owned by [memory-internals.md § Page Table Node
Ownership](../core/kernel/docs/memory-internals.md#page-table-node-ownership). On riscv64 init maps
the console UART through its boot Mmio capability, whose object records that mapping and holds a
reference on init's AddressSpace ([capability-model.md § Mmio](capability-model.md#mmio)); init-logd
deletes that cap as it exits after the handover, so procmgr's delete frees the AddressSpace and its
mappings on both architectures. Those mappings can still name the donated pages when memmgr receives
them, and the kernel refuses to retype a page any address space maps (see [capability-model.md §
Typed Memory](capability-model.md#typed-memory)). So memmgr keeps each donated run on its deferred
list, out of the pool it grants from, until no mapping names it
([memmgr/docs/memory-pool.md](../services/memmgr/docs/memory-pool.md#pool-ingest) § Pool Ingest).
procmgr waits for neither teardown. The procmgr-side protocol is specified in [procmgr IPC
Interface](../services/procmgr/docs/ipc-interface.md) § `REGISTER_INIT_TEARDOWN` and §
`INIT_TEARDOWN_DONE`.

After init's reap completes, svcmgr is the resident supervisor. See
[`services/svcmgr/README.md`](../services/svcmgr/README.md).

---

## Authority Boundaries Between memmgr and procmgr

memmgr and procmgr are sister tier-1 services with disjoint authority:

| Authority | Owner |
|---|---|
| RAM frame allocation and reclamation | memmgr |
| Per-process frame ownership tracking | memmgr |
| Process creation (ELF load, kernel-object allocation, ProcessInfo population) | procmgr |
| Process-death observation and notification | procmgr → memmgr |
| Process registry and lifecycle queries | procmgr |
| Service supervision and restart | svcmgr (post-init) |

Procmgr is itself a memmgr client. Its heap is backed by `REQUEST_MEMORY_CAPS`,
and its allocations for child kernel objects, ELF segments, stacks, TLS
blocks, and `ProcessInfo` pages come from the same path. Apart from the
boot-module ELF Memory caps (transient derived copies init lends for ELF
loading, consumed as read-only sources) and the Memory caps init streams to
it for the init-reap donation (forwarded to memmgr via
`DONATE_MEMORY_CAPS`), every Memory cap procmgr holds originates in memmgr.

Procmgr is the privileged caller for memmgr's ten procmgr-only labels
(`REGISTER_PROCESS`, `PROCESS_DIED`, `DONATE_MEMORY_CAPS`, `DELEGATE_ASPACE`, `MAKE_RESIDENT`,
`MAKE_PRIVATE`, `CAPTURE_CHUNKS`, `MARK_CHECKPOINT`, `MARK_NO_LEND`, `QUERY_RESIDENCY`).
No other service can mint or retire process badges against memmgr, or donate
Memory caps into its pool. See
[`memmgr/docs/ipc-interface.md`](../services/memmgr/docs/ipc-interface.md)
§ Badge Discipline.

---

## ProcessInfo / InitInfo Handover Discipline

Two handover surfaces carry the parent-to-child contract:

- **`InitInfo`** — kernel-populated, delivered to init at boot. Defined
  by [`abi/init-protocol`](../abi/init-protocol/README.md). Carries the entire
  initial CSpace layout, including platform resources only init needs.
- **`ProcessInfo`** — procmgr-populated for every process except init's
  raw-bootstrap set (memmgr and procmgr), whose `ProcessInfo` init
  populates.
  Defined by [`abi/process-abi`](../abi/process-abi/). Carries only
  what a single service or application requires.

Both structures separate three categories of information:

### Runtime fields (parent-chosen, per-process)

Fields that the parent picks per child, written into the handover page
at creation time. Examples:

- `ProcessInfo.ipc_buffer_vaddr` — procmgr picks the IPC-buffer VA per
  child.
- `ProcessInfo.stack_top_vaddr` / `ProcessInfo.main_tls_vaddr` — the
  per-process stack top and main-thread TLS block base, chosen by the
  creator via `shared/process-layout` (`main_tls_vaddr` is zero when the
  binary has no `PT_TLS`).
- `ProcessInfo.creator_endpoint_cap` — badged SEND back to the parent's
  bootstrap endpoint, distinct per child, from the create's cap[1] or a
  `CONFIGURE_CREATOR` before the start; `creator_rounds` names the rounds
  protocol the parent serves on it.
- `ProcessInfo.memmgr_endpoint_cap` — badged SEND on memmgr's endpoint,
  identifying this process; minted by `REGISTER_PROCESS` per child.
- `ProcessInfo.procmgr_endpoint_cap` — badged SEND on procmgr's
  endpoint, for process-lifecycle queries.
- `ProcessInfo.log_send_cap` — badged SEND cap on the log endpoint
  of the child's tree, the master one or its session's (§ Tree
  Attributes), minted by procmgr per child via
  `cap_derive_badge(source, RIGHTS_EP_SEND, process_badge)`.
  The cap's kernel-attached badge equals procmgr's process badge, a
  client badge (kind 0, no rights) over 48 random bits of identity
  (a session's service's is of logd's session-service kind over the
  same identity),
  which is also the death-EQ correlator procmgr binds and the
  correlator of the death entry procmgr posts to logd's death queue
  (logd evicts the slot of that exact badge and the live slot of its crash report). Identity is
  reconciled across the three views without any auxiliary
  mapping.
- `ProcessInfo.sched_control_cap` — baseline `SchedControl` cap covering the
  band the spawner assigned (`[1, band_max]`, from the create label's
  `CREATE_BAND_MAX` field; default is a copy of the creator's own band).
  procmgr derives it from its baseline (delivered by init) into the child's CSpace
  (`SYS_CAP_DERIVE` with a range): no child's band reaches the baseline's top, `MEMMGR_PRIORITY`. A
  child with a zero slot holds no scheduling authority and cannot create a thread above the floor.
- `ProcessInfo.initial_priority` — the level the creator placed the child's
  initial thread at (the create label's `CREATE_PRIORITY` field, defaulted
  and validated by procmgr against the creator's band). Always within the
  child's own band, so the runtime can create further threads at the same
  level via `SYS_CAP_CREATE_THREAD`'s scheduling arguments.
- `InitInfo.memory_base`, `InitInfo.memory_count` — chosen
  by the kernel per init invocation.

### Handover-page addresses (creator-chosen, register-delivered)

The handover page itself (`ProcessInfo`, or `InitInfo` for init) cannot
record its own address — that address is what locates the page. The
creator draws it per-process from a fixed randomisation window (ASLR,
[#39](https://github.com/kottlerg/seraph/issues/39); procmgr/init via
[`shared/process-layout`](../shared/process-layout/README.md), the kernel via
`choose_init_layout` for init)
and delivers it to the child in the entry register (`rdi`/`a0`); the
child's `_start` takes it as its argument. The stack, TLS, and
IPC-buffer VAs are likewise creator-drawn but travel as the runtime
`ProcessInfo` fields above. No
handover *address* is an ABI constant; the ABI crates declare only policy
bounds (`DEFAULT_PROCESS_STACK_PAGES`, `MAX_PROCESS_STACK_PAGES`,
`PROCESS_MAIN_TLS_MAX_PAGES`, `INIT_STACK_PAGES`, `INIT_INFO_MAX_PAGES`).

### CSpace slot conventions

The `ProcessInfo` page also names the well-known CSpace slots that the
parent populates (see
[`abi/process-abi/README.md`](../abi/process-abi/README.md) §"Fixed
CSpace slot conventions"). These are slot indices, not VAs.

---

## Steady-State Process Creation

After bootstrap, every process is created by procmgr. The flow:

1. **Caller IPC.** A service (init, svcmgr, devmgr, vfsd) sends
   `CREATE_PROCESS` (or `CREATE_FROM_FILE`) to procmgr; a process that starts an app's entry
   sends `CREATE_FROM_APP` (§ Creation from an App).
2. **Procmgr → memmgr.** Procmgr calls `memmgr.REGISTER_PROCESS` and
   receives a badged SEND cap identifying the new process; every later
   allocation for the child uses it.
3. **Procmgr verify and parse.** Procmgr copies the signed object into
   frames only it maps and verifies it against the trust store under the
   name the caller gave
   ([procmgr IPC interface](../services/procmgr/docs/ipc-interface.md#image-verification)
   § Image Verification); a refusal replies `SIGNATURE_REFUSED` and
   creates nothing. It then validates the verified ELF's headers and
   checks the release its `.note.seraph.release` note declares, refusing
   with `RELEASE_NOT_SERVED` a binary of a release the image does not
   serve ([abi/process-abi/README.md](../abi/process-abi/README.md)
   § Release note), draws the image load bias, and computes the segment layout
   and relocation plan (PIE; see
   [userspace-memory-model.md](userspace-memory-model.md) "Image
   Placement").
4. **Procmgr kernel-object allocation.** Procmgr creates the new
   process's `AddressSpace`, `CSpace`, and `Thread` via the
   `cap_create_*` syscalls.
5. **Procmgr → memmgr (frames).** Procmgr requests Memory caps from
   memmgr to back the child's stack, IPC buffer, `ProcessInfo` page,
   argv/env region, TLS block, and the ELF segments it loads itself (step 6). These calls go over
   the child's badged
   SEND cap returned by `REGISTER_PROCESS` (step 2), so memmgr accounts
   the frames against the child's per-process record from allocation.
6. **Procmgr maps + populates the child.** A demand-paged child that may share its image (its
   creator did not set `CREATE_PRIVATE_IMAGE` and it is not pinned) attaches the ELF segments
   that are not writable (text and read-only data) shared from its binary's image object, a
   memmgr memory object procmgr seals once per binary on its image store and releases with the
   last instance ([procmgr README](../services/procmgr/README.md#image-sharing) § Image
   Sharing). A create from an app may take the verified body itself from a copy procmgr keeps
   between creates, in place of the file's read (§ Image Sharing there, Retained bodies). Procmgr
   stages each other ELF segment's frames (every writable segment, and every
   segment of a private or pinned image) through a transient procmgr-side scratch mapping,
   copying the segment bytes and applying the image's relocations, then
   maps the frames into the child's address space at procmgr-chosen VAs
   and populates `ProcessInfo` (including `memmgr_endpoint_cap` from
   step 2 and the procmgr/log endpoints).
7. **No ownership transfer.** Every frame of the child's own and every kernel-object retype
   slab is requested on the child's badged memmgr cap, so memmgr accounts
   it to the child's record from the moment it leaves the pool; procmgr
   deletes its transient slots after mapping, and `PROCESS_DIED` reclaims
   the set (see
   [`memmgr/docs/ipc-interface.md`](../services/memmgr/docs/ipc-interface.md)). An attachment
   of the image object charges the child its full size, as if the pages were its own, while the
   object's frames stay on the image store's record until the last instance's teardown releases
   the object
   ([memmgr memory-pool.md](../services/memmgr/docs/memory-pool.md#memory-objects) § Memory
   objects).
8. **Procmgr replies to caller.** `CREATE_PROCESS` returns the badged
   process handle and a thread cap to the original caller, as `CREATE_FROM_FILE` does;
   `CREATE_FROM_APP` returns a launcher handle alone (§ Creation from an App).
9. **Caller sends `START_PROCESS`.** Procmgr runs `thread_configure` +
   `thread_start`; the child's std `_start` registers its IPC buffer,
   bootstraps the heap by calling `REQUEST_MEMORY_CAPS` on its own
   `memmgr_endpoint_cap`, registers for memmgr's memory-pressure signal
   (`REGISTER_PRESSURE`), and enters `main()`.

A process created via `CREATE_PROCESS` is suspended until
`START_PROCESS`; the heap-bootstrap step (9) only runs after the caller
has finished injecting any additional capabilities.

Unless the caller sets `CREATE_PINNED`, procmgr delegates the child's
`AddressSpace` to memmgr (`DELEGATE_ASPACE`) and binds the initial thread's
virtual-memory fault handler to memmgr, the default demand-paging pager, before replying;
see [Fault Handling](fault-handling.md). For every child, pinned or not, it binds
the initial thread's exception handler to its crash endpoint
([Fault Handling § Crash Reports](fault-handling.md#crash-reports)).

Each thread the child's runtime spawns later registers itself with procmgr before it runs its code
(`REGISTER_THREAD`), handing procmgr a cap of itself, so procmgr holds every thread of the process
for a debugger and the crash service, and binds that thread's exception handler under a badge of
its own. procmgr drops the thread when it exits or the runtime's reclaim of it revokes the cap, and
releases every registered thread at the process's teardown
([procmgr IPC Interface](../services/procmgr/docs/ipc-interface.md) § Label 22: `REGISTER_THREAD`;
[runtime/ruststd/README.md](../runtime/ruststd/README.md) § Thread registration).

---

## Creation from an App

Implementation status: `CREATE_FROM_APP`, its launcher-handle reply, the identity it records and
`QUERY_IDENTITY`, and the start of a hidden entry on the session-creator capability, are implemented
([procmgr IPC interface](../services/procmgr/docs/ipc-interface.md) § Label 39: `CREATE_FROM_APP`, §
Label 40: `QUERY_IDENTITY`, § Session creator), and so are the view installer and the start's
refusal until the view is committed (§ Label 49: `MINT_VIEW_INSTALLER`, § Label 50: `INSTALL_VIEW`,
§ Label 2: `START_PROCESS`). The session's view service installs the views of the children a
leader's jobs launch ([services/viewd/docs/launch.md](../services/viewd/docs/launch.md)), and so is
`CREATE_UNSEALED` (§ Label 62: `CREATE_UNSEALED`); the view service admits an agent under its
creator's view (`INHERIT_VIEW`) and refuses its launch, and the agent's runtime answers its path as
its executable ([runtime/ruststd/README.md](../runtime/ruststd/README.md) § Spawning).

Every process of a session is created from an app's entry
([application-model.md](application-model.md) § Identity, § Launching). `CREATE_FROM_APP` names the
app's directory, an entry, and the root pin, identifier and seal hash the creator expects, which it
takes from the session's set; for an interpreted entry, the interpreter's directory and triple too.
procmgr verifies the seal in the app role against a record that chains to the expected root, and
refuses the create unless the identifier and seal hash equal what the creator passed; a record under
another root, or whose chain's prefixes exclude the identifier or a group, is passed over
([signing.md](signing.md) § Verification). It verifies the entry's executable, a program-role file
the seal names, and loads it as steps 2 to 7 of § Steady-State Process Creation do. It records on
the process its identity (root pin, identifier), its entry and its seal hash; an interpreted entry
runs its interpreter's executable, recorded as the script's app's identity via the interpreter.
procmgr refuses a hidden entry unless the creator's recorded identity is the app's own, or the
request comes on the session-creator capability carrying its hidden-entry right (§ Tree Attributes),
as sessiond's start of a server profile's leader will. A process of an app's own identity may also
start any program-role file of its own seal, the child recorded under that identity. Any process may
read its own identity, and a creator its child's, through `QUERY_IDENTITY`. procmgr holds no set and
decodes no manifest.

The reply is a launcher handle alone (§ Jobs and Job Control): no process handle and no capability
of the child's threads reaches the creator, so the recorded identity, the hidden-entry rule and the
own-program rule hold for the code procmgr loaded. No label a launcher is served installs a
namespace: a view installer, minted on the session-creator capability over a root the child's parent
chain reaches, installs the child's view (its root, working directory, bundle and granted table),
and procmgr refuses `START` of the child until that view is committed. The session's view service
is to hold that installer ([namespace-model.md](namespace-model.md) § Views). Code no key
signed is created only as an agent of its creator's identity, through `CREATE_UNSEALED`
([application-model.md](application-model.md) § Unsealed agents): procmgr admits it from a process
of an entry whose seal carries `runs-unsealed`, in a tree carrying the unsealed attribute
(§ Tree Attributes) and no job root, or from an agent of one, reads the file the creator walked
once, loads it private with no signature check, and records the creator's app on the agent,
flagged an agent, which `QUERY_IDENTITY` answers.

---

## Jobs and Job Control

Implementation status: implemented. The launcher handle, the job-control handle, `NARROW`, the
observation, the stop, the interrupt and a process's own SEND are built, a launcher being served
`START`, `DESTROY`, `QUERY` (with the identity), `CONFIGURE_PIPE`, `OBSERVE`, `LIST_CHILDREN`,
`DESTROY_CHILD`, `STOP`, `CONTINUE`, `INTERRUPT` and `NARROW`, and a job-control handle `STOP`,
`CONTINUE`, `INTERRUPT` and `OBSERVE`; and so are job ids, the verbs on a job and the job-root
capability ([procmgr IPC interface](../services/procmgr/docs/ipc-interface.md) § Messages,
§ Label 41: `STOP`, § Label 42: `CONTINUE`, § Label 43: `INTERRUPT`, § Label 44: `OBSERVE`,
§ Label 45: `NARROW`, § Label 46: `STOP_SELF`, § Label 47: `TAKE_EVENTS`, § Label 48: `EXIT_AS`,
§ Jobs, § Job root, § Label 52: `LIST_JOBS`, § Label 53: `DESTROY_JOB`).

A job is the set of processes started together for one task, kept whole by procmgr so that it can be
stopped, continued, interrupted and observed as one, with no process group, signal or foreground
process as a concept below the language runtimes
([architecture.md](architecture.md) § Project Goals).

- **Job ids.** procmgr keeps a job id on every process. A process created by a process that
  `CONFIGURE_TREE` marked a job root (a session's leader) draws a fresh one; every other process
  inherits its creator's. Re-parenting never changes a job id, so a job stays whole when its first
  process exits. No process can learn a job id: a job is reached only through a handle that names
  it. A job ends when its last process ends, and procmgr posts the job's end to its observers.
- **Handles.** `CREATE_FROM_APP` returns a launcher handle, whose rights are `START`, `DESTROY`,
  `QUERY` (with the identity), `CONFIGURE_PIPE` before the start, `OBSERVE`, `LIST_CHILDREN`,
  `DESTROY_CHILD`, `STOP`, `CONTINUE`, `INTERRUPT` and `NARROW`; it never carries
  `CONFIGURE_NAMESPACE`, `CHECKPOINT` or `DEBUG`, so it reaches neither the process's namespace nor
  its memory. A job-control handle carries `STOP`, `CONTINUE`, `INTERRUPT` and `OBSERVE`. `NARROW`
  is the only way to a narrower handle, and it never yields a job-root capability. Each verb acts
  on what its handle names: one process, or a whole job.
- **Jobs below a root.** The job-root capability is a kind of procmgr's main endpoint of its own,
  whose identity names one job root and whose two rights are `LIST_JOBS`, which lists the jobs whose
  first process the root created, each under an opaque key drawn per listing and with the pages of
  its processes, and `DESTROY_JOB`, which destroys every process of the job a key names; a key names
  no job id, and the destroy of a job that has ended is refused. procmgr mints it when
  `CONFIGURE_TREE` marks the job root, and returns it in the reply to the commit that sets the
  mark, to the marker alone; no other request mints one. sessiond uses it for its stop candidates
  ([session-supervision.md](session-supervision.md) § Stop Sources).
- **Observation.** `OBSERVE` binds an observer, an event queue, to which procmgr posts the end of
  what the handle names (an exit or a fault, a destroy, an interrupt's destroy, an end the process
  stated, the end of a job) with its cause and code, once, and each stop and continue with its cause
  only when the observer asks for them; a process takes a bounded number of observers. An observer
  that does not ask is posted one entry in its life, so a queue with an entry free for each such
  observer never drops an end.
- **Interrupt.** `INTERRUPT(code, default)` delivers an opaque code to the process's main thread as
  an upcall at any instruction. When the main thread cannot take it (no upcall class bound to it, or
  the thread not started or exited), procmgr applies the caller's default: destroy, stop, or none.
  Each process has a bounded queue of such events, which drops the oldest and counts the drops.
  procmgr knows no signal name; a runtime maps its standard's names onto codes. The upcall of a
  stopped process is posted as any other and delivered once the process is continued, since no
  thread of a held space returns to user mode: an interrupt never runs a stopped process's handler,
  and changes no hold (§ Stop, Capture and Dump Holds).
- **Stop as an address-space hold.** `STOP` is procmgr's hold of the process's address space and
  `CONTINUE` its release (`SYS_ASPACE_HOLD`, `SYS_ASPACE_RELEASE`): no thread executes a user
  instruction while the space is held, and no park is cancelled, so a call in flight completes and
  returns its outcome after the release
  ([syscalls.md](../core/kernel/docs/syscalls.md) § `SYS_ASPACE_HOLD` (71)). A stop, a capture
  and a crash dump share the kernel's one hold of the space as § Stop, Capture and Dump Holds
  describes.
- **A process's own SEND.** A process may stop itself (`STOP_SELF`), take the events queued for it
  (`TAKE_EVENTS`), and end with a stated end cause (`EXIT_AS`), which a runtime uses to end as
  another process it stood in for ended. procmgr ends it as its exit does (§ Process Death), its
  observers posted the stated cause and code, marked stated; where only an exit reason is read, a
  stated fault or kill reads as `EXIT_KILLED`.
- **Holders.** sessiond holds each leader's launcher handle and the leader's job-root capability; a
  leader holds the handles of the jobs
  it starts, and passes a job-control handle to whatever presents the job to a person (the PTY
  service from v0.3.0, [#150](https://github.com/kottlerg/seraph/issues/150)).

### Stop, Capture and Dump Holds

The kernel keeps at most one hold of an address space, refuses a second with `InvalidState`, and
records no holder: any holder of a cap with `RIGHTS_AS_HOLD` may release it
([syscalls.md](../core/kernel/docs/syscalls.md) § `SYS_ASPACE_HOLD` (71), § `SYS_ASPACE_RELEASE`
(72)). procmgr is the only holder of a process's space, since every space cap it hands out is
derived without `RIGHTS_AS_HOLD`. Three of its actions hold the space: a stop (`STOP`, `STOP_SELF`,
and `INTERRUPT`'s stop default), a capture (one `SNAPSHOT` or `CHECKPOINT`,
[procmgr IPC interface](../services/procmgr/docs/ipc-interface.md) § Label 33: `SNAPSHOT`), and a
dump (`HOLD_FAULTED`, § Label 64: `HOLD_FAULTED` there), which the crash service asks for while it
holds the fault the process is about to die of. procmgr takes the kernel's one hold for all three
and keeps, per process, which of them stands:

- `stop`: the cause of the stop that stands, or none;
- `capture`: whether a capture stands;
- `dump`: the dump that stands, or none: the dumper's thread, which the request carried, and the
  thread whose fault is dumped;
- `held`: whether procmgr's hold stands.

While no transition of the process is in flight:

1. `held` is true exactly when a stop, a capture or a dump stands, until the process ends.
2. procmgr asks the kernel to hold only a space it does not hold and to release only one it holds,
   so the kernel refuses none of procmgr's own calls.
3. A capture is refused `SPACE_HELD` only by another capture, and a dump only by another dump. A
   capture or a dump of a held process rides the hold and leaves it at its end.
4. None of a `CONTINUE`, a capture's end and a dump's end ends a hold another of the three still
   needs.
5. A stop during a capture or a dump takes no hold of its own: it is recorded and posted at once to
   the observers that asked for stops and continues, and the capture's end leaves the space held, so
   the process sees the stop begin when the capture ends.

Each event is planned from the state, makes its kernel call, if any, and then commits its new
state:

| Event | State | Kernel call | State after | Answer |
|---|---|---|---|---|
| capture begins | `capture` | none | unchanged | `SPACE_HELD` |
| capture begins | no `capture`, `held` | none | `capture` | the capture runs |
| capture begins | not `held` | hold | `capture`, `held` | the capture runs |
| capture ends | `stop` or `dump` | none | no `capture`, `held` | |
| capture ends | no `stop`, no `dump` | release | no `capture`, not `held` | |
| dump begins | `dump` | none | unchanged | `SPACE_HELD` |
| dump begins | no `dump`, `held` | none | `dump` | `SUCCESS` |
| dump begins | not `held` | hold | `dump`, `held` | `SUCCESS` |
| dump ends | `stop` or `capture` | none | no `dump`, `held` | |
| dump ends | no `stop`, no `capture` | release | no `dump`, not `held` | |
| stop | `stop` | none | unchanged | `SUCCESS`, no event |
| stop | no `stop`, `held` | none | `stop` | `SUCCESS`, stop event |
| stop | not `held` | hold | `stop`, `held` | `SUCCESS`, stop event |
| continue | no `stop` | none | unchanged | `SUCCESS`, no event |
| continue | `stop`, and `capture` or `dump` | none | no `stop` | `SUCCESS`, continue event |
| continue | `stop`, no `capture`, no `dump` | release | no `stop`, not `held` | `SUCCESS`, continue event |

A dump needs no end of its own: the crash service declines the fault it dumped, and the faulting
thread leaves the hold to its end, which ends the process
([syscalls.md](../core/kernel/docs/syscalls.md) § `SYS_ASPACE_HOLD` (71)). No other thread of the
process runs in between, so none sees the process half dead. procmgr checks the thread the dump
names once the space is held, and refuses a dump of one held at no fault, whose hold nothing would
end. The dump ends with the process living on in two cases: when the dumper's thread is destroyed
while the fault still stands, another handler holding it; and when the faulting thread is gone and
the held space has not ended, since a thread the process registered can run in another process's
space, which its declined fault ends instead. procmgr finds either when its reaper runs, before it
serves any request, and after a teardown, and releases the hold unless a stop or a capture needs it.
While a dump stands, procmgr refuses a debugger's attach (`ATTACH_PROCESS` with a watch), and it
refuses a dump of a process with a debugger, since the debugger would take the fault the dump waits
on and leave the hold standing.

A capture takes a process as it lives. When a thread of the process ends of a fault while the
capture reads it, declined by its handler under the hold, the capture fails `INVALID_BADGE`: the
process ended during it.

An `INTERRUPT` takes no transition of its own: its upcall is posted in any state and delivered
after the release, and its stop default is the stop event above, its cause the interrupt, applied
only when the process's main thread cannot take the upcall.

The transitions of one process are made one at a time: while one is between its plan and its
commit, the next waits for that commit, and no lock is held across the kernel call. A capture is a
transition when it begins and another when it ends, not across its reads, so a stop or a continue
during a capture waits for one transition at most. The kernel's hold returns once every thread of
the space has left its CPU, within the latency
[syscalls.md](../core/kernel/docs/syscalls.md) § `SYS_ASPACE_HOLD` (71) states.

procmgr answers a refused kernel call without changing the state. A hold refused because the space
ended answers `INVALID_BADGE`. A hold refused with `InvalidState`, by a hold procmgr did not take,
which none can be while `RIGHTS_AS_HOLD` stays procmgr's, answers `SPACE_HELD`. A release the
kernel refuses, of a space whose teardown began or that no hold holds, commits as made.

The process's end is its last transition. Once a destroy, an exit or a fault has marked the
process, no other transition of it begins: each is answered `INVALID_BADGE`. One in flight at the
mark commits, and the end waits for that commit. The end then takes the kernel's hold of the space
for good, or keeps the one that stands: no `CONTINUE` and no end of a capture or a dump releases
it, so no thread of the process runs again
([services/procmgr/README.md](../services/procmgr/README.md#process-ends) § Process Ends). The
process's entry stays in the table until its teardown.

procmgr posts a stop or a continue to the process's observers that asked for them at its commit,
under the process table's lock, so each such observer receives them in the order of the
transitions. The teardown takes the observers in the critical section that takes the entry out of
the table, and posts the end to them after, so no stop or continue follows the end.

`STOP_SELF` arrives while its sender is parked in its call. procmgr holds the sender's space, then
replies; the kernel deposits the reply in the parked thread, which returns only after a release.
During a capture, the stop joins the capture's hold. After a stop that came first, nothing changes
and the stop's cause stays the first one's. Either way the sender returns after a `CONTINUE`.

---

## Tree Attributes

Implementation status: the session-creator capability is implemented, served the create labels, its
hidden-entry right and its view-installer right, and so is the view installer it mints ([procmgr IPC
interface](../services/procmgr/docs/ipc-interface.md) § Session creator, § Label 49:
`MINT_VIEW_INSTALLER`, § Label 50: `INSTALL_VIEW`), and so are `CONFIGURE_TREE`'s rounds and commit
with the job-root mark, the no-opt-out mark and the unsealed mark (§ Label 51: `CONFIGURE_TREE`),
the private-image attribute (`CREATE_PRIVATE_IMAGE`), the session mark and the full pool status and
service registry it withholds, and the anchor set, which procmgr builds on `TRUST_EXTEND` and
sessiond asks for each session's tree whose profile's `trust` rule names the machine scope (§ Label
57: `TRUST_EXTEND`; [Session Supervision](session-supervision.md) § The machine scope).

A tree attribute is a value procmgr keeps for a process and gives every process that process
creates, so it holds for a whole process tree; the job-root mark alone is the marked process's own
and passes to no process it creates (§ Jobs and Job Control). Only the holder of the session-creator
capability sets one, and only on a process it created through that capability. The session-creator
capability is a kind of procmgr's main endpoint, minted only on a create flag from a fatal service
or the un-badged creator (init, devmgr, vfsd and svcmgr; svcmgr sets it on its own cap, for
sessiond); its rights are minting a view installer, starting a profile's hidden entry,
`CONFIGURE_TREE` and `TRUST_EXTEND`.

- **At the create**, the attributes that must hold from the process's first instruction: the anchor
  set, given through `TRUST_EXTEND` at `CREATE_FROM_APP` so that procmgr verifies the leader against
  the boot store and that set; the session mark, which procmgr sets on every process created on the
  session-creator capability, or on a tree creator, which is served as it, and which every process
  of the tree inherits (`TreeAttrs::session`): procmgr registers each process without the mark
  with memmgr's full pool-status right (`REGISTER_POOL_STATUS`) and each with it without, so a
  session's processes read the level and the draw room's state (`QUERY_PRESSURE`) and not the
  machine's memory shape (`QUERY_POOL_STATUS`;
  [memmgr IPC interface](../services/memmgr/docs/ipc-interface.md) § Label 40), and mints the
  service registry (`ProcessInfo.service_registry_cap`) only for a process without it, so a
  session's processes find the wall clock by the named capability `timed` alone
  ([abi/process-abi/README.md](../abi/process-abi/README.md)); and the private-image attribute
  (`CREATE_PRIVATE_IMAGE`), under which no process of the tree attaches a shared image of its text.
  The private-image attribute is a create flag because the create loads the process's image: the
  choice between the image object's shared text and a private copy is made when the text is
  mapped, before any round of `CONFIGURE_TREE` could reach the process, so a later mark would
  hold for the tree's other processes and not for the leader itself.
- **Through `CONFIGURE_TREE`**, between the create and the start, in bounded rounds ended by a
  commit and refused after the start or outside the tree: the job-root mark, whose commit returns
  the job-root capability (§ Jobs and Job Control); the no-opt-out mark (`TREE_NO_OPT_OUT`), under
  which procmgr refuses `DECLARE_NO_DEBUG` and `DECLARE_NO_CORE` (`UNAUTHORIZED`) to every
  process of the tree, a session's profile having denied the opt-out from debug and core
  (`debug_opt_out = no`); the unsealed mark (`TREE_UNSEALED`), under which a process of the tree
  other than its job root may create agents (`CREATE_UNSEALED`), a session's profile having
  allowed unsealed code (`unsealed = yes`); and the log source.
- **The per-tree log source.** procmgr mints each process's `log_send_cap` from its tree's log
  source: a session's leader and services from the session's source, which sessiond configures, and
  every other process of a session from its creator's. A process outside every session is minted
  from the master source. For a process created on a session creator or a tree creator, procmgr
  leaves `log_send_cap` empty at the create, installs it at `START` from the source a committed
  `TREE_LOG_SOURCE` round of `CONFIGURE_TREE` states, the session's log endpoint or the master one,
  and refuses `START` (`LOG_SOURCE_UNSET`) before that round is committed, since it cannot take back
  a capability it copied into a child; sessiond states the master source for its configuration
  reader, which no session owns. A session's service is minted a badge of logd's session-service
  kind over its process badge, which logd shows as a service of the session. logd thereby tells from
  the endpoint a line arrives on whether a system service or a session sent it, and which session
  ([session-supervision.md](session-supervision.md) § Per-session endpoints).

---

## Process Death

A process dies when:

- Any of its threads calls `sys_aspace_exit` (the `std::process::exit` / `main`-return path,
  and a receive loop's fatal exit), carrying a voluntary exit code.
- It calls `sys_thread_exit` on its last thread (a thread completing).
- procmgr revokes and deletes its caps to the process's `Thread`, `CSpace`, and `AddressSpace` (the
  "kill process" pattern; see [`capability-model.md`](capability-model.md)
  §`"Kill process" pattern`).
- The last capability to its `CSpace` or `AddressSpace` is deleted and the object is freed: the
  kernel stops every thread bound to the object (retained exit reason `EXIT_KILLED`) before
  reclaiming it, so the process's threads cannot outlive either. An `AddressSpace` an Mmio
  capability's object records a mapping into is freed, and its threads stopped, only when that Mmio
  object is freed (see [`capability-model.md`](capability-model.md#mmio) § Mmio). A thread deleting
  the last capability to its own `CSpace` or `AddressSpace` is stopped by that same delete and never
  returns from it, unless another thread's syscall still pins the object, an Mmio capability's
  object records a mapping into that `AddressSpace`, or the capability came in a message or was
  derived from one that did: the delete then returns, and the stop follows when that syscall
  releases the object, that Mmio object is freed, or the kernel's reaper reaches the object.
- An unhandled fault of a thread's own access terminates its threads; an unhandled fault of a
  restartable syscall's copy of a user buffer fails that syscall instead (see
  [Fault Handling § Kernel Copies](fault-handling.md#kernel-copies)). When a crash service is
  registered, it receives the fault first, through the exception class procmgr binds, logs a
  report of the faulting process, and declines the fault, so the thread terminates with the same
  exit reason and the death flow below runs unchanged (see
  [Fault Handling § Crash Reports](fault-handling.md#crash-reports)). A page fault the pager
  declined for want of memory it may hold first, and resume when memory is freed, with no death.

Under the kill-process pattern and the `CSpace`/`AddressSpace` teardown, an object a concurrent
syscall is still using is freed only once that syscall is done with it, and a thread's teardown
reaches the IPC source it was parked on only while that source is live (see [Capability
Internals](../core/kernel/docs/capability-internals.md#storage-hybrid-radix-directory) § Storage:
Hybrid Radix Directory and
[thread-lifecycle-and-sleep.md](../core/kernel/docs/thread-lifecycle-and-sleep.md#dealloc_objectthread-drain-protocol)
§ `dealloc_object(Thread)` Drain Protocol, steps 7 and 10); an event that ends a wait (device IRQ
delivery, fault delivery, a death post) keeps that source live while it uses it.

### Exit reason

The kernel records a single **exit reason** at death, every value of which fits
32 bits, and delivers it whole, as the payload word of the death entry, through the
thread death-observer surface. It is a flat space partitioned into disjoint ranges, defined once in
`syscall_abi`. No exit code a process gives records a fault or kill reason: `sys_aspace_exit`
saturates its code into the voluntary range. The kernel records a fault reason only for a fault it
took, a run-limit fault included, and `EXIT_KILLED` only for a thread still running when an object
teardown stopped it. procmgr's teardown follows a process's own `EXIT_AS` (§ Jobs and Job Control),
which leaves every thread of it running, as well as a destroy, so a kernel-recorded `EXIT_KILLED`
does not show that the process was ended from outside. The reason procmgr posts for an end a process
stated by `EXIT_AS` is the process's own statement and never a fault reason: a stated end other than
a voluntary exit is posted as `EXIT_KILLED`, and the process's observers alone are told that the end
was stated
([procmgr's IPC interface](../services/procmgr/docs/ipc-interface.md#label-48-exit_as)
§ Label 48: `EXIT_AS`):

| Reason value | Class | Meaning |
|---|---|---|
| `0` (`EXIT_VOLUNTARY`) | Voluntary, clean | success — `sys_aspace_exit(0)`, `sys_thread_exit`, `ExitCode::SUCCESS` |
| `1 ..= 0x0FFF` | Voluntary, code | `sys_aspace_exit(code)` via `encode_exit_code` (saturating); `std::process::exit(n)` / non-zero `ExitCode` |
| `0x1000 ..= 0x1FFF` (`EXIT_FAULT_BASE + vector` on x86-64, `EXIT_FAULT_BASE + cause` on riscv64, or `EXIT_RUN_LIMIT`, `EXIT_FAULT_BASE + 0x100`) | Fault | unhandled CPU/VM fault or run-limit fault; kernel-terminated |
| `0x2000` (`EXIT_KILLED`) | Killed | recorded by the kernel as the retained reason of a thread stopped by its `CSpace`/`AddressSpace` teardown (that stop posts no death event; an observer bound afterwards receives the retained reason through the bind); posted by procmgr to a death relay and an end queue for a process a destroy stopped, and for a process that ended itself by `EXIT_AS` with a cause other than `OBSERVE_CAUSE_EXITED` or a code above `0x0FFF` (`ExitAsRequest::exit_reason`) |

The address space's death surface is the process's terminal-end surface. A process ends at the first
terminal end of any of its threads, a terminal fault or a `sys_aspace_exit`, whichever thread makes
it; the kernel has no notion of a main thread. `sys_aspace_exit` from any thread records the encoded
reason (zero for `exit(0)`) as the address space's terminal end, as a terminal fault does (the first
end wins, and a later one changes nothing), and as the calling thread's exit reason; it then posts
the reason to that thread's death observers (a supervisor that bound the thread), and to the
address space's death observers when this end is its first: procmgr's observer, which reaps the
process whichever thread ended it, and a supervisor's. The address-space post walks the observers
the kernel read when it recorded the end, without touching the address space, and the address
space's teardown waits until the calling thread runs on no CPU, so procmgr's reap on the first post
cannot free what the later post reads. procmgr folds the two posts of a main thread's end into one
reap, and gives the process one reason whichever post it takes first: the address space's end once
the space has ended, else the main thread's (a `sys_thread_exit` of the main thread ends no address
space), read at the first `QUERY_PROCESS` that finds the process ended, which fixes it, or else at
the reap or destroy. Its reap, `QUERY_PROCESS`, a destroy, the death relay, the end queue and logd
all carry it. The kernel only *notifies*; it does not enumerate or stop sibling threads at that
point — they are stopped when procmgr's cap-revoke teardown below deletes the process's `CSpace`
(every thread bound to it is stopped before its storage is reclaimed, wherever their thread caps are
held) and reaped through their own thread caps. `sys_thread_exit` ends the calling thread alone and
posts only its thread observers. `ExitStatus::success()`/`code()` decode the reason on the consumer
side; std's `Child::wait` and `try_wait` return the one reason procmgr posts to the child's death
relay and bind no thread, since a thread's own end is the process's only when it is the first. This
is a Seraph-native encoding, not POSIX: codes are not 8-bit `WEXITSTATUS`-truncated and faults are
native fault classes, not signals. See
[`core/kernel/docs/syscalls.md`](../core/kernel/docs/syscalls.md) § `SYS_ASPACE_EXIT`.

The death-notification flow:

1. **Procmgr observes.** Procmgr's existing supervision path detects
   the death (a death notification on the child's main thread, an
   address-space death notification for the first terminal end, a terminal fault or an exit, of
   any thread,
   or an explicit `DESTROY_PROCESS` or `DESTROY_CHILD` teardown, which
   takes every process below the destroyed one too, see
   [`procmgr/docs/ipc-interface.md`](../services/procmgr/docs/ipc-interface.md#process-tree)
   § Process Tree). It marks the process at once and tears it down on a thread of its own, after
   every process below it, so a destroy's reply comes before the steps below. When one of its death
   queues was full and a post was dropped, procmgr recovers the
   main-thread deaths from the kernel's thread states, and the
   address-space terminal ends from each address space's retained
   terminal-end reason (see
   [services/procmgr/README.md](../services/procmgr/README.md) § Process
   table and death queues).
2. **Procmgr → memmgr.** Procmgr sends `PROCESS_DIED` to memmgr carrying
   the dead process's memmgr badge in `data[0]` (the badged cap is not
   transferred; procmgr deletes its copy afterwards). The badge identifies
   which per-process record memmgr reclaims (see
   [`memmgr/docs/ipc-interface.md`](../services/memmgr/docs/ipc-interface.md)
   § Label 4). For a child created with `CREATE_DMA_HOLD` that was started,
   procmgr holds this step back after the teardown, however the child died,
   until the creator sends `RELEASE_HOLD` on the child's release token, the
   third cap of the create reply and the only cap procmgr serves it on;
   until then memmgr keeps the child's frames on its record, out of the free
   pool, and a creator that never releases leaves them there for the rest of
   the boot. Only a fatal service may create a child so (procmgr refuses the
   flag from any other creator). devmgr creates every DMA-capable driver so,
   and releases the hold only once it has confirmed the driver's device
   stopped its DMA (see
   [device-management.md](device-management.md#dma-safe-teardown) § DMA-Safe
   Teardown and
   [`procmgr/docs/ipc-interface.md`](../services/procmgr/docs/ipc-interface.md#label-3-release_hold)
   § Label 3).
3. **Memmgr reclaims.** Memmgr walks the per-process frame list and every
   demand-paged region's chunk table and inserts each Memory cap back into
   its free pool, except a frame another process can still reach (a
   capability to it, a kernel object retyped from it that
   another process still references, or another address space's mapping of
   it), which waits on memmgr's deferred list until a later recheck finds it
   unreachable (see
   [`memmgr/docs/memory-pool.md`](../services/memmgr/docs/memory-pool.md#reclamation)
   § Reclamation).
4. **Memmgr coalesces.** Each run joining the free pool merges with its
   adjacent free runs as it joins (a reverse-`memory_split`), to sustain
   `REQUIRE_CONTIGUOUS` success rates. See
   [`memmgr/docs/memory-pool.md`](../services/memmgr/docs/memory-pool.md)
   §"Coalescing".
5. **Procmgr clears its registry entry.** Independent of memmgr's
   reclamation; the procmgr-side process table releases its slot.
6. **Procmgr → logd.** Once real-logd has registered its death queue,
   procmgr posts the death entry `(exit_reason, process badge)` to it
   after the teardown; logd evicts the dead sender's slot. procmgr, not
   the kernel, is the source of logd's death events: nothing binds logd's
   queue as a death observer (see
   [`procmgr/docs/ipc-interface.md`](../services/procmgr/docs/ipc-interface.md)
   § `REGISTER_DEATH_EQ`).
7. **Procmgr → relay, end queue, children.** After the teardown and the
   reclaim, procmgr posts the process's end once to the death relay its
   creator passed (`CREATE_DEATH_RELAY`) and to the end queue the process
   registered (`REGISTER_END_QUEUE`). The children of a process that exited
   or faulted take its parent as theirs, or are destroyed when it was
   created contained (see
   [`procmgr/docs/ipc-interface.md`](../services/procmgr/docs/ipc-interface.md#process-tree)
   § Process Tree).

Memory caps the dead process held in its CSpace become unreachable when
procmgr's teardown revokes and deletes the child's `CSpace`; a copy the
process moved or derived into another `CSpace` outlives it, except a copy of a
grant the process took through a charge-only node handle, which memmgr revokes
at the death. Memmgr's
intermediary derivations (retained at allocation time
per the derive-twice pattern) are unaffected and are what the
reclamation step inserts back into the free pool.

---

## Death of memmgr or procmgr

memmgr and procmgr are in the core set: neither is restarted, and the
death of either is system death: their death observers post to the
core-death queue, on whose entry the shutdown actuator, pwrmgr, powers
the system off at once: it logs and allocates nothing, and its one call on
a service is logd's flush barrier, for at most logd's stall bound
(`SINK_STALL_MS`, 1 s). Before svcmgr's
handover, a death during the service's own bootstrap rounds is init's
logged halt, and a later one hangs the boot with no line (see
[Supervision § Core Set and System
Death](supervision.md#core-set-and-system-death)).

---

## Out of Scope

Seraph has no `fork()`. A process is always created from an image by `CREATE_PROCESS`,
`CREATE_FROM_FILE` or `CREATE_FROM_APP` (§ Creation from an App), with the
capabilities its creator, or by design intent for a process created from an app the session's view
service, gives it and none inherited. A restore of a
process that quiesced for a checkpoint is such a creation too, from the same signed image, whose
memory takes the snapshot's bytes and whose capabilities are the new process's alone
([Checkpoint and Restore](checkpoint-restore.md)). The kernel implements no copy-on-write. memmgr,
as pager, may back pages of several address spaces from one immutable memory object and, in a
private attachment, gives a process its own copy of such a page when it first writes it; the pages
of an image that no relocation touches are shared this way between the instances of one binary, in
shared attachments, which no write copies. An attachment to a memory object conveys bytes, never
capabilities. Buffer handoff between processes moves or shares Memory capabilities over IPC.

The memory objects, the attachments and the copies are memmgr's
([services/memmgr/docs/memory-pool.md](../services/memmgr/docs/memory-pool.md#memory-objects)
§ Memory objects), as is the copy a debugger's breakpoint gets the target of a page of a shared
attachment (`MAKE_PRIVATE`), and the image sharing procmgr's
([services/procmgr/README.md](../services/procmgr/README.md#image-sharing) § Image Sharing).

Userspace fault handling is specified as the pager protocol in [Fault Handling](fault-handling.md).
An unresolved fault is delivered to the thread's bound handler (for a page fault memmgr, the
default pager, unless the process was created `CREATE_PINNED`; for an exception, and for a page
fault memmgr forwards, procmgr's crash endpoint); a thread with no bound handler, whose handler
replies `KILL`, or whose fault episode is cancelled by destruction of the handler thread (deletion
of its last Thread capability), destruction of the handler endpoint while the fault is still queued
on it, or a later receive on the handler thread that passes its capability and headroom checks,
terminates, which surfaces through the normal process-death notification flow above. While an
address-space hold has the faulting thread, that termination, and the post to its observers, wait
for the release, except that an exception fault left unhandled ends the thread at once
([syscalls.md](../core/kernel/docs/syscalls.md) § `SYS_ASPACE_HOLD` (71)).

---

## Summarized By

[abi/init-protocol/README.md](../abi/init-protocol/README.md),
[abi/process-abi/README.md](../abi/process-abi/README.md),
[Memory Map Translation](../core/boot/docs/memory-map.md),
[Capability Subsystem Internals](../core/kernel/docs/capability-internals.md),
[Kernel Initialization Sequence](../core/kernel/docs/initialization.md),
[Memory Subsystem Internals](../core/kernel/docs/memory-internals.md),
[Scheduler Internals](../core/kernel/docs/scheduler.md),
[SMP Scheduling and Locking Invariants](../core/kernel/docs/scheduling-internals.md),
[Syscall Interface Specification](../core/kernel/docs/syscalls.md),
[Architecture Overview](architecture.md), [Boot Media](boot-media.md),
[System Bootstrap](bootstrap.md), [Capability Model](capability-model.md),
[Fault Handling](fault-handling.md), [Session Supervision](session-supervision.md),
[Supervision](supervision.md), [Testing](testing.md),
[Userspace Memory Model](userspace-memory-model.md),
[runtime/ruststd/README.md](../runtime/ruststd/README.md),
[services/crashd/README.md](../services/crashd/README.md),
[services/fixtures/program-modes/README.md](../services/fixtures/program-modes/README.md),
[services/fixtures/service-modes/README.md](../services/fixtures/service-modes/README.md),
[services/init/README.md](../services/init/README.md),
[init Bootstrap Stages](../services/init/docs/bootstrap.md),
[services/logd/README.md](../services/logd/README.md),
[logd IPC interface](../services/logd/docs/ipc-interface.md),
[services/memmgr/README.md](../services/memmgr/README.md),
[memmgr IPC Interface](../services/memmgr/docs/ipc-interface.md),
[memmgr Memory Pool](../services/memmgr/docs/memory-pool.md),
[services/procmgr/README.md](../services/procmgr/README.md),
[procmgr IPC Interface](../services/procmgr/docs/ipc-interface.md),
[services/svcmgr/README.md](../services/svcmgr/README.md),
[svcmgr IPC Interface](../services/svcmgr/docs/ipc-interface.md),
[Restart Protocol](../services/svcmgr/docs/restart-protocol.md),
[`.svc` Service Definitions](../services/svcmgr/docs/service-definitions.md),
[shared/elf/README.md](../shared/elf/README.md), [shared/log/README.md](../shared/log/README.md),
[shared/process-layout/README.md](../shared/process-layout/README.md)
