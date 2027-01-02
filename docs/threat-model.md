# Threat Model

The system's trust boundaries: for each, the attacker it faces, the assets it protects, what it
assumes, the mitigations in place, the fuzz targets and proof harnesses that cover it, and its gaps.

---

## Scope

This document is authoritative for the list of the system's trust boundaries, the attacker each one
is held against, and the inventory of each boundary's mitigations, coverage and gaps. It specifies
no mechanism: each mitigation is owned by the document it links, which stays authoritative for it,
and by the code it names. The trust boundaries are:

- the syscall interface, between a process and the kernel;
- IPC handlers, between a client and a service;
- disk images, between storage and the services that parse it;
- ELF loading, between an image's bytes and the process that runs it;
- the boot handover, between the bootloader, the kernel and init;
- devices, between a device or its driver and the rest of the machine;
- the boot chain's signatures, between storage and the code that runs;
- sessions and apps, between an app and the person, the owner and the other apps of its session;
- owners and provisioning, between the owners of one machine, and between the machine's
  configuration and sessiond;
- system sleep, between the kernel and what runs or reaches memory while it does not (design
  intent).

Each boundary's section names its **Attacker**, its **Assets**, its **Assumptions**, its
**Mitigations** with the files that implement them, its **Fuzz targets and proof harnesses**
(`cargo xtask fuzz` and `cargo xtask kani`, [testing.md](testing.md) § Fuzzing and § Bounded
verification), and its **Gaps**. A gap is a way the attacker can still reach an asset, or a part of
the boundary that no test or proof covers. § Attackers Out of Scope lists the attackers no section
is held against yet. The files a section's Mitigations and Fuzz targets and proof harnesses name
in backticks, each by its path from the repository root, and the files under a directory they
name, are the scope of the section's threat audit ([conventions.md](conventions.md) § Threat
audit); a mitigation that names no file, or that names one by its bare file name, is a defect of
this document.

Implementation status: every section is provisional until the hardening milestone, v0.13.0
([#686](https://github.com/kottlerg/seraph/issues/686)), audits the whole attack surface against
this document and removes this note. Until then a section records the boundary as the code on
`master` builds it; a mitigation or a coverage item named as planned, with its Issue, is design
intent, not yet implemented.

### System-wide assumptions

- Firmware, the bootloader once it runs, the kernel, init, memmgr and procmgr execute as built
  ([signing.md](signing.md) § Threat Model). Every other process is verified by procmgr before it
  runs, and runs only with the capabilities it was given.
- No attacker holds a private key the system's trust store trusts.
- The hardware behaves as its specifications state, apart from the microarchitectural channels
  § Syscall Interface lists and the device behaviour § Devices lists.

---

## Syscall Interface

Implementation status: provisional until v0.13.0
([#686](https://github.com/kottlerg/seraph/issues/686)).

**Attacker.** Any process, running code of its choice, with the capabilities it holds. It chooses
every syscall argument, the contents of its IPC buffer page and of every page it maps, and the
timing of its calls on any number of threads and CPUs.

**Assets.** The kernel's memory and control flow; every kernel object the process holds no
capability to, and every right a capability it holds does not carry; the register contents of every
thread it holds no capability to; the randomized kernel layout; the kernel's random state.

**Assumptions.** The CPU enforces privilege levels, page permissions and the supervisor access
controls below as specified.

**Mitigations.**

- Capabilities are the only access control: a process names a kernel object only through a
  capability slot of its own CSpace, a derived capability carries at most its source's rights, and a
  badge is set once and propagates unchanged ([capability-model.md](capability-model.md) § Rights
  and Attenuation, § Badges; `core/kernel/src/cap/`).
- A capability lookup's index bound, occupancy, generation, type and rights are enforced as data as
  well as by branch, so a mispredicted path resolves no object it should not
  ([capability-model.md](capability-model.md) § Capability Spaces, Bounded under speculation;
  `nospec::index_mask` in `core/kernel/src/cap/cspace.rs`, `pin_checked` in
  `core/kernel/src/syscall/mod.rs`, `core/kernel/src/arch/nospec.rs`).
- User memory is reached only through the fault-recovering copies of `core/kernel/src/uaccess.rs`,
  which open the SMAP window on x86-64 and `sstatus.SUM` on riscv64 for the copy alone, and through
  the direct map, at pages found in the address space's own tables (`copy_caller_memory`,
  `copy_user_bytes` and `pin_source_frames` in `core/kernel/src/mm/address_space.rs`); outside the
  copies' window the kernel can neither execute nor access user pages
  ([memory-model.md](memory-model.md) § Kernel Isolation — SMEP and SMAP;
  `core/kernel/src/arch/x86_64/cpu.rs`, `core/kernel/src/arch/riscv64/cpu.rs`). SMAP and `SUM` do
  not stop a kernel-half address, so every one of these copies takes its user side as a `UserSpan`
  (`core/kernel/src/mm/user_span.rs`), whose one checking constructor admits only a span that lies
  in the user range `[USER_VA_FLOOR, user_va_top())` and does not wrap, and clamps it as data
  against a mispredicted check. The type names the address space the span lies in, the caller's or a
  target's. The IPC buffer is checked once, as a page of that range, when
  `SYS_CAP_CREATE_THREAD` records it (`core/kernel/src/syscall/cap.rs`). `mm::user_page_range`
  (`core/kernel/src/mm/mod.rs`) checks the page range a memory syscall maps, unmaps, protects,
  harvests or reads through the same constructor.
- A thread runs in user mode with its own floating-point, SIMD and vector state, whatever the thread
  before it on the CPU left in the registers and their control words
  ([core/kernel/docs/scheduler.md](../core/kernel/docs/scheduler.md) § What Gets Saved and Restored;
  `core/kernel/src/sched/fpu_switch.rs`, `core/kernel/src/arch/x86_64/fpu.rs`,
  `core/kernel/src/arch/riscv64/fpu.rs`).
- No page is writable and executable at once, kernel image included, apart from the AP trampoline
  page while an application processor is started, at boot or after a stop
  ([memory-model.md](memory-model.md) § W^X Enforcement; `map_permissions` in
  `core/kernel/src/syscall/mem.rs`, `map_kernel_image`, `map_ap_trampoline` and
  `map_identity_page` in `core/kernel/src/mm/paging.rs`).
- The kernel's virtual layout is randomized, and no value the kernel emits carries a kernel virtual
  address; the accepted residual is the descriptor-table registers on an x86-64 CPU without UMIP
  ([Kernel Cross-Boundary Disclosure Inventory](../core/kernel/docs/cross-boundary-disclosure.md);
  the bootloader chooses and applies the layout, `choose_kaslr_layout` and
  `step5d_apply_kaslr_slide` in `core/boot/src/main.rs`).
- On x86-64 the kernel enumerates the running CPU's exposure to each transient-execution class at
  the user-to-kernel boundary and applies the entry and exit controls it selects; a class the
  selection leaves open is logged as vulnerable
  ([core/kernel/docs/transient-execution.md](../core/kernel/docs/transient-execution.md);
  `core/kernel/src/arch/x86_64/vulnerability.rs`, `core/kernel/src/arch/x86_64/mitigation.rs`).
- Kernel stacks have guard pages, and a supervisor shadow stack checks every kernel return whose
  address was in memory: on x86-64 a CET one, where the CPU reports `CET_SS` and no
  transient-execution control the kernel selected rewrites a return, and on riscv64 a Zicfiss one,
  where every hart has the extension and the firmware grants it
  ([core/kernel/docs/return-address-integrity.md](../core/kernel/docs/return-address-integrity.md);
  `core/kernel/src/mm/stack_guard.rs`, `core/kernel/src/arch/x86_64/shadow_stack.rs`,
  `core/kernel/src/arch/riscv64/shadow_stack.rs`).
- `SYS_GETRANDOM` is draw-only and forward secret across the boundary, and the one path that adds to
  the entropy pool needs an `EntropyControl` capability carrying `Contribute`
  ([core/kernel/docs/entropy.md](../core/kernel/docs/entropy.md) § Scope and threat model;
  `core/kernel/src/syscall/entropy.rs`). Its output is fresh, each call its own squeeze and ratchet;
  the kernel's small draws for identifiers come from a per-CPU buffered block, whose undrawn bytes,
  at most 136 per CPU, a compromise of the generator's state exposes, and nothing drawn before it.

**Fuzz targets and proof harnesses.** The `proofs` module of `core/kernel/src/mm/user_span.rs`
proves, for every address, length and user-half top, that the constructor admits exactly the spans
in the user range, unchanged, that its clamp passes no span above the top, and that every part taken
of a span or of the IPC buffer page lies in it ([testing.md](testing.md) § Bounded verification);
CI's `kani` jobs run them. No fuzz target drives a syscall, and no proof harness covers a syscall's
other argument checks or a capability lookup.

**Gaps.**

- On riscv64 the data bounds of the capability lookup are the only transient-execution defence: the
  RVA23 floor defines no speculation control
  ([core/kernel/docs/transient-execution.md](../core/kernel/docs/transient-execution.md) § Scope).
- The x86-64 transient-execution controls are not yet validated on affected hardware
  ([#1123](https://github.com/kottlerg/seraph/issues/1123)), and the CET shadow stack not on AMD
  parts or bare metal ([#1124](https://github.com/kottlerg/seraph/issues/1124),
  [#1160](https://github.com/kottlerg/seraph/issues/1160)). The riscv64 shadow stack has run only
  under QEMU's TCG, which does not enforce that a shadow-stack access stays in a shadow-stack page.
- Cache-based side channels outside the transient-execution classes, frequency-scaling channels and
  Rowhammer are accepted and unmitigated ([capability-model.md](capability-model.md)
  § Microarchitectural Isolation).

---

## IPC Handlers

Implementation status: provisional until v0.13.0
([#686](https://github.com/kottlerg/seraph/issues/686)).

**Attacker.** A process holding a SEND capability on a service's endpoint, running code of its
choice: a program, or a service compromised through another boundary. It chooses the label, the data
words, the capabilities a message carries and the memory it lends; it cannot choose the badge the
server receives. The same attacker can sit on the server side of a call a trusted process makes (a
file server answering devmgr), and then chooses the reply: its label, its data words, the
capabilities it carries, and whether and when it comes.

**Assets.** The service's memory, state and availability to its other clients; the capabilities it
holds; the objects and data of its other clients. For a fatal service (memmgr, procmgr, svcmgr,
devmgr and vfsd), whose death is system death, the availability of the whole system
([supervision.md](supervision.md) § Fatal Services), and likewise for a filesystem driver that can
serve the root (§ Disk Images).

**Assumptions.** The kernel delivers messages and badges as § Syscall Interface states. Every
service executes as built, since procmgr verified it.

**Mitigations.**

- A message is a label, at most `MSG_DATA_WORDS_MAX` data words and at most `MSG_CAP_SLOTS_MAX`
  capabilities, copied by the kernel from the sender's registers or IPC buffer page into the
  receiver's: a received message does not change under the server ([ipc-design.md](ipc-design.md)
  § Message Format; `read_data_words`, `deliver_data_words` and `transfer_caps` in
  `core/kernel/src/syscall/ipc.rs`).
- A capability a client sends does not let it choose how long a server's thread works in the kernel,
  the two costs the gaps below name apart. What was derived from the capability moves with it at no
  cost; the receives made through a sent Receive capability end in the sender's thread before it
  sends; and an object whose last capability had been sent is torn down by the kernel's reaper when
  its maker sized it, not by the thread that deletes the capability
  ([capability-model.md](capability-model.md) § Auto-reclaim; [ipc-design.md](ipc-design.md) §
  Endpoints; `core/kernel/src/cap/reaper.rs`). ktest's `unit/sent_children.rs`, `unit/sent_payer.rs`
  and `unit/reaper.rs` measure it.
- A server identifies a client by the kernel-delivered badge, which only the server and its trusted
  minters choose, and gates its privileged labels on that badge's kind and rights; an un-badged
  source stays with the server and its trusted minters ([capability-model.md](capability-model.md) §
  Badges). A partition's block-device badge, for example, bounds every transfer to the partition
  (`Grants::admit_transfer` in `shared/blk-server/src/transfer.rs`).
- sessiond checks every request against its endpoint's constant table before any handler runs,
  through the request gate (`ipc::gate`, `shared/ipc/src/gate.rs`; `sessiond_labels::SERVICE_TABLE`
  on its service endpoint, `SHUTDOWN_TABLE` on its shutdown endpoint, `STOP_TABLE` on its stop
  endpoint, `RESOLVE_TABLE` on its resolve endpoint; `services/sessiond/src`,
  `services/sessiond/table/src`): a request whose label, badge kind, rights, word count or
  capability count no row admits is refused with one reply, and its capabilities deleted, so a label
  of one endpoint sent on another is refused as one it does not serve
  ([ipc-design.md](ipc-design.md) § Request Contract).
- A creator that serves its child's bootstrap rounds checks each request on the round endpoint
  through the same gate against `ipc::bootstrap::TABLE`, which admits the one request of the
  protocol alone. A request on any badge but its child's is answered with no round and costs the
  child nothing: the creator goes on waiting for the child, to the same deadline (init, devmgr,
  svcmgr and std's `Command` through `ipc::bootstrap::serve_round_until`,
  `shared/ipc/src/bootstrap.rs`; vfsd and sessiond in their own round code, `bootstrap_loop` in
  `services/vfsd/src/worker.rs` and the `answer` functions of `services/sessiond/src/view.rs` and
  `services/sessiond/src/statement.rs`).
- init-logd, which serves the master log endpoint until real-logd takes it over, checks each request
  through the same gate against `ipc::init_log::TABLE`: real-logd's rows, so a badge real-logd makes
  no sender slot for gets none that the handover would pass on. The handover's two labels are served
  on an endpoint of its own (`ipc::init_log::HANDOVER_TABLE`), on which only init, svcmgr and
  real-logd hold a capability, so nobody who can send a log line can drain init-logd or end it, and
  no sender's messages stand ahead of real-logd's calls. What one message and one sender write to
  the console is bounded, so a sender cannot keep init-logd's one thread from the others
  (`services/init/src/logging.rs`;
  [handover-protocol.md](../services/logd/docs/handover-protocol.md) § Waiting for real-logd,
  § Console budget).
- A service that serves one endpoint from a pool of threads, as procmgr and devmgr do, gives the
  pool its table, and the pool's worker hands its handler an admitted request alone
  (`shared/recv-pool/src/lib.rs`).
- svcmgr, pwrmgr, timed and crashd check every request through the same gate before any handler
  runs: svcmgr's service endpoint against `svcmgr_labels::TABLE` (`services/svcmgr/src/main.rs`) and
  its stop endpoint against `svcmgr_labels::STOP_TABLE` (`services/svcmgr/src/stop.rs`),
  pwrmgr's against `pwrmgr_labels::TABLE` (`services/pwrmgr/src/main.rs`), timed's against
  `timed_labels::TABLE` (`services/timed/src/main.rs`), and crashd's live-core endpoint against
  `crashd_labels::TABLE` (`services/crashd/src/live.rs`). The publish, the handover, a shutdown and
  a live core are each admitted on a client badge that carries the label's right alone, and the stop
  labels on a badge of the stop kind alone, so no process's registry SEND reaches one. A name a
  request carries is decoded by `svcmgr_labels::unpack_named_request` and `unpack_name_block`, which
  refuse it unless the message holds exactly the words the name needs and zero past it, under the
  parser rule. crashd takes a fault, on procmgr's crash endpoint and on the endpoints of its hold,
  only as `crashd_labels::FAULT_TABLE` admits it (`services/crashd/src/main.rs`,
  `services/crashd/src/hold.rs`), and gdbstub a stop only as `procmgr_labels::DEBUGGER_TABLE` does
  (`services/gdbstub/src/main.rs`); a fault neither admits is answered `FAULT_REPLY_KILL`.
- memmgr checks every message on its one endpoint, the kernel's fault messages included, against
  `memmgr_labels::TABLE` through the same gate, before it takes a lock
  (`services/memmgr/src/main.rs`): the rows name each label's badge kind (a client, a node handle,
  an object handle), its rights, and its word and capability counts. The labels that name another
  process carry the right `memmgr_labels::PROCESS_AUTHORITY`, which init mints into procmgr's badge
  and memmgr mints into none. The right `memmgr_labels::HOLD_AUTHORITY`, which init mints into one
  seed-only capability and crashd's recipe alone seeds, registers the endpoint memmgr redirects each
  fault it has no memory for to: its holder receives such faults of every process but memmgr and its
  own, and can keep any of their threads waiting, resume it, or end the fault, so it is trusted with
  the availability of every service that takes a page fault, as the holder of the crash endpoint is
  ([services/memmgr/docs/ipc-interface.md](../services/memmgr/docs/ipc-interface.md) § Badge
  Discipline, § Label 41).
- crashd decides whether to hold a fault, whose fault it is and what it waits for by nothing the
  faulting process chooses. A fault on the crash endpoint, whose reason word the process's own
  page-fault handler can write, is reported and declined whatever that word says; a hold begins only
  on the hold endpoint, to which memmgr alone holds a capability, and is counted against the process
  by memmgr's identity of it. A fault past the slots ends the newest hold of the process that holds
  the most, so a process that fills them loses a hold of its own to the next one
  ([services/crashd/docs/operation.md](../services/crashd/docs/operation.md) § Hold;
  `services/crashd/src/hold.rs`, `services/crashd/oom-hold/src/lib.rs`). The share is per process,
  so an attacker that runs 16 processes can take every slot, and the faults past them are then
  forwarded at once, as with no hold.
- devmgr, acpid and the IOMMU drivers check every request through the same gate before any handler
  runs: devmgr's registry endpoint against `devmgr_labels::REGISTRY_TABLE`, the endpoint its drivers
  query it on against `DRIVER_TABLE`, and its DMA endpoint against `devmgr_dma_labels::TABLE`
  (`services/devmgr/src/main.rs`, `services/devmgr/src/settle.rs`, `services/devmgr/src/dma.rs`);
  acpid's service endpoint against `acpid_labels::TABLE` (`services/acpid/src/server/mod.rs`); an
  IOMMU driver's endpoint against `iommu_labels::TABLE` (`services/drivers/iommu/core/src`). Each
  table states the badge kind and right of each label, so a class SEND reaches no registry label, a
  registry SEND no driver, and a driver no label of another's. The variable-length registry requests
  are decoded by `devmgr_labels::decode_dir_path` and `decode_mint` and by `devmgr-firmware`'s
  `acpid_request` (`services/devmgr/firmware/src/acpid_request.rs`), each held to its layout under
  the parser rule, and the words of the other requests devmgr answers without its control thread by
  `worker_request` (`services/devmgr/firmware/src/worker_request.rs`), held to theirs the same way.
- A SEND that carries `PHASE_QUERY`, which vfsd, procmgr, svcmgr, sessiond, crashd and the view
  service of each session hold, reaches one label of devmgr's registry endpoint,
  `QUERY_DEVICE_PHASE`, which names no device. Any other request on it costs devmgr the gate's
  check and the refusal. An answered one costs the check, one read of a record under the registry's
  lock, which no holder keeps across an IPC call but the heap's to memmgr when a table it adds to
  grows, and the reply: no allocation, no capability slot (`registry_takes_slots` in
  `services/devmgr/firmware/src/headroom.rs`), none of the places of requests that wait
  (`services/devmgr/firmware/src/waits.rs`), and the same work however many devices there are. An
  endpoint's callers are served in the order they arrive and a thread has one call at a time, so a
  holder that asks without end delays another's request by at most one such answer for each of its
  threads, and cannot keep the worker devmgr leaves free of waiting requests from it.
- devmgr gives acpid an interrupt line only as its own reading of the firmware's tables describes
  it: the SCI by the FADT, and an interrupt that the `_CRS` of a Generic Event Device names in the
  DSDT or an SSDT, with that reading's trigger and polarity. What acpid asks for selects from that
  list and adds nothing to it, so neither a compromised acpid nor the AML it runs gets another
  device's line (`EventLines::resolve` in `services/devmgr/firmware/src/event_lines.rs`;
  [services/acpid/docs/devmgr.md](../services/acpid/docs/devmgr.md) § Event lines).
- logd checks every request on the master log endpoint against `log_labels::TABLE`
  (`services/logd/src/main.rs`) and every request on a session's log endpoint against
  `log_labels::SESSION_TABLE` (`services/logd/src/sessions.rs`), through the same gate before any
  handler runs. The master endpoint serves a read, a sink control or a flush only on a client badge
  that carries its right, and opens or resets a session only on the session minter's kind; a
  session's endpoint serves a read only on its reader's kind, and its end only on the minter's. The
  calls logd's own threads make to it come on logd's own process badge, which no other sender's
  capability carries, and are checked against a table of their own
  (`services/logd/src/internal.rs`), so no client reaches one. sessiond keeps each session's
  endpoint across a restart of logd, so lines sent meanwhile wait for the next logd; a session the
  next logd refuses stays unserved until a later logd takes it, and its senders wait out their own
  bounds. Only the endpoint whose `END_SESSION` was in flight when logd ended does sessiond answer
  itself, through the same table and keeping nothing it is sent, until that request is answered
  (`services/sessiond/src/logd.rs`;
  [services/logd/docs/ipc-interface.md](../services/logd/docs/ipc-interface.md) § Endpoint).
- A device driver checks every request on its service endpoint against its class's constant table,
  through the same gate before any handler runs: a serial driver `serial_labels::TABLE`, and
  `RECEIVE_TABLE` on the receive side it makes beneath that endpoint
  (`services/drivers/serial/src/main.rs`, `services/drivers/virtio/console/src/main.rs`), the
  framebuffer driver `fb_labels::TABLE` (`services/drivers/framebuffer/src/main.rs`), an RTC driver
  `rtc_labels::TABLE` (`services/drivers/cmos/src/main.rs`,
  `services/drivers/goldfish-rtc/src/main.rs`), the input driver `input_labels::TABLE`
  (`services/drivers/virtio/input/src/main.rs`), an entropy driver `hwrng_protocol::TABLE`
  (`services/drivers/tpm/src/main.rs`, `services/drivers/virtio/rng/src/main.rs`) and the block
  driver `blk_labels::TABLE` (`services/drivers/virtio/blk/src/main.rs`). A write to a serial port
  or the framebuffer needs the class's write right, and a read of a device its read right. No write
  delays a read on the receive side, except on a serial driver without its interrupt line, by one
  write at most. The service endpoint is one queue, though, so a holder of the serial write right
  (logd, the terminal and svcmgr in a default image) that keeps writes waiting delays logd's lines
  and the opening of a receive side by the time those writes take, each ended after
  `serial_labels::TX_STALL_MS` without progress. The block driver checks the requests on each
  partition grant's endpoint against the same table, moves data only on the badge of a region it
  registered, registers a partition only for a badge that carries `blk_labels::MOUNT_AUTHORITY`, and
  ends a partition grant only on the grant cap that registration returned, which the partition's
  holder never has. The requests of its own sweeper and devmgr threads come on badges of a kind no
  client's capability carries, against `OWN_TABLE` (`services/drivers/virtio/blk/src/lib.rs`).
- The test fixtures that serve an endpoint, which no default image holds, check their requests the
  same way: `stopsrc`, `memhog` and `crasher` against `stopsrc_labels::TABLE`,
  `memhog_labels::TABLE` and `restart_probe_labels::TABLE` (`services/fixtures/service-modes/src`),
  the test-only drivers against `test_dma_labels::TABLE` and `test_fault_labels::TABLE`
  (`services/drivers/test-dma/src/main.rs`, `services/drivers/test-fault/src/main.rs`), and the
  server session's leader against a table of its own (`services/fixtures/leader/src/endpoint.rs`).
- `READ_STATEMENT`, which has sessiond make one read of the provisioning statement, is a test hook:
  sessiond serves it only under the services-layer hold and refuses it `INVALID_ARGUMENT` in any
  other image, so no session of a default image can ask for a read
  (`services/sessiond/src/statement.rs`; `sessiond_labels::READ_STATEMENT`).
- The records of the configuration reader are hostile input to sessiond, the reader being a
  process that decodes a signed but untrusted statement. sessiond decodes them from a copy in its
  own memory, taken once after it has observed the reader's exit of 0 and revoked every cap to the
  buffer, so no writer lives at decode, by `sessiond_config::record::decode`, which refuses a
  record unless every byte is its profile's one encoding, under the parser rule (§ Fuzz targets and
  proof harnesses, `sessiond-records`; `services/sessiond/config/src/record.rs`).
- procmgr checks every request on its service endpoint against one constant table,
  `procmgr_labels::TABLE`, through the same gate before any handler runs
  (`services/procmgr/src/main.rs`; its handlers decide on the state
  `services/procmgr/process-table/src` holds): each label is served on the badge kinds, with the
  right and the word and capability counts of its rows, and any other request is refused with one
  reply, and its capabilities deleted, so no handle, token or creator procmgr hands out is served a
  label of another kind, and no process is served a label of an authority its badge does not carry.
  The init-reap labels, whose un-badged sender the badge layout does not tell from a client badge
  with no right, procmgr then refuses to any badge but 0 (`services/procmgr/src/init_reap.rs`).
  While no crash service is registered procmgr receives the faults of its crash endpoint itself and
  checks each against `procmgr_labels::CRASH_TABLE`; a fault no row admits is answered
  `FAULT_REPLY_KILL`, as every fault the thread declines is (`services/procmgr/src/crash.rs`;
  [services/procmgr/docs/ipc-interface.md](../services/procmgr/docs/ipc-interface.md) § Messages).
- vfsd checks every request on its service endpoint against one constant table,
  `vfsd_labels::TABLE`, and every request on its namespace endpoint (`services/vfsd/src/main.rs`)
  and its sessions' endpoints (`services/vfsd/src/sessions/mod.rs`) against the fs-driver
  protocol's, `namespace_protocol::driver::TABLE`, through the same gate before any handler runs. A
  filesystem driver checks every request of the namespace (`NS_*`) and filesystem (`FS_*`) labels,
  on its service endpoint and its per-session endpoints, against that second table
  (`services/fs/fat/src/main.rs`), so a request on a node cap is judged alike whichever server the
  cap leads to: a label on a badge of another kind, or without the label's namespace right, is
  refused `REQUEST_REFUSED` with its capabilities deleted, whoever sent it. swapd's endpoint serves
  only the fault memmgr redirects, checked against `swapd_labels::TABLE`
  (`services/swapd/src/main.rs`): every other fault is answered `FAULT_REPLY_KILL`, and the badge
  svcmgr publishes on the endpoint is of a kind no row admits
  ([services/vfsd/docs/vfs-ipc-interface.md](../services/vfsd/docs/vfs-ipc-interface.md) § Request
  table; [fs-driver-protocol.md](../services/fs/docs/fs-driver-protocol.md);
  [services/swapd/docs/operation.md](../services/swapd/docs/operation.md) § Restore).
- A filesystem driver lends a client a copy of a file's bytes, zeros around them, in a page charged
  to the client's node, never a page of its cache, and fills a page a client gave back only once no
  address space but its own maps it (`services/fs/session/src/lent.rs`,
  `services/fs/session/src/sessions.rs`). So a client sees no byte of another file or of the
  filesystem's structures through a page it was lent, however long it keeps it, and holds no slot of
  the driver's cache with it.
- The view service checks every request on its namespace, request and jobs endpoints against one
  constant table, `viewd_labels::TABLE`, through the same gate before any handler runs: the
  namespace endpoint serves only the namespace protocol, and the request endpoint only `NAMED_CAPS`,
  `SPACES`, `INIT` and `ADOPT_LEADER`, on the badge of sessiond's SEND, `RESOLVE_COMMAND` and
  `RESOLVE_APP`, on a resolver's, `JOB_BADGE`, `REFERRALS` and `VOLUME_PLACER`, on a resolver's that
  carries `RESOLVER_RIGHT_JOBS`, `LAUNCH_VIEW`, `INHERIT_VIEW`, `TICKET`, and `RESOLVE_COMMAND` and
  `RESOLVE_APP` each on a row of its own, on a job badge that carries `JOB_RIGHT_LAUNCH` (the
  leader's on the request endpoint, a launch view's on the jobs endpoint), and `ADD_VOLUME`, on a
  volume placer that carries `VOLUME_RIGHT_ADD` and nothing else, so a request on the wrong endpoint
  is refused `REQUEST_REFUSED`, and an `INIT`, a `NAMED_CAPS` or a `SPACES` after an `INIT` that
  succeeded is refused `ALREADY_INIT`; a `NAMED_CAPS` or a `SPACES` is taken whole or not at all,
  each name of the form its kind has and not sent before, at most `NAMED_MAX` (16) named
  capabilities and `SPACES_MAX` (8) spaces in all, and each space's root checked by `cap_info` as an
  endpoint with Send and Grant; an `INIT` names the session's image grants by the profile's name and
  the SHA-512 of the body sessiond accepted (`VIEW_GRANTS`), which is all the view service takes
  from sessiond of them: it reads the file through procmgr's verified read, takes it only at that
  digest, and decodes it itself, so a wrong name or digest leaves the session with its machine
  grants within the ceiling, when it took them, and otherwise with the defaults alone; an `INIT`
  names the statement's machine grants of the profile by the same name and the SHA-512 of image
  policy's grants ceiling sessiond accepted (`VIEW_MACHINE_GRANTS`, only beside the machine set's
  handle): the view service reads the grants through that handle and the ceiling through procmgr's
  verified read, takes the ceiling only at that digest, and decodes both itself, so a wrong name,
  digest or ceiling leaves the session with its image grants alone; a `LAUNCH_VIEW` makes no call on
  its launcher handle before the kernel confirms, through the view service's installer
  (`SYS_ENDPOINT_IDENTIFY`), that the handle is on procmgr's endpoint, and only then has procmgr
  narrow it and confirm on the installer that the child is one of the leader's tree not yet started,
  and an `ADOPT_LEADER` makes none on either of its handles before the kernel confirms the installer
  against the procmgr capability the view service was created with, and the leader's handle against
  the installer, so no request holds the request endpoint's thread on a server its caller chose, and
  a launch view's calls through a forwarded entry and walks are admitted by job and in all, so no
  job holds the leader's thread ([services/viewd/docs/view.md](../services/viewd/docs/view.md)
  § Threads); a job's launch views and the processes observed for it are bounded by a share of its
  own (`PROCESSES_PER_JOB`), so no job's processes refuse another job's launch or the leader's; a
  launch beyond its job's ceiling is referred to the leader without holding a thread, a `TICKET`
  reads only its own job's and view's tickets, and a job holds `REFERRALS_PER_JOB` (4) tickets at
  most, so no job fills the leader's queue, while the one capability a referral keeps of its caller,
  a Notification's notify right alone, checked by `cap_info`, is only sent to, without blocking; a
  volume's root, checked by `cap_info` as an endpoint with Send and Grant, is kept under a name of
  one path component the placer cannot make `.`, `..` or a path, a name placed once, at most
  `VOLUMES_MAX` (16) a session, and is only forwarded to, each call bounded by `CALL_TIMEOUT_MS`; a
  resolve on a job badge resolves only a command of the view the badge names, when that view holds
  `/commands`, or an app its `/apps` lists, and answers with the view service's own read-only trees
  of the apps, never a store directory or a node of the session's storage: the tree of a command's
  app, and of an interpreted entry's interpreter, is answered whether or not the view's `/apps`
  lists that app, so the badge's holder can create, as with a held `/apps` tree, any entry of a
  command's app or of an interpreter that is not hidden, and launch it into its job within its own
  view; and a launch's `LAUNCH_ASKS` grants an ask of the launched entry only within the launcher's
  own view, through the grant a named path takes, leaving out what that view does not hold, and
  refers one beyond the job's ceiling to the leader as a named path, so it widens no launch past its
  launcher or its ceiling ([services/viewd/docs/launch.md](../services/viewd/docs/launch.md) § The
  launch, § The grant, § Referrals; [services/viewd/docs/view.md](../services/viewd/docs/view.md) §
  Volumes; [services/viewd/docs/ipc-interface.md](../services/viewd/docs/ipc-interface.md);
  `services/viewd/src`, `services/viewd/compose/src`).
- The view service checks every request on its tmpfs endpoint, which serves the session's in-memory
  trees, against the fs-driver protocol's constant table, `namespace_protocol::driver::TABLE`,
  through the same gate before any handler runs: a label, badge kind, rights, word count or
  capability count no row admits is refused `REQUEST_REFUSED` and its capabilities deleted, a mount
  label is refused, since no copy of the endpoint is un-badged, and a node id that names no live
  node of a tree, by its slot's generation, is refused, `INVALID_BADGE` on an `FS_*` label and
  `NotFound` on an `NS_*` label. It reads a client's page for `FS_WRITE_MEMORY` once, through a
  read-only mapping, into its own memory before any byte is written, and hands a client a copy of a
  file's page for `FS_READ_MEMORY`, never the page the tree keeps, so no client changes a file
  through a page it was lent or was handed. A socket's receive cap goes to its binder alone, each
  connection's send cap carries a badge the socket never repeats, and removing a socket or a FIFO
  revokes every cap handed out on its kernel objects, so a removed name reaches nobody. The view
  service creates those objects beneath its copy of the tmpfs endpoint, so the session's end revokes
  every cap handed out on them too. A FIFO's ring header, which its ends write, is read for its
  `closed` flag through one atomic load compared with zero. Every page of the trees, and of their
  sockets' and FIFOs' objects, is charged to a node of the session, so a client fills only its own
  session's quota ([services/viewd/docs/tmpfs.md](../services/viewd/docs/tmpfs.md);
  `services/viewd/src/tmpfs`, `services/viewd/tmpfs/src`).
- The view service checks every request on its apps endpoint, which serves the view's app trees,
  against the same table through the same gate before any handler runs, and a node id that is none
  of an app tree's, or names no node of its app's tree, is refused, `INVALID_BADGE` on an `FS_*`
  label and `NotFound` on an `NS_*` label; one whose app the view does not hold, or whose app's tree
  cannot be had, is refused `IO_ERROR` or `IoError`. It serves only reads, from a tree it builds
  only from a seal procmgr verified under the row's pin and seal hash, and refuses every change: the
  gate refuses, `REQUEST_REFUSED`, each that an app cap's kind or rights do not admit, every mount
  label among them, and the service refuses the rest, `PERMISSION_DENIED`, whatever rights the cap
  carries. Every byte it hands over it read from the store itself and checked against the seal
  first, a file's against its line and the seal's own files whole, and a page it hands for
  `FS_READ_MEMORY` is a copy only it wrote, so neither the store's server nor a changed file in the
  store gives a reader a byte the seal does not commit, but for the seal object's trailer: the view
  service does not check it, whatever procmgr has verified, so the store's server chooses the
  trailer each read returns, and its records mean something only to a verifier that checks those
  same bytes, and only for the record that passes. An open's record and the pages lent
  on it are charged to its client's node, so a client fills only its own quota, and no count bounds
  the opens of all clients together; the store's files the reads go through are held in a cache of
  `FILES_HELD` (16) every client shares, so a client that reads many slows the others' reads and
  refuses none
  ([services/viewd/docs/apps.md](../services/viewd/docs/apps.md); `services/viewd/src/apps`,
  `services/viewd/apps/src`).
- svcmgr answers the stop calls on a stop endpoint of its own, on which the only SENDs are those it
  mints for the services whose recipes set `stop_authority`, received by one thread. That thread
  calls only procmgr and memmgr, logs through svcmgr's log sender, and takes one lock, of its board
  of services, which the main thread holds across no call. So neither a client of svcmgr's service
  endpoint nor a service that is slow or hung in its restart can delay a stop
  ([svcmgr IPC Interface](../services/svcmgr/docs/ipc-interface.md) § Stop authority;
  `services/svcmgr/src/stop.rs`).
- sessiond answers the stop calls on a stop endpoint of its own, on which the only SENDs are those
  svcmgr's stop-source list hands a stop-authority holder, received by one thread that takes no lock
  but that of sessiond's tables, which no thread holds across a call, and that of its configuration
  reader, which the read holds only to set or clear the running reader, and calls only procmgr and
  memmgr, and whose log lines sessiond's log sender sends, so no client of its service endpoint can
  delay a stop. It answers pwrmgr's `END_SESSIONS` and `RESUME_SESSIONS` on a shutdown endpoint, on
  which the only SENDs are those of the recipes that seed `sessiond.shutdown`, pwrmgr's alone in the
  default image, received by one thread that waits on no lock a thread holds across a call, so no
  holder of an operator SEND, from however many threads it calls, can keep the sessions from being
  ended before a power-off or reset. sessiond counts what an operator SEND's holder takes against
  the badge of its requests, which every holder of one published name shares, whatever nonces it
  registers: at most `INTERFACES_PER_BADGE` interfaces, `SESSIONS_PER_BADGE` sessions, and one
  request at a time that waits on another process, `IN_FLIGHT` of them in all. Of the interface
  slots, the session slots and those requests, a part is kept for badges that carry the console
  right, so no other interface can take every one from the console; and `IN_FLIGHT` leaves two
  service threads whatever such requests wait for, so none keeps a leader's death or an interface's
  end from being served. A nonce names an interface only on the badge that registered it. An end
  queue its interface revoked is dropped from the wait set, so it neither wakes sessiond without end
  nor takes room from another's ([services/sessiond/README.md](../services/sessiond/README.md) §
  Service threads). A session ranks above every job (`stop_labels::rank_session`), so oomd stops no
  session while a job is listed ([session-supervision.md](session-supervision.md) § Stop Sources;
  `services/sessiond/src/stop.rs`, `services/sessiond/table/src`, `shared/ipc/src/stop_labels.rs`).
- A server session's declared endpoint is served by the server's leader, which receives its requests
  with badges sessiond alone mints: each client session's SEND carries the client kind, the rights
  its profile's `uses` entry names, within those the server's profile declares, and an identity
  sessiond draws for that client and that endpoint. A session is given such a SEND only when its
  profile names the endpoint and the server admits it: the server's owner is its own, image policy's
  `clients.<profile>` line names its profile, or the `clients` list of the server's own profile
  does. Under `endpoint_restart = keep` the SEND is given at the session's open; under `revoke` the
  session is given a resolver instead, on which `RESOLVE_ENDPOINT` returns the SEND of the session
  and the `uses` entry the resolver's badge names, so a request selects nothing its profile does not
  name (`services/sessiond/src/resolve.rs`). The un-badged original stays in sessiond, so no client
  reaches a server it was not admitted to or carries a right it was not given. The server gates its
  labels on those rights (`Badge::grants`) ([session-supervision.md](session-supervision.md) §
  Per-session endpoints; `services/sessiond/src/endpoints.rs`).
- procmgr's stop, continue, interrupt and observation of a process add no authority class: they are
  served on a process handle, whose holder can already destroy the process, which ends what a stop
  only pauses, on a launcher handle carrying their rights, and on a job-control handle narrowed from
  one, which carries those rights alone. The interrupt right carries the stop and the destroy its
  defaults make of a process whose main thread cannot take the upcall (none bound to the main
  thread, or the thread not started or exited), so a launcher that gives a handle it gives those
  with it, and they stay within the launcher's own; `STOP_SELF` stops only its sender, and `EXIT_AS`
  ends only its sender. svcmgr, which holds its services' process handles, stops none, its liveness
  reads (`QUERY_PROCESS`) see a stopped service as live, and its calls into one wait out their
  bounds. A stop holds the process's address space through the one hold a capture and a crash dump
  take too, so a stop neither refuses a capture nor ends with procmgr's own release of it
  ([process-lifecycle.md](process-lifecycle.md) § Stop, Capture and Dump Holds;
  [services/procmgr/docs/ipc-interface.md](../services/procmgr/docs/ipc-interface.md) § Label 41:
  `STOP`; `services/procmgr/src/job_control.rs`).
- procmgr's view installer adds no authority over a process its minter could not already end: it is
  minted only on a session creator carrying its right, over a root named by a process handle or a
  launcher carrying `LAUNCHER_RIGHT_DESTROY`, and it is served `INSTALL_VIEW` alone, for a process
  an app's entry made at or below that root and not yet started, and only until its view is
  committed. The view's caps are the installer's to give, so a child's parent never holds its
  granted table unless it holds the installer too, as sessiond does for a session's app leader. An
  install is continued only by an installer of the root that opened it, one root holds at most
  `INSTALLS_OPEN_MAX` installs open, and a table at most `GRANTED_MAX` entries, so an installer
  cannot grow procmgr's heap or `CSpace` past what its own subtree's processes bound
  ([services/procmgr/docs/ipc-interface.md](../services/procmgr/docs/ipc-interface.md) § Label 49, §
  Label 50; `services/procmgr/src/view_install.rs`, `services/procmgr/process-table/src/view.rs`).
- procmgr's session creator is minted only on a create flag from a fatal service or the un-badged
  creator: init, devmgr, vfsd and svcmgr. That set is already trusted, so the flag widens no
  attacker's reach: devmgr, vfsd and svcmgr are fatal services, whose death is system death and
  which the system trusts as itself ([supervision.md](supervision.md) § Fatal Services), and init
  creates them. svcmgr alone sets the flag, for a service whose svcmgr recipe asks for it, which in
  every image is sessiond's alone (the image check,
  [xtask/README.md](../xtask/README.md#the-image-check) § The image check), and no create made on
  one can ask for another (`services/procmgr/process-table/src/lib.rs`,
  `services/procmgr/src/main.rs`, `shared/ipc/src/procmgr_labels.rs`). Its
  request gate serves it the create labels, as the create of the process it names, the mint of a
  view installer, `TRUST_EXTEND` (below), and `CONFIGURE_TREE`, which configures only a process the
  same creator created, before its start, so it carries no authority over that process's children
  beyond its holder's own but one: a `CREATE_FROM_APP` on it with its hidden-entry right starts an
  app's hidden entry whatever its holder's identity
  ([services/procmgr/docs/ipc-interface.md](../services/procmgr/docs/ipc-interface.md) § Session
  creator; `procmgr_labels::SESSION_CREATOR`).
- procmgr's job root adds no authority over a process its holder could not already end: only the
  commit of a `CONFIGURE_TREE` that marks a process its holder's session creator created mints
  one, to that holder, and it is served `LIST_JOBS` and `DESTROY_JOB` alone, over the jobs whose
  first process the marked process created, every process of which is below it while it lives. A
  listing key is a fresh random value below 2^47, redrawn at each listing's first page, so it names
  no job id or badge and no stale or guessed key names a live job; a job's record is bounded by its
  live processes and its observers by `OBSERVERS_MAX`. A handle that names a job reaches only the
  job's members, the job's first process and what its members created, whose creates its holder
  could already end through the first process's subtree, so a verb on it reaches no other process
  ([services/procmgr/docs/ipc-interface.md](../services/procmgr/docs/ipc-interface.md) § Label 51,
  § Job root, § Jobs; `services/procmgr/src/job_tree.rs`,
  `services/procmgr/process-table/src/jobs.rs`).
- procmgr's verified-index handle and tree creator add no trust a statement's signer did not give: a
  handle is opened only on an index that verifies in the machine-configuration role under a root
  among the opener's pins, or, when the request sets `INDEX_ADMIT_LOCAL`, under the boot store's
  anchor marked `MACHINE_LOCAL`, which procmgr resolves from the store the bootloader handed it, so
  the flag admits no root an enrolment or a build did not put there and admits nothing on a store
  without one, and a request with neither a pin nor the flag, or a bit past the flag, is refused at
  decode; each member it reads is verified the same way and checked against its
  index line, and a process holds at most `INDEX_HANDLES_PER_PROCESS` of them, their indexes on its
  own account. Any holder of a handle may read its index (`READ_INDEX`): the index names only the
  statement's members and their digests, which no holder is denied since it reads each member
  through the same handle, and the copy is bounded by `STATEMENT_INDEX_MAX` and charged to the
  sender, as a `READ_VERIFIED` copy is. A set is built only on a session creator carrying
  `SESSION_RIGHT_TRUST_EXTEND`, from trust files of the app role alone, at most the handle's count
  of them, none sharing a boot-store root's key id under another key, and is charged to the node the
  sender names. The tree creator it mints is served creates and its own release, and its gate
  refuses `TRUST_EXTEND`, so no holder of it, and no process of its tree, mints or widens a set;
  every child inherits its creator's set
  ([services/procmgr/docs/ipc-interface.md](../services/procmgr/docs/ipc-interface.md) § Label 54 to
  § Label 58, § Label 60; `services/procmgr/src/trust.rs`,
  `services/procmgr/process-table/src/trust_sets.rs`).
- procmgr's `QUERY_ROOT` tells its sender no more than its own tree already gives it: it is served
  on the sender's own procmgr cap alone, to a sender whose signature policy holds the app role, and
  answers the scope and label its own tree gives one root pin, read from the boot store and that
  tree's set alone, so its answer does not differ by whether another tree holds the root. Its work
  is bounded by `objsig::SET_MAX` roots, with no allocation and no call to another server
  ([services/procmgr/docs/ipc-interface.md](../services/procmgr/docs/ipc-interface.md) § Label 59;
  `services/procmgr/src/app_create.rs`).
- procmgr's `QUERY_SENDER_IDENTITY` tells logd, the one holder of `DEATH_EQ_AUTHORITY`, only which
  app a badge's process was created from: the right already shows its holder every process's badge
  and end, and the answer reaches no process and no capability. procmgr answers for the process
  whose life spans the moment logd names, from its table or a ring of the last
  `RECENT_IDENTITIES` (64) ended identities, so a badge drawn again never answers with an earlier
  process's app; it reads no set, allocates nothing and calls no server
  ([services/procmgr/docs/ipc-interface.md](../services/procmgr/docs/ipc-interface.md) § Label 61;
  `services/procmgr/src/app_create.rs`). logd asks it from its asker thread, never from its owner,
  and holds at most `IDENTITY_ASKS` (64) asks, so a burst of new senders takes logd no more memory
  and the owner waits on no ask; a slot whose ask found the queue full reads unknown, not another
  app's identity ([services/logd/docs/sinks.md](../services/logd/docs/sinks.md) § Sender identity).
- A service's blocking receive loop routes its failures through `ipc::recv_guard::RecvGuard`, which
  backs off and ends the process when a failure persists, so a wedged receive cannot spin
  ([ipc-design.md](ipc-design.md) § Receive-Failure Policy; `shared/ipc/src/recv_guard.rs`).
- The variable-length wire formats are decoded by code the sender and the receiver share, in
  `shared/ipc/src` (`shared/ipc/src/log_record.rs`, `shared/ipc/src/log_query.rs`,
  `shared/ipc/src/log_control.rs`, `shared/ipc/src/procmgr_snapshot.rs`,
  `shared/ipc/src/memmgr_capture.rs`, `shared/ipc/src/memmgr_requests.rs` and the label modules),
  `shared/namespace-protocol/src` and `shared/hwrng-protocol/src`.
- A server reads memory a client lent it, and can still write, once: each byte is loaded once into
  the server's own memory, and every check and use reads that copy
  ([coding-standards.md](coding-standards.md) § Peer-Writable Memory; `shmem::PeerMemory` in
  `shared/shmem/src/peer.rs`). [peer-writable-memory.md](peer-writable-memory.md) lists every site
  that reads such memory. In a service or the runtime these are the ring's reads
  (`shared/shmem/src/lib.rs`), the view service's of a FIFO ring's `closed` flag
  (`services/viewd/src/tmpfs/pages.rs`), a file's page (`runtime/ruststd/src/sys/fs/seraph.rs`),
  memmgr's copies of a process's pages and of a swap slot (`services/memmgr/src/evict.rs`,
  `services/memmgr/src/disk.rs`), procmgr's of a create's arguments, an image and a trust file
  (`services/procmgr/src/process.rs`, `services/procmgr/src/image.rs`,
  `services/procmgr/src/trust_store.rs`), vfsd's of a disk block (`services/vfsd/src/partition.rs`),
  acpid's and devmgr's of tables and modules (`services/acpid/src/startup.rs`,
  `services/acpid/src/table.rs`, `services/devmgr/src/decls.rs`, `services/devmgr/src/tables.rs`),
  logd's of the pstore region (`services/logd/src/pstore.rs`, `services/logd/codec/src/pstore.rs`),
  a filesystem driver's of a disk sector and of a cached page (`services/fs/fat/src/cache.rs`), and
  those of a filesystem driver, the view service and sessiond in the files named above. The kernel
  copies a caller's memory by the same rule (`core/kernel/src/uaccess.rs`,
  `core/kernel/src/mm/address_space.rs`, `core/kernel/src/syscall/mem.rs`).
- A log sender chooses the stamp of its lines only within a bound: logd and init-logd stamp a line
  with its receipt less the age the sender's label carries, which saturates at `AGE_MAX_US` (about
  134 s), so a line is backdated by at most that and is never stamped after its receipt; logd's
  history keeps entries in receipt order, which no sender chooses, and every sink and query reads
  them in that order ([services/logd/docs/sinks.md](../services/logd/docs/sinks.md) § The record;
  `emitted_at` in `services/logd/src/main.rs`, `ipc::stream_labels::age_of`).
- A fatal service's inputs follow the four rules of [supervision.md](supervision.md) § Fatal
  Services, against this attacker as client and as server. (1) These decoders of less-trusted input
  carry a property, a fuzz target and proofs, and others do not (the gaps below): the request
  decoders of `shared/ipc` and `shared/namespace-protocol` listed below, procmgr's decoders of a
  create request's caps, argv, env and memory max (`CreateTailCaps::of_create` and
  `split_create_caps` in `services/procmgr/process-table/src/request_caps.rs`, `split_app_caps` in
  `services/procmgr/process-table/src/app_create.rs`, `decode_header`, `checked_total` and
  `ArgvEnvTally` in `services/procmgr/process-table/src/create_blobs.rs`, `decode_memory_max` in
  `services/procmgr/process-table/src/lib.rs`) and of the rounds protocol a creator endpoint serves
  (`check_request` and `create_rounds` in `services/procmgr/process-table/src/creator.rs`), vfsd's
  decoder of the block layer's records (`shared/ipc/src/blockd_labels.rs`, § Disk Images), devmgr's
  decoder of acpid's requests (`services/devmgr/firmware/src/acpid_request.rs`), its decoders of a
  class request's ordinal, of the words of a `QUERY_ACPI_TABLE`, a `QUERY_ACPI_RESOURCES`, a
  `DMA_MAP` and a `DMA_UNMAP` (`services/devmgr/firmware/src/worker_request.rs`), its PCI scan (§
  Devices), and svcmgr's decoders of a stop-authority holder's requests: the key of a
  `STOP_CANDIDATE` (`DeathTag::from_correlator` in `services/svcmgr/svc-defs/src/death_tag.rs`) and
  the cursor of a `LIST_CANDIDATES` and of a `LIST_STOP_SOURCES` (`ListCursor` in
  `services/svcmgr/svc-defs/src/stop.rs`). (2) Each wait on a less-trusted server is bounded, by a
  time derived from the server's own bounds or from an honest server's slowest answer: a request of
  devmgr's, vfsd's or procmgr's to a filesystem driver (`FS_ANSWER_TIMEOUT_MS` in
  `shared/ipc/src/fs_labels.rs`), devmgr's listing of a directory (`LIST_TIMEOUT` in
  `services/devmgr/src/decls.rs`), vfsd's mount probe and its `FS_UNMOUNT` (`PROBE_TIMEOUT_MS` in
  `services/vfsd/src/driver.rs`, `FS_UNMOUNT_TIMEOUT_MS` in `services/vfsd/src/main.rs`), its
  requests to a block driver (`BLK_ANSWER_TIMEOUT_MS` in `shared/ipc/src/blk_labels.rs`) and those
  to the block layer (`ANSWER_TIMEOUT_MS` and `GRANT_TIMEOUT_MS` in
  `shared/ipc/src/blockd_labels.rs`), devmgr's requests to the IOMMU driver
  (`IOMMU_ANSWER_TIMEOUT_MS` in `shared/ipc/src/iommu_labels.rs`), a child's bootstrap rounds
  (`ROUNDS_BOUND_MS` in `shared/ipc/src/bootstrap.rs`), svcmgr's file operations (`FILE_OP_BOUND_MS`
  in `services/svcmgr/svc-defs/src/file_ops.rs`; a listing also ends at `MAX_DIR_ENTRIES` entries,
  `shared/unnamed-files/src/lib.rs`), its `SHUTDOWN` (`SHUTDOWN_ANSWER_TIMEOUT_MS` in
  `shared/ipc/src/pwrmgr_labels.rs`) and its emergency writes to the serial driver
  (`services/svcmgr/src/emergency.rs`), and every log message (`LOG_CALL_TIMEOUT_MS` in
  `shared/log/src/lib.rs`). procmgr also gives each request that waits on a server its sender chose
  one deadline in all: a file create or a verified read (`file_deadline` in
  `services/procmgr/process-table/src/client_waits.rs`), an app's or a signed statement's request
  (`APP_REQUEST_DEADLINE_MS` in `services/procmgr/process-table/src/app_read.rs`), and a capture's
  calls on its account (`ACCOUNT_WAIT_MS` in `services/procmgr/src/snapshot.rs`), and it waits on
  the swap service, before it holds the target and under the hold, for a time of its own
  (`CAPTURE_SWAP_WAIT_MS` in the same file); and vfsd gives each request on its namespace endpoint
  or a session's endpoint, and each `PATH_ROOT`, one for all its waits on filesystem drivers
  (`services/vfsd/src/deadline.rs`), which a system sleep that holds the disks extends, as it does
  the bounds of the probe and the `FS_UNMOUNT`, on devmgr's word alone and never a driver's
  (`shared/held-disk/src/lib.rs`). The calls these bounds end are also in
  `services/devmgr/src/bind.rs`, `services/devmgr/src/platform.rs`, `services/devmgr/src/spawn.rs`
  and `services/devmgr/src/iommu.rs`, `services/vfsd/src/partition.rs`,
  `services/vfsd/src/worker_pool.rs`, `services/vfsd/src/sessions/mod.rs` and
  `services/vfsd/src/sessions/drivers.rs`, `services/procmgr/src/image.rs`,
  `services/procmgr/src/client_wait.rs`, `services/procmgr/src/app_read.rs`,
  `services/procmgr/src/unsealed.rs` and `services/procmgr/src/trust.rs`, and
  `services/svcmgr/src/bounded_file.rs`. (3) Each per-client resource is bounded: a process's
  registered threads in procmgr (`REGISTERED_THREADS_MAX`, refused in
  `services/procmgr/process-table/src/threads.rs`), past the first 16 charged to the process's own
  account, the tree creators and anchor sets of a holder of session creators
  (`TREE_CREATORS_PER_PROCESS`, refused in `services/procmgr/process-table/src/trust_sets.rs`), the
  bytes of an image procmgr copies and maps for one create (`READ_VERIFIED_IMAGE_MAX`, refused in
  `services/procmgr/src/main.rs`), its requests in flight that wait on servers its sender chose,
  file creates, verified reads, reads and creates from an app, a statement's reads and trust
  extensions, and snapshots and checkpoints, which call an account the sender presents, one per
  sender and three in all, so they never hold every request worker, of which senders other than the
  fatal services (system-reserve drivers and services among them) hold two at most, so they never
  hold off a fatal service, which procmgr records at its create (`WAITS_MAX` and `OTHERS_MAX` in
  `services/procmgr/process-table/src/client_waits.rs`), and the senders of one process tree, a
  session's leader or a process a fatal service created with all it creates, or a session's view
  service, one, so a session can hold two, a freed place going to the trees refused one oldest
  first, so no tree holds another's request off past one request of each tree queued before it
  (`ClientWaits` in the same file), the ends of the processes a client destroys or lets exit, whose
  teardowns no request worker runs, whose stops wait for none of them, and which the trees take in
  turn, one of a tree at a time and two of sessions' (`TEARDOWN_THREADS` and `SESSION_PLACES` in
  `services/procmgr/process-table/src/teardowns.rs`;
  [services/procmgr/README.md](../services/procmgr/README.md) § Process Ends), what the holder of a
  partition has of the block driver, its regions with the ended ones whose clean-up is not done
  (`MAX_REGIONS_PER_PARTITION` and `MAX_UNSETTLED_REGIONS` in `shared/blk-server/src/regions.rs`),
  one request served in turn with every other holder's and after vfsd's (`next_turn` in
  `services/drivers/virtio/blk/src/main.rs`), and one step of the clean-up of each region or grant
  it ended in turn with every other's (`Reaper` in `shared/cap-reaper/src/reaper.rs`), what was
  derived from a capability sessiond gave a session, ended likewise past one call
  (`services/sessiond/src/ends.rs`), the copies a session's reader derived from its log
  subscription's token, which logd revokes on such a thread too, one step of each ended subscription
  in turn (`revoke_ended_readers` in `services/logd/src/main.rs`), what a client of a filesystem
  driver or of the view service derived from a page it was lent, a liveness capability, a socket's
  or a FIFO's capability or a job badge, of which one request or sweep ends at most `FIRST_CALLS`
  with one call each and leaves the rest to such a thread (`services/fs/session/src/ends.rs`), a
  device's DMA mappings in devmgr (`MAX_MAPPINGS_PER_DEVICE` in
  `services/devmgr/firmware/src/dma.rs`), the requests that hold one of devmgr's registry workers
  while they wait for its control thread, at most as many of one badge as acpid has threads that
  call it and one fewer in all than the workers (`Waits` in
  `services/devmgr/firmware/src/waits.rs`), the memory pages it keeps for acpid's operation regions
  and the host bridges it records for acpid (`MAX_REGION_PAGES` and `MAX_HOST_BRIDGES` in
  `services/devmgr/firmware/src/acpid.rs`), its PCI records, one per address
  (`services/devmgr/firmware/src/pci_records.rs`), the drivers a session reaches on endpoints of its
  own in vfsd (`MAX_SESSION_DRIVERS` in `services/vfsd/session/src/drivers.rs`), the capabilities
  clients derived on such an endpoint or on a mount's, which vfsd ends on such a thread too, one
  step of each endpoint in turn (`services/vfsd/src/endpoint.rs`), vfsd's sessions, the anchors of
  each and the watches of its owners directory (`MAX_SESSIONS`, `MAX_ANCHORS` and
  `MAX_OWNER_WATCHES` in `shared/ipc/src/vfsd_labels.rs`), its mounts and the nodes of its synthetic
  tree (`MAX_MOUNTS` and `MAX_NODES` in `services/vfsd/root-backend/src/lib.rs`), the watchers of a
  device class in devmgr (`MAX_CLASS_WATCHERS`, and `MAX_HOLDER_WATCHES` of one holder,
  `services/devmgr/firmware/src/watchers.rs`), what memmgr keeps for a process, its regions,
  sub-nodes and memory objects, charged to the process's budget node
  (`services/memmgr/free-pool/src/budget.rs`), the crash dump procmgr holds a process for, one at a
  time (`services/procmgr/process-table/src/holds.rs`), what procmgr keeps of a process it captures
  or restores, the regions and runs of one layout (`ENTRIES_MAX` in
  `shared/ipc/src/procmgr_snapshot.rs`) and one register file, the rest being written into the
  asker's frames as it is read (`services/procmgr/src/snapshot.rs`), the per-session endpoints a
  filesystem driver serves (`MAX_SESSION_ENDPOINTS` in `services/fs/session/src/endpoints.rs`), the
  observers procmgr binds of one process (`OBSERVERS_MAX` in
  `services/procmgr/process-table/src/observers.rs`), and the interrupt codes procmgr queues for one
  process, held in its entry with the oldest dropped and counted (`QUEUE_MAX` in
  `services/procmgr/process-table/src/events.rs`). (4) A reply from a less-trusted server is taken
  whole or not at all, and every capability of one not taken is deleted: a filesystem driver's
  lookup, listing, `NS_STAT` and re-mint replies by the decoders of
  `shared/namespace-protocol/src/client.rs`, which the runtime's walks and listings also run, its
  unmount and session endpoint replies by `unmount_reply` and `endpoint_reply` in
  `shared/ipc/src/fs_labels.rs`, a memory grant's by `memmgr_grant_layout`, logd's answer to a log
  message by `StreamAnswer::take` in `shared/ipc/src/stream_labels.rs` and to a flush by
  `FlushAnswer::take` in `shared/ipc/src/log_flush.rs`, and every other by the reply gate, `take`,
  `take_items` and, for a reply that carries no capability, `capless` in `shared/ipc/src/reply.rs`.

**Fuzz targets and proof harnesses.**

- `hwrng-protocol` (`xtask/fuzz/targets/src/bin/hwrng-protocol.rs`) drives
  `hwrng_protocol::property::hwrng_protocol_holds` over a request, its gate
  (`hwrng_protocol::TABLE`) included, and a reply, from the seeds in
  `shared/hwrng-protocol/fuzz/hwrng-protocol/seeds/`; a pull request whose change can affect it runs
  it locally (`cargo xtask fuzz hwrng-protocol`, [testing.md](testing.md) § Fuzzing),
  `kani-fuzz.yml`'s `fuzz` job runs it on each push to `master`, and the campaign for 30 minutes.
- The `proofs` module of `shared/hwrng-protocol/src/lib.rs` proves the gate and `requested_len` on
  every request and, by induction over a reply's words, `decode_reply` and `encode_reply`
  ([testing.md](testing.md) § Bounded verification); CI's `kani` jobs run them.
- `namespace-protocol` (`xtask/fuzz/targets/src/bin/namespace-protocol.rs`) drives
  `namespace_protocol::property::namespace_protocol_holds` over the request gate on the fs-driver
  table (`driver::TABLE`) and that table's decoders (`decode_read`, `decode_read_memory`,
  `decode_write`, `decode_write_memory`, `decode_named`, `decode_rename`), its decode of an
  `NS_FORWARD` rights word (`forward_start`) and its build of a relayed one (`relay_rights_word`),
  its decode of an `NS_LOOKUP` path (`validate_name` on each component), its answer to the reply of
  a forwarded walk (`ForwardedWalk`), and a client's decode of the replies it takes
  (`PathWalk::take_reply`, `readdir_reply`, `stat_reply`, `remint_reply`), from the seeds in
  `shared/namespace-protocol/fuzz/namespace-protocol/seeds/`; a pull request whose change can affect
  it runs it locally (`cargo xtask fuzz namespace-protocol`), as it runs `hwrng-protocol`, and
  `kani-fuzz.yml`'s `fuzz` job runs it on each push to `master`.
- The `proofs` modules of `shared/namespace-protocol/src` prove the badge decode on every badge, the
  fs-driver table's reading of a badge and its decoders' bounds on every request up to their bounds,
  the `NS_FORWARD` rights word on every label, badge and word, the answer to every upstream reply of
  a forwarded walk, the path's cut on every request, the name and path checks by their steps (each
  character from any scan state, and every name and path to a short bound), a lookup reply's count
  on every count and its kind on every kind, and that a lookup, listing, stat or re-mint reply is
  taken only whole, on every label, word count and capability count up to their bounds
  ([testing.md](testing.md) § Bounded verification); CI's `kani` jobs run them.
- `ipc` (`xtask/fuzz/targets/src/bin/ipc.rs`) drives `ipc::property::ipc_holds` over a log record's
  payload and a snapshot object's bytes, and over a received message's words, from the seeds in
  `shared/ipc/fuzz/ipc/seeds/`: logd's decode of a `STREAM_RECORD` payload and of its query
  requests, a client's decode of logd's query replies, the snapshot object's header, entries, thread
  records and checkpoint section, svcmgr's name and stop-source codecs, memmgr's capture descriptors
  and destination and its requests (`shared/ipc/src/memmgr_requests.rs`: every request with a word
  it checks or more than one word, and the address and access of a page fault), a request's name
  block (`name_block`), procmgr's create name, its `READ_VERIFIED` request and reply
  (`procmgr_labels::ReadVerifiedRequest::decode`, `ReadVerifiedReply::decode`), its `READ_APP_FILE`
  request (`ReadAppFileRequest::decode`), its `CREATE_FROM_APP` request's app block
  (`AppTarget::decode`), its `CREATE_UNSEALED` request's path (`unsealed_path`), a creator's decode
  of its `QUERY_IDENTITY` answer (`IdentityAnswer::decode`), its `QUERY_ROOT` request
  (`QueryRootRequest::decode`), its `QUERY_SENDER_IDENTITY` request
  (`SenderIdentityRequest::decode`) and the root scope the answers carry (`RootScope::decode`), its
  `NARROW` request (`NarrowRequest::decode`), its `INTERRUPT` and `EXIT_AS` requests
  (`InterruptRequest::decode`, `ExitAsRequest::decode`), its `OBSERVE` request
  (`ObserveRequest::decode`), a `START_PROCESS` request's numbers (`start_numbers`), its
  `INSTALL_VIEW` round (`InstallRound::decode`), its `CONFIGURE_TREE` round (`TreeRound::decode`)
  and `LIST_JOBS` request (`list_jobs_after`), the cursor of its `LIST_PROCESSES`, `LIST_CHILDREN`
  and `QUERY_LIVE_PROCESSES` requests (`list_after`), a `CONFIGURE_PIPE` request's direction
  (`pipe_direction`), its `ATTACH_PROCESS` request (`AttachRequest::decode`), its `QUIESCE` request
  (`QuiesceRequest::decode`), a job root holder's decode of a `LIST_JOBS` reply
  (`unpack_job_entry`), a process's decode of its `TAKE_EVENTS` reply (`TakenEvents::decode`), an
  observer's decode of its events (`ObserverEvent::decode`), logd's sink
  control and flush requests and a client's decode of their replies, memmgr's grant reply, a stream
  label, vfsd's boot device record, a stop source's candidates, procmgr's process and child list
  entries, a PCI function word, a `MINT_CLASS_SEND`, `SET_DRIVERS_DIR` or `BIND_DRIVERS` request's
  block, an input event word, the reason a `QUERY_PROCESS` answer gives, the request gate's decision
  on sessiond's three tables, a bootstrap round's (`ipc::bootstrap::TABLE`), svcmgr's, pwrmgr's,
  timed's, crashd's two, the `stopsrc`, `memhog` and `crasher` fixtures' and a debugger's
  (`procmgr_labels::DEBUGGER_TABLE`), memmgr's `memmgr_labels::TABLE`, logd's master-endpoint and
  session-endpoint tables (`log_labels::TABLE`, `SESSION_TABLE`), init-logd's
  (`init_log::TABLE`, `HANDOVER_TABLE`),
  and logd's read of each minter request, devmgr's, acpid's and the IOMMU drivers' tables, the
  serial, framebuffer, input, RTC and block drivers' (`serial_labels::TABLE`, `fb_labels::TABLE`,
  `input_labels::TABLE`, `rtc_labels::TABLE`, `blk_labels::TABLE`) with their read of a byte write
  (`serial_labels::decode_write`, `fb_labels::decode_write`), a serial client's of a read's reply
  (`serial_labels::read_reply`), a block client's of a disk's sub-location, from words and from text
  (`blk_location::SubLocation`), the `test-fault` and `test-dma` fixtures'
  (`test_fault_labels::TABLE`, `test_dma_labels::TABLE`), procmgr's tables of its service and crash
  endpoints (`procmgr_labels::TABLE`, `CRASH_TABLE`), vfsd's of its service endpoint
  (`vfsd_labels::TABLE`) and its read of each request (`decode_mount`, `decode_unmount`,
  `decode_minter`), swapd's (`swapd_labels::TABLE`) and the view service's `viewd_labels::TABLE`
  (`shared/ipc/src/gate.rs`), the view service's decode of its `INIT`, `RESOLVE_COMMAND`,
  `RESOLVE_APP`, `REFERRALS`, `TICKET` and `ADD_VOLUME` requests and sessiond's, a resolver's and
  the leader's of their answers (`viewd_labels`), a filesystem driver's decode of
  `FS_ADD_SESSION_ENDPOINT` and `FS_END_SESSION_ENDPOINT` (`fs_labels::decode_endpoint`) and vfsd's
  of their reply (`fs_labels::endpoint_reply`) and of an `FS_UNMOUNT`'s
  (`fs_labels::unmount_reply`), the reply gate on the shapes the fatal services take
  (`shared/ipc/src/reply.rs`), and the decoders inside the syscall wrappers: a creator's bootstrap
  round, its positional slots, its named entries and a child's request
  (`shared/ipc/src/bootstrap.rs`), devmgr's replies to a driver's ready, class and DMA calls
  (`shared/ipc/src/devmgr_client.rs`, `shared/ipc/src/devmgr_dma_client.rs`), and procmgr's
  `MAKE_RESIDENT` and `MAKE_PRIVATE` replies (`shared/ipc/src/procmgr_debug_client.rs`); a pull
  request whose change can affect it runs it locally (`cargo xtask fuzz ipc`), as it runs
  `hwrng-protocol`, and `kani-fuzz.yml`'s `fuzz` job runs it on each push to `master`.
  The same target reads the table of a serial driver's receive side
  (`serial_labels::RECEIVE_TABLE`), a serial client's read of a write's reply
  (`serial_labels::write_reply`) and an input client's of its events (`input_labels::read_reply`).
- The `proofs` modules of `shared/ipc/src` prove the same decoders, but for those the gaps below
  name: a record and a history reply by their steps (each field at any offset of a payload past its
  longest key, and its length prefixes and each entry at any offset of any payload or reply) and
  whole to a short bound, each request, reply, slot entry, name, stop source, descriptor, list entry
  and candidate on every message or word up to its bounds, each label, event word and process answer
  on every value, each snapshot part at every offset of a buffer past its size, each syscall
  wrapper's decoder on every message up to its bounds, and the request gate on every label, badge
  and request up to its bounds ([testing.md](testing.md) § Bounded verification); CI's `kani` jobs
  run them.
- `procmgr-create` (`xtask/fuzz/targets/src/bin/procmgr-create.rs`) drives
  `procmgr_process_table::property::create_request_holds`
  (`services/procmgr/process-table/src/property.rs`) over a create request's label and words, the
  sizes of its argv/env cap and region, and the blobs the cap carries, from the seeds in
  `services/procmgr/process-table/fuzz/procmgr-create/seeds/`: the split of its caps into their
  roles, the rounds protocol a creator endpoint serves, the argv/env header, the bound on its
  lengths, the memory max, and the tally of the blobs' strings with the process name it reads, fed
  in chunks of any length; a pull request whose change can affect it runs it locally (`cargo xtask
  fuzz procmgr-create`), as it runs `hwrng-protocol`, and `kani-fuzz.yml`'s `fuzz` job runs it on
  each push to `master`.
- The `proofs` modules of `services/procmgr/process-table/src/request_caps.rs`,
  `services/procmgr/process-table/src/creator.rs`,
  `services/procmgr/process-table/src/create_blobs.rs`,
  `services/procmgr/process-table/src/names.rs` and `services/procmgr/process-table/src/lib.rs`
  prove the split of the caps on every label and every count of them, the rounds protocol on every
  label, cap and word, the header and the memory max on every message, the lengths' sum and its
  refusals on every header, cap and region, and the tally and the name by their steps (a chunk from
  any state) and whole to a short bound ([testing.md](testing.md) § Bounded verification); CI's
  `kani` jobs run them.
- `devmgr-acpid` (`xtask/fuzz/targets/src/bin/devmgr-acpid.rs`) drives
  `devmgr_firmware::property::acpid_holds` over a label and the data words of a message, from the
  seeds in `services/devmgr/firmware/fuzz/devmgr-acpid/seeds/`, one or more of each request acpid
  sends devmgr's control thread; a pull request whose change can affect it runs it locally
  (`cargo xtask fuzz devmgr-acpid`), and `kani-fuzz.yml`'s `fuzz` job runs it on each push to
  `master`. The `proofs` modules of `services/devmgr/firmware/src/acpid_request.rs` and
  `services/devmgr/firmware/src/acpid.rs` prove the same decoder ([testing.md](testing.md) §
  Bounded verification); CI's `kani` jobs run them.
- `devmgr-worker` (`xtask/fuzz/targets/src/bin/devmgr-worker.rs`) drives
  `devmgr_firmware::property::worker_holds` over the rights of a capability and the data words of a
  message, read as each request devmgr's registry workers and its DMA thread answer themselves, from
  the seeds in `services/devmgr/firmware/fuzz/devmgr-worker/seeds/`; a pull request whose change can
  affect it runs it locally (`cargo xtask fuzz devmgr-worker`), and `kani-fuzz.yml`'s `fuzz` job
  runs it on each push to `master`. The `proofs` module of
  `services/devmgr/firmware/src/worker_request.rs` proves the same decoders on every request of at
  most 4 words beside a capability of any rights ([testing.md](testing.md) § Bounded verification);
  CI's `kani` jobs run it.
- `svcmgr-defs` (`xtask/fuzz/targets/src/bin/svcmgr-defs.rs`) drives
  `svcmgr_defs::property::svcmgr_defs_holds` over svcmgr's parsers of its recipes and class files
  and over the words of a stop-authority holder's requests, read as keys (`DeathTag`) and as list
  cursors (`ListCursor`), from the seeds in `services/svcmgr/svc-defs/fuzz/svcmgr-defs/seeds/`; a
  pull request whose change can affect it runs it locally (`cargo xtask fuzz svcmgr-defs`), and
  `kani-fuzz.yml`'s `fuzz` job runs it on each push to `master`. The `proofs` modules of
  `services/svcmgr/svc-defs/src/death_tag.rs` and `services/svcmgr/svc-defs/src/stop.rs` prove the
  key's decode on every word and the cursor's on every word and table length
  ([testing.md](testing.md) § Bounded verification); CI's `kani` jobs run them.

**Gaps.**

- The first audit of this section ([#1923](https://github.com/kottlerg/seraph/issues/1923)) read the
  files its mitigations and harness list name and found defects in them. Each is an open item of its
  scope's rolling Issue, titled `<scope>: defects found by review`, until it is fixed, and a
  mitigation above holds only as far as those items leave it. The gaps below name those that leave
  this attacker the most.
- The teardown of a process takes a time its process chose, which grows with the capabilities it
  held: about a tenth of a second for a million on x86_64. It stops nothing and no request waits for
  it, but it delays the end posts, and the return of the memory, of the processes torn down after
  it: those of its own tree, all of them in turn, and one of each other tree of its class for each
  teardown it makes. The part that grows runs in the fair class, below the services' levels, and
  lasts longer while they are busy. It gives way to them between its syscalls and between two steps
  of the deletes that free the process's threads, `CSpace` and address space, none of which grows
  with the capabilities the process held but the step that ends the mappings of an `Mmio` object,
  which the process needs a device capability for
  ([capability-internals.md](../core/kernel/docs/capability-internals.md#teardown) § Teardown). So
  two sessions that end such processes can keep a third session's processes waiting for their
  teardown, one teardown of each session between two of its own, and a service that ends them can do
  so to another service, whose restart then waits, by svcmgr's retries, for the memory of its last
  instance
  ([services/svcmgr/docs/restart-protocol.md](../services/svcmgr/docs/restart-protocol.md)). A
  client's memory stays charged to it until the teardown, so the delay gives it none.
- A session's compromised view service chooses which verified seal of the profile's leader runs.
  sessiond checks that its answer names the app and the entry asked for, and procmgr that the seal
  states that identifier and entry; the app's directory, the root pin and the seal hash are the view
  service's word, so any release of the app that verifies under a root the process tree trusts, an
  older one included, can run as the leader, wherever its bytes come from.
- No list of the fatal services' decoders shows that none is without the property, fuzz target and
  proof rule (1) wants.
- A holder of the Receive right on an endpoint can end the waiting receives of its other receivers
  at will, by deriving receive capabilities, receiving through them and deleting them ([IPC Design §
  Endpoints](ipc-design.md#endpoints)). Each receives again, so the cost is their CPU time; the
  holder gains no right, since it could take their calls instead.
- The reaper is one fair thread for the whole kernel, and takes objects in the order they were left
  to it. It also takes the deletes on that their threads have not finished, a step of one between
  two steps of an object, and frees up to 16 capabilities that derives have taken out of an
  unfinished revoke beside each, so a client whose processes end one after another can take half of
  it while procmgr's releases wait for a CPU, and an object left to it then takes twice as long. A
  client that keeps leaving large objects can take that thread's share of a contended CPU, and
  delays the reclaim of what other processes left behind its own: their memory, the `NoReceiver` of
  callers on an endpoint, and the return of receivers whose receives a revoke, a move or a call
  ended. Its backlog is bounded by the memory it paid for, which stays debited until the reaper has
  freed it, so it runs out of its own memory and takes none of another's. A holder of real-time
  priority on every CPU, which no client has by default, can hold the reaper back for as long as it
  runs ([scheduling-internals.md](../core/kernel/docs/scheduling-internals.md) § Reaper Thread).
- A server that deletes the last capability to an `Mmio` or `IoPort` object a client sent it
  withdraws the mappings and bindings the client made through it, in its own thread, because the
  delete and the revoke of such a capability promise that they are gone. An object holds at most
  four of either, so what it costs the server is bounded for a binding and grows with the size of
  the region for a mapping. Only a holder of device authority has such a capability to send, a
  driver or a service that starts one, so no ordinary client can.
- A client that derives many capabilities below the one a service gave it delays the end of its own
  use of the service, and one bounded part of the service's work for others. The kernel bounds one
  call of the revoke, at 256 capabilities, and a reaper thread of the service's carries on what it
  leaves ([shared/cap-reaper](../shared/cap-reaper/README.md)), one call for one client's capability
  between two of another's. A service above the fair class makes those calls in it, so on a one-CPU
  machine a tree keeps the services below from the CPU for one call at a time, shares it with the
  fair class, and ends later while services keep every CPU ([shared/cap-reaper § The
  level](../shared/cap-reaper/README.md#the-level)). In procmgr threads of its own do so, at the
  same level: below the capability of an exited thread a debugger attached to, one call in each
  process's turn, and below those of a crash service that is gone, to their end, for which a new
  registration of a crash service waits at most 1 s. Below the grants an ended process took through
  a charge-only node handle memmgr makes the calls, at its own level, a bounded number for each
  request of procmgr's. Between two requests, for these as for the rest of that process's memory,
  procmgr's thread goes down to the same level, and yields there after each 20 ms, a fair thread's
  slice. So a service below waits for one request at a time, and a fair thread for a slice
  ([procmgr's README](../services/procmgr/README.md#process-ends) § Process Ends). A process that
  declares itself undebuggable while a debugger holds its threads' capabilities takes one of
  procmgr's four workers for 16 calls a request, and itself waits for as many requests as the
  debugger's copies make. A program that
  wrote a file makes one call when it closes it, for the page it lent the filesystem driver. Where
  the driver kept more than that call ends, or a mapping, the page stays charged to the program
  until the driver has dropped it ([ruststd README](../runtime/ruststd/README.md#file-write-frames)
  § File write frames). What waits for the end is what the client had: its memory and its place in
  the service's tables. Where it was a driver, it is its device too, which devmgr neither gives to a
  driver nor resets before, and with it, for at most 10 s each, a system sleep and the eject of that
  device's card, which devmgr then refuses ([devmgr's
  responsibilities.md](../services/devmgr/docs/responsibilities.md#withdrawal) § Withdrawal). A
  client that asks for a driver of the class meanwhile, and would find none, is answered late, by at
  most the same 10 s, and the reaper's CPU time is the service's. Such a driver can make a sleep
  fail for as long as the end of its copies takes.
- While any program's revoke has not ended, every derive in the system first takes two capabilities
  out of that revoke's tree, which costs it about 1,500 instructions more. A program can leave a
  revoke unfinished on purpose. It costs others only as many derives as half the capabilities it
  had below it, each of which it paid for, and its own derives shorten the tree as theirs do
  ([capability-internals.md](../core/kernel/docs/capability-internals.md#unfinished-revokes)
  § Unfinished Revokes).
- A compromised acpid can hold masked each interrupt line devmgr gives it, by not acknowledging it.
  A device the firmware put on the same line then signals no interrupt, and while the line owes its
  acknowledgement the kernel refuses every system sleep (§ System Sleep).
- The firmware's AML can power the machine off: a `Notify` of a control-method power button with the
  value 0x80, by any method acpid runs, is a press, whether or not a person made one. Firmware is
  trusted (§ Scope), so this counts as its fault and no attack, but a method that notifies without a
  look at its device ends the run at the first signal of its line.
- A server that receives through a Receive capability a client sent it pays, when it deletes the
  capability, for the end of every receive waiting on that endpoint, the client's included ([IPC
  Design § Endpoints](ipc-design.md#endpoints)). A server that receives on an endpoint it was sent,
  as logd does on a session's, trusts whoever its table lets send one.

---

## Disk Images

Implementation status: provisional until v0.13.0
([#686](https://github.com/kottlerg/seraph/issues/686)).

**Attacker.** Anyone who can write a disk the system reads: its partition table, and every block of
a filesystem on it ([signing.md](signing.md) § Threat Model, the same storage writer).

**Assets.** The integrity and availability of vfsd, of the block layer (blockd) and of each
filesystem driver; the blocks of the other partitions and disks; the boot, which needs the root
filesystem mounted; for a filesystem driver that can serve the root, whose death is system death,
the availability of the whole system ([supervision.md](supervision.md) § Filesystem Drivers That Can
Serve the Root).

**Assumptions.** The block driver and its device return the blocks the disk holds (§ Devices covers
a device that does not). Executables and policy files on a filesystem are signed and verified before
use (§ Boot-Chain Signatures), so this boundary is about the parsers, not about what the files say.

**Mitigations.**

- The GUID Partition Table is decoded by a pure crate, `services/blockd/gpt`, under the rules of
  [storage.md](storage.md) § Partition Tables: `parse_header` holds those of a header and of the
  place of its entry array, `parse_entry` those of an entry's range, `collect_partitions` those
  of the array's count, CRC32 and number of used entries and, in `placement_fault`, those of the
  partitions' places, so no block of a disk is in two partitions, and `read_gpt` the choice of the
  backup; `PartitionList::reserve` bounds a disk's list on blockd's heap to 16 KiB before the disk
  is read. A CRC32 detects a corrupt table, not this attacker, who recomputes it.
- No process the boot depends on for good decodes a partition table: blockd does, and vfsd starts
  another when it dies, within a budget ([storage.md](storage.md) § Block Layer). A disk whose table
  took blockd over reaches the blocks of every disk, since blockd holds each one's whole-disk
  capability, the pages of the system reserve, since blockd is a node of it, and no state of
  vfsd's. vfsd checks each of its records with the decoders of
  `shared/ipc/src/blockd_labels.rs` (`DiskRecord::from_words`, `PartitionRecord::from_words`) and
  holds at most `MAX_DISKS` of them (`services/vfsd/disks`), bounds each call, and ends an instance
  that answers otherwise.
- A filesystem driver reaches its disk through a block-device capability badged for its partition:
  the block driver refuses every transfer outside the partition or past the device's capacity, and
  refuses to register a partition past that capacity (`Grants::admit_transfer` and
  `PartitionRequest::read` in `shared/blk-server/src/transfer.rs`). A capability of a partition
  registered read-only writes no block, whatever its holder asks.
- The FAT decoders are a pure crate, `services/fs/fat/fat-parse`: `parse_bpb_geometry` refuses a bad
  signature, a zero divisor, a sector size other than the device's, a cluster size that is not a
  power of two, FAT12, an inconsistent
  geometry, and a volume that declares more sectors than its partition holds, whose length fatfs
  reads from the block driver (`BLK_GET_GEOMETRY`), so every bound derived from the cluster count
  follows the disk; `is_data_cluster` bounds every cluster number read from disk to the data
  region. fatfs bounds a directory's chain walk to the clusters the specification's 65536 entries
  fill (`fat_parse::dir_chain_limit`), and a file's to the clusters before the offset it reads, so
  a cyclic chain ends after a bounded number of sector scans (`ChainWalk` in
  `services/fs/fat/fat-parse/src/dir_walk.rs`, `read_file_data` in
  `services/fs/fat/src/fat.rs`). The hints of the `FSInfo` sector are taken only from a sector that
  carries its three signatures, and only where they can be true of the volume (`parse_fsinfo` in
  `services/fs/fat/fat-parse/src/fsinfo.rs`).
- A disk's own partition table gives a role on the boot disk alone, the disk at the PCI location
  the bootloader reported that carries the boot ESP it booted (`find_boot_disk` in
  `services/vfsd/roles/src/lib.rs`). Another disk takes a role only where the storage statement,
  signed in the configuration role and read through procmgr's verified read, names its partition
  by unique GUID on the disk it binds it to, the boot disk or the disk at a PCI location
  (`resolve_named`), so a written disk at any priority, a copy of the boot disk, or a copy of a
  named disk at another location, neither wins the root or `/esp`, nor a role the statement does
  not name, nor takes or denies a named role, nor makes the root lookup a tie
  ([storage.md](storage.md) § GPT Role-GUID Discovery). The statement is decoded by a
  pure crate, `shared/storage-statement`, which refuses the whole file on any error.
- The inputs of a filesystem driver that can serve the root follow the four rules of a fatal service
  ([supervision.md](supervision.md) § Filesystem Drivers That Can Serve the Root), against this
  attacker, its clients (§ IPC Handlers) and the block driver. fatfs is the one such driver, and
  meets them in the code named here; the gaps below list where it does not. (1) Decoders: of its
  volume, `services/fs/fat/fat-parse`, as above; of its requests, the gate over
  `namespace_protocol::driver::TABLE` and the decoders beside it
  (`shared/namespace-protocol/src/driver.rs`) and `decode_endpoint` in
  `shared/ipc/src/fs_labels.rs`, whose targets and proofs § IPC Handlers lists. (2) Waits: each log
  message ends within `LOG_CALL_TIMEOUT_MS` (`shared/log/src/lib.rs`), and fatfs waits on no client:
  it lends a client a copy of a file's bytes and needs no page back. (3) Per-client resources: the
  records of a session and its opens, and each page lent, are charged to the client's budget node
  (`services/fs/session/src/charged.rs`, `services/fs/session/src/sessions.rs`), one open holds at
  most `PAGES_PER_OPEN` lent pages (`services/fs/session/src/lent.rs`), vfsd has the driver serve at
  most `MAX_SESSION_ENDPOINTS` per-session endpoints (`services/fs/session/src/endpoints.rs`), and
  one request ends at most `FIRST_CALLS` of the capabilities clients derived, with one call each
  (`services/fs/session/src/ends.rs`). What fatfs pays itself it counts against the endpoint a
  client's requests come in on, beneath totals sized by the machine's RAM: its sessions, with the
  liveness Notification of each, and its capability slots (`services/fs/session/src/tally.rs`, by
  the rule in `services/fs/session/src/share.rs`), whose counts bound its part of the index of ids
  (`services/fs/session/src/pool.rs`) and of the reaper's queue too; and the nodes its walks reach
  (`services/fs/fat/fat-parse/src/node_slab.rs`, `services/fs/fat/src/backend.rs`). [Resource
  Limits](limits.md) § fs-fat gives the values, and what a session is sure of when many hold some.
  (4) Replies: a transfer's through the reply gate (`ipc::reply::take`) and a region's state through
  `ipc::blk_region::state`, both called in `services/fs/fat/src/cache.rs`, and logd's answer to a
  log message through `StreamAnswer::take` (`shared/ipc/src/stream_labels.rs`).

**Fuzz targets and proof harnesses.**

- `gpt` (`xtask/fuzz/targets/src/bin/gpt.rs`) drives `blockd_gpt::property::gpt_holds` over a header
  block and a whole disk, from the seeds in `services/blockd/gpt/fuzz/gpt/seeds/`; a pull request
  whose change can affect it runs it locally (`cargo xtask fuzz gpt`), `kani-fuzz.yml`'s `fuzz`
  job runs it on each push to `master`, and the campaign for 30 minutes.
- The `proofs` module of `services/blockd/gpt/src/lib.rs` proves the property's check of a header
  and of an entry over every input, the choice between the two copies, the check of the partitions'
  places over every list of up to 4 entries, and, by induction, the CRC32 and the entry-array walk
  ([testing.md](testing.md) § Bounded verification); CI's `kani` jobs run them.
- `vfsd-roles` (`xtask/fuzz/targets/src/bin/vfsd-roles.rs`) drives
  `vfsd_roles::property::roles_hold` over the partitions of several disks, from the seeds in
  `services/vfsd/roles/fuzz/vfsd-roles/seeds/`, and the `proofs` module of
  `services/vfsd/roles/src/lib.rs` proves, by induction, the lookup on a disk, the boot-disk search
  and the named resolution. `kani-fuzz.yml` runs the target and the proofs on each push to `master`.
- `ipc` drives the decoders of blockd's records, whose proofs are in the `proofs` module of
  `shared/ipc/src/blockd_labels.rs` (§ IPC and Capability Transfer).
- `storage-statement` (`xtask/fuzz/targets/src/bin/storage-statement.rs`) drives
  `storage_statement::property::storage_statement_holds` from the seeds in
  `shared/storage-statement/fuzz/storage-statement/seeds/`, and the `proofs` module of
  `shared/storage-statement/src/lib.rs` proves the line parser, the GUID, path and disk forms and
  the conflict check. `kani-fuzz.yml` runs the target and the proofs on each push to `master`.
- `fat` (`xtask/fuzz/targets/src/bin/fat.rs`) drives `fatfs_parse::property::fat_holds` over a
  sector read as sector 0, as an `FSInfo` sector, as a FAT sector and as a directory sector, from
  the seeds in `services/fs/fat/fat-parse/fuzz/fat/seeds/`: the BPB decode and the place of each
  data cluster, the `FSInfo` hints read and written, the FAT entry read and write and its reading as
  a chain's link, the short entries and the short names an insert reads, the long-name runs and
  their encoding, the removal and free-run scans, and the numeric tails.
- `fat-volume` (`xtask/fuzz/targets/src/bin/fat-volume.rs`) drives
  `fatfs_parse::property::volume_holds` over a whole small volume, from the seeds in
  `services/fs/fat/fat-parse/fuzz/fat-volume/seeds/`, a cyclic chain and a link outside the data
  region among them: each read-only directory walk answers what the directory holds, or the fault
  that ends it, within a bounded number of reads.
- The `proofs` module of `services/fs/fat/fat-parse/src/lib.rs` proves the BPB decode, the cluster
  places, the `FSInfo` hints, the FAT entries, the short entries and their match over every input,
  and, by induction, a directory's chain, the long-name run, its UTF-8 assembly and the two slot
  scans. `kani-fuzz.yml` runs both targets and the proofs on each push to `master`.

**Boundaries the storage design adds.** Design intent; not yet implemented. Each line names the
Issue that lands it, and its decoders, limits and gaps are listed here when it does.

- **Driver selection** ([#884](https://github.com/kottlerg/seraph/issues/884);
  [storage.md](storage.md) § Driver selection and attach). The block layer compares a bounded window
  of a partition with the content signatures the installed fs drivers declare, and decodes nothing
  in it. Whoever writes a partition that has a role therefore chooses which of the installed, signed
  drivers decodes it, or that none does and it is not mounted. The bytes choose no partition, path
  or ceiling.
- **Each fs driver's decoders of on-disk bytes** run in the driver's own process, whose block
  capabilities are the partitions of one storage unit ([storage.md](storage.md) § Storage Units and
  the Statement). As built that is one partition; with units of several
  ([#1958](https://github.com/kottlerg/seraph/issues/1958)), one taken over reaches every mount of
  its unit, every dataset of a pool included, and no other unit's blocks.
- **Pool labels** ([#2005](https://github.com/kottlerg/seraph/issues/2005)) are decoded by the
  pool's driver alone, and only on members a signed line names; the block layer compares the
  signature within them and decodes none. They cannot add a member. A written member can make its
  pool refuse to open.
- **The root unit's entry** in the boot bundle
  ([#2012](https://github.com/kottlerg/seraph/issues/2012)) is signed, and the bootloader
  verifies it, so nothing written on a disk changes which partitions the root unit has. It binds
  each to a disk's location as the statement does, with the gap below.
- **Checkers** ([#1961](https://github.com/kottlerg/seraph/issues/1961)) decode a whole volume,
  in a process that holds a read-only grant, before the volume's driver starts.
- **Attributes on a medium this attacker writes**
  ([#1996](https://github.com/kottlerg/seraph/issues/1996)) only narrow or hide, beneath the
  mount's ceiling, which nothing on the mounted medium sets ([storage.md](storage.md) § Mount
  Policy, § Rights Metadata). A forged one denies access within its own mount, or leaves out a
  restriction the owner had set.
- **The protected-path table** ([#1997](https://github.com/kottlerg/seraph/issues/1997)) is
  compiled into vfsd and verified with it, so no written block opens a protected path
  ([storage.md](storage.md) § Protected Paths).
- **Key material** ([#1999](https://github.com/kottlerg/seraph/issues/1999)) is in the memory of
  the encrypting service alone ([storage.md](storage.md) § Encryption Placement). The attacker
  who writes the disk reads no plaintext of an encrypted volume, and can corrupt it unnoticed by
  that layer, whose cipher does not authenticate.

**Gaps.**

- A header's fields bound one another: `first_usable_lba` bounds the entry array the same header
  places, so an attacker who sets both, and recomputes the CRC32s, lengthens the entry walk to the
  entries `num_parts` declares, which the device's capacity then bounds. The usable range that
  bounds the partitions is the same header's claim: it leaves out that header and its array, and
  can take in the blocks of the disk's other copy, so a partition can cover that copy, and a
  filesystem driver given it can rewrite it.
- A named partition is bound to the PCI location the statement names for its disk, which the
  machine's topology sets and no disk proves. A disk placed at that location while the named disk is
  absent (not attached, removed, or not yet served) that carries the named unique GUID and type,
  which are written on a disk and readable, takes that role (`/data/owners` at its path, or swap,
  whose pages it then stores and serves back); one placed there beside the named disk (two
  namespaces or units behind one controller) denies it, skipped and logged, and the boot goes on. A
  statement signed earlier at a security version the machine still admits verifies, and names what
  it named ([#1416](https://github.com/kottlerg/seraph/issues/1416)).
- The storage statement has no index, so its removal is not detected. Deleting or corrupting it
  takes from other disks the roles it gave them, and every role then resolves on the boot disk. It
  would also lift a restriction the statement puts on the boot disk's own data partition, which then
  mounts by its type GUID, read-write with every right: `ro` on a unit and `rights=` on a mount
  (design intent; not yet implemented, [#1958](https://github.com/kottlerg/seraph/issues/1958);
  [storage.md](storage.md) § Mount Policy). [#2895](https://github.com/kottlerg/seraph/issues/2895)
  decides what a missing or refused statement does.
- Two disks at the boot controller's location that both carry the boot ESP (two namespaces or
  units behind one controller), or, with a controller that reports no PCI location, a copy of the
  boot disk anywhere, leave no boot disk, and the boot halts: a driver of such a controller
  defines a finer location fact first. Where the bootloader's PCI segment and devmgr's differ (a
  Device-Tree-only platform with several ECAM host bridges and no `linux,pci-domain`), no disk is
  at the location and the boot halts the same way.
- No target drives fatfs's own logic over a corrupt volume (its cache, allocation, file-chain walks
  and write paths): the targets drive the parser crates only.
- fatfs does not meet rule 2 for the block driver. Every block request is a call with no timeout
  (`block_call` in `services/fs/fat/src/cache.rs`), made while the driver serves no other request of
  its mount, and the wait for a region at the mount has no bound while the block driver answers that
  it is pending (`region_ready` in the same file). A block driver that receives a request and never
  answers stops the mount, for the root every later read of it
  ([#2880](https://github.com/kottlerg/seraph/issues/2880)).
- fatfs does not meet rule 4 for two replies of the block driver, which it reads outside the reply
  gate: the geometry's, whose word count it does not check (`query_geometry` in
  `services/fs/fat/src/main.rs`), and a region registration's (`register_buffer` in
  `services/fs/fat/src/cache.rs`) ([#2880](https://github.com/kottlerg/seraph/issues/2880)).
- The driver of the root filesystem's disk never restarts either, and its loss is system death, but
  the four rules do not bind it ([#2883](https://github.com/kottlerg/seraph/issues/2883)).

---

## ELF Loading

Implementation status: provisional until v0.13.0
([#686](https://github.com/kottlerg/seraph/issues/686)).

**Attacker.** The storage writer of § Boot-Chain Signatures, who supplies the bytes of any image in
the bootstrap bundle or the root filesystem but holds no trusted key; a process that asks procmgr
to create a process from a Memory capability it holds; and the creator of an agent
(`CREATE_UNSEALED`), which hands procmgr an ELF that no record verifies and whose every byte it
chose ([signing.md](signing.md) § Code with no signer).

**Assets.** The integrity of the loading stage (the bootloader, init, procmgr) and of the process it
builds.

**Assumptions.** An image a trusted key signed was built from the project's sources; a defect in a
loader reached only through such an image is a defect, not an attack.

**Mitigations.**

- Every loader verifies an image's signature before it parses any of its ELF bytes, on a copy no
  other process can write: the bootloader the kernel and `init` (`verify_bundle`, `verify_and_load`
  in `core/boot/src/main.rs`), procmgr every image it creates (`services/procmgr/src/image.rs`);
  init loads memmgr and procmgr only from boot modules the bootloader verified
  ([signing.md](signing.md) § Verifier Discipline).
- devmgr parses no byte of a drivers-directory file before procmgr has verified it: it reads only
  the entries the directory's signed index names, and procmgr reads each entry once into a run only
  memmgr can write and verifies it in the driver role under its install path
  (`procmgr_labels::READ_VERIFIED`, refused to a reader whose policy loads no driver); devmgr runs
  `elf::validate_executable`, `elf::find_note_streaming` and the declaration decoder over the
  verified body alone, once its SHA-512 is the index line's, and creates the driver from the same
  run, which procmgr verifies again (`verified_decl` in `services/devmgr/src/decls.rs`;
  [driver-binding.md](driver-binding.md) § Declaration Bounds).
- The ELF parser, `shared/elf`, reads only inside the slice it is given: `validate_executable`
  checks the identification, the type, the machine and the program-header table's bounds;
  `load_segments` refuses a segment whose file bytes lie past the image; `validate_relative_relocs`
  refuses a relocation of another type or one whose target lies outside the image's span. The
  bootloader also refuses kernel segments that overlap or an entry point outside them
  (`validate_kernel_layout` in `core/boot/src/elf.rs`).
- The kernel parses no ELF header: it maps the segments of `init` that the bootloader decoded into
  `BootInfo.init_image` and, for a position-independent `init`, applies the relocation table the
  bootloader located (refusing a record of another type, or a table over 4 MiB) at a randomized bias
  (`pie_rebase_init_image` in `core/kernel/src/main.rs`, `core/kernel/src/mm/init_reloc.rs`).
- procmgr loads an agent's ELF only for a creator whose entry declares `runs-unsealed`, below the
  leader of a process tree its profile flags (`ProcessTable::agent_identity` in
  `services/procmgr/process-table/src/lib.rs`), reads it once into frames only it maps, and plans
  every create's load through one function, `elf::plan`, which composes the parsers above, holds the
  TLS template's initialised bytes and the RELRO span inside the load span, and is fuzzed and proven
  on that path; the agent is loaded private and runs with the app role alone
  (`services/procmgr/src/unsealed.rs`; [signing.md](signing.md) § Verifier Discipline, The unsealed
  exception). It runs under its creator's view (`INHERIT_VIEW`) and holds nothing more, since the
  view service refuses its `LAUNCH_VIEW`. In the image set the shell's entry and the runner's,
  `seraph.run`'s, carry `runs-unsealed`, as an interpreter's would, and no profile the image ships
  flags a tree, so in a shipped session procmgr parses no agent's ELF; test profiles alone flag a
  tree: usertest's, and svctest's `job-leader` session's.

**Fuzz targets and proof harnesses.**

- `elf` (`xtask/fuzz/targets/src/bin/elf.rs`) drives `elf::property::elf_holds` over an image and
  over a raw relocation table, from the seeds in `shared/elf/fuzz/elf/seeds/`: the header checks,
  `load_segments`, `tls_segment`, `load_span`, `relro_span`, `rela_table`, the relocation
  decode, validation and application, `find_note`, `parse_stack_note`, `find_note_streaming`,
  and the load plan that composes them (`plan`).
  A pull request whose change can affect it runs it locally (`cargo xtask fuzz elf`),
  `kani-fuzz.yml`'s `fuzz` job runs it on each push to `master`, and the campaign for 30 minutes.
- The `proofs` module of `shared/elf/src/lib.rs` proves the same property by induction over
  each walk ([testing.md](testing.md) § Bounded verification); CI's `kani` jobs run them. A step
  proof runs each walk's step on any element and any state (a program header, a dynamic entry and
  any gathered tags, a relocation record, a note record at any offset, a section header), and a
  base proof runs each walk whole on a short table at a fixed place: two program headers at
  offset 64, two dynamic entries after them, two relocation records, 48 bytes of note records, and
  two section headers at offset 64 for a short section name and owner, which the name-compare and
  note-step proofs stand behind for the stack note's. The program-header, section-header and
  file-range reads are proven at any place, and so is the load plan's own check, that the TLS
  template and the RELRO span lie inside the span (`every_planned_range_lies_in_the_planned_span`).
  The loops that drive the steps, and the plan's composition of the parsers, are left to the fuzz
  target.
- `driver-binding` (`xtask/fuzz/targets/src/bin/driver-binding.rs`) drives
  `driver_binding::property::decl_holds` over a declaration descriptor, from the seeds in
  `shared/driver-binding/fuzz/driver-binding/seeds/`: the header, the field walk, each field's
  form and bounds, the finish, and the round trip of a declaration taken through `encode`. A pull
  request whose change can affect it runs it locally (`cargo xtask fuzz driver-binding`),
  `kani-fuzz.yml`'s `fuzz` job runs it on each push to `master`, and the campaign for 30 minutes.
- The `proofs` module of `shared/driver-binding/src/decl.rs` proves the same property by
  induction over the field walk ([testing.md](testing.md) § Bounded verification); CI's
  `kani` jobs run them. The header and the field cut are proven on any descriptor up to
  their bounds, the step on any field of a payload up to 33 bytes into any builder its invariant
  admits, and the finish on any builder. The loop that drives the steps, and the round trip of a
  declaration taken through `encode`, are left to the fuzz target.

**Gaps.**

- A whole older `/system/services/drivers/` directory with its older signed index, at a security
  version the floor admits, verifies, so the storage writer can put back the drivers the deployer
  once installed, as for a configuration directory
  ([#1416](https://github.com/kottlerg/seraph/issues/1416)).

---

## Boot Handover

Implementation status: provisional until v0.13.0
([#686](https://github.com/kottlerg/seraph/issues/686)).

**Attacker.** The storage writer of § Boot-Chain Signatures, acting on the EFI System Partition: it
can edit the bootstrap bundle's header, which is not signed, and replace any of its entries.

**Assets.** The kernel and init images and the boot modules as the bootloader hands them on; the
memory each boot module occupies; the boot's completion.

**Assumptions.** The bootloader, once running, executes as built, so the `BootInfo` it writes and
the kernel's `InitInfo` are trusted. Firmware's ACPI and Device Tree tables are trusted as firmware
is.

**Mitigations.**

- The bundle header is parsed by `abi/boot-protocol`'s `bundle` module, which refuses an entry past
  the end of the file or off a page boundary, and the bootloader verifies every entry under its
  entry name before it uses any, refuses entry bodies out of order or sharing a page, two entries
  of one name, a missing `init`, a missing boot-time policy, and an entry not named by an install
  path. The bundle's signed index names every other entry with the SHA-512 of its body: the
  bootloader verifies it before it parses it, refuses an entry the index does not name and a name
  of the index the bundle lacks before it verifies any other entry, and refuses an entry whose body
  is not its line's (`verify_bundle` in `core/boot/src/main.rs`; [signing.md](signing.md) § Which
  Stage Verifies What).
- The kernel checks the `BootInfo` it receives before it uses it (`validate_boot_info` in
  `core/kernel/src/validate.rs`); this is a consistency check on a trusted producer, not a defence
  against this attacker.
- The kernel hands init its `InitInfo` in read-only pages, and init refuses one of another protocol
  version (`services/init/src/main.rs`).

**Fuzz targets and proof harnesses.**

- `boot-protocol` (`xtask/fuzz/targets/src/bin/boot-protocol.rs`) drives
  `boot_protocol::property::boot_protocol_holds` over a bundle and a framebuffer record, from the
  seeds in `abi/boot-protocol/fuzz/boot-protocol/seeds/`, and `init-protocol`
  (`xtask/fuzz/targets/src/bin/init-protocol.rs`) drives
  `init_protocol::property::init_protocol_holds` over a request and a module-name table, from the
  seeds in `abi/init-protocol/fuzz/init-protocol/seeds/`; a pull request whose change can affect
  them runs them locally (`cargo xtask fuzz boot-protocol`, `cargo xtask fuzz init-protocol`),
  `kani-fuzz.yml`'s `fuzz` job runs them on each push to `master`, and the campaign for 30 minutes
  each.
- The `proofs` modules of `abi/boot-protocol/src/lib.rs` and `abi/boot-protocol/src/bundle.rs` prove
  `FramebufferInfo::from_bytes` on every record, the bundle's `parse_header` and `entry_at` on every
  input of up to two entries, and, by induction, the walk of the entry headers; that of
  `abi/init-protocol/src/lib.rs` proves the trim of every name and, by induction, `find_module_slot`
  ([testing.md](testing.md) § Bounded verification). CI's `kani` jobs run them.
- `devmgr-firmware` (`xtask/fuzz/targets/src/bin/devmgr-firmware.rs`) drives
  `devmgr_firmware::property::firmware_holds` over an input read as each firmware table devmgr's
  `firmware` crate interprets, from the seeds in
  `services/devmgr/firmware/fuzz/devmgr-firmware/seeds/`: the MADT, the DMAR, the RIMT, a DSDT or
  SSDT's AML with each reported device's resource template, a resource template, and a flattened
  device tree. `firmware-tables` (`xtask/fuzz/targets/src/bin/firmware-tables.rs`)
  drives `firmware_tables::property::tables_holds` over the formats both devmgr and the bootloader
  read, from the seeds in `shared/firmware-tables/fuzz/firmware-tables/seeds/`: the RSDP, an SDT
  header, the XSDT, the MCFG, the MADT, the FADT, the DMAR, the SPCR, and a flattened device tree.
  `boot-firmware` (`xtask/fuzz/targets/src/bin/boot-firmware.rs`) drives
  `boot_firmware::property::boot_firmware_holds` over the bootloader's readings of them, from the
  seeds in `core/boot/firmware/fuzz/boot-firmware/seeds/`: a memory map with the range a table
  claims, the MADT, RHCT, SSDT, TPM2, SPCR, DMAR, FADT and FACS the bootloader reads, the aperture
  seeds of any ACPI table, a flattened device tree, and a list of CPU IDs. A pull request whose
  change can affect them runs them locally (`cargo xtask fuzz boot-firmware`), `kani-fuzz.yml`'s
  `fuzz` job runs them on each push to `master`, and the campaign for 30 minutes each.
- The `proofs` modules of `shared/firmware-tables/src/acpi.rs`,
  `shared/firmware-tables/src/fadt.rs`, `shared/firmware-tables/src/dmar.rs`,
  `shared/firmware-tables/src/spcr.rs` and `shared/firmware-tables/src/fdt.rs` prove that crate's
  property ([testing.md](testing.md) § Bounded verification): the RSDP, an SDT header, the XSDT up
  to two entries, the FADT, the SPCR and the device tree's header whole on any input up to their
  bounds; the MCFG, the MADT, the DMAR and the
  device tree by their steps: each table's end, an MCFG entry, a MADT structure, a DMAR remapping
  structure, a device tree token, a `reg` read and the `compatible` match, at any place. Those of
  `services/devmgr/firmware/src/acpi.rs`, `services/devmgr/firmware/src/dmar.rs`,
  `services/devmgr/firmware/src/rimt.rs`, `services/devmgr/firmware/src/aml.rs` and
  `services/devmgr/firmware/src/dtb.rs` prove devmgr's interpretations: the MADT's
  interrupt-controller window and each structure's interpretations; the DMAR's flags and each device
  scope; the RIMT by its end, each node and ID mapping; the AML by each term, the record of a
  `Name`'s value, the take of a `_CID` value and of each element of a `_CID` `Package`, the take of
  a `Method` and the rule that reports a device, and one resource descriptor after any count of
  resources; and the device tree walk's step over the structure block and the step of an ECAM node's
  read from any state, the reads of the node's properties and its window, and the fallback segments.
  Those of `core/boot/firmware/src/region.rs`, `core/boot/firmware/src/acpi.rs`,
  `core/boot/firmware/src/seeds.rs`, `core/boot/firmware/src/dtb.rs`,
  `core/boot/firmware/src/cpus.rs` and `core/boot/firmware/src/isa.rs` prove the bootloader's: each
  memory-map descriptor's reading and its refusal or advance, the check that bounds every table's
  slice before any decode
  ([core/boot/docs/firmware-parsing.md](../core/boot/docs/firmware-parsing.md) § Table Bounds); each
  MADT structure's layout and the IMSIC layout, an RHCT node's header, the `VGIA` scan, the TPM2
  window and the SPCR's MMIO base; each aperture seed; the record of a CPU ID and the sizing of the
  CPU-ID array; and the steps of the compatible, CPU and interrupt-controller walks of the device
  tree from any state, the `mmu-type` claim, the time base, the IMSIC files and the ISA string's
  match. CI's `kani` jobs run them. The loops that drive the steps are left to the fuzz targets.

**Gaps.**

- The bundle header is unsigned, and the index binds the entries to one another but not to the
  boot: a whole other signed bundle with its own index, at a security version the machine's floor
  admits, verifies, as an older signed configuration directory does (§ Boot-Chain Signatures,
  Gaps; [signing.md](signing.md) § Threat Model).

---

## Devices

Implementation status: provisional until v0.13.0
([#686](https://github.com/kottlerg/seraph/issues/686)).

**Attacker.** A device that does not behave as its specification states, whether faulty, malicious,
or hot-added; and a driver process compromised through its other inputs, which programs its device's
DMA engine and registers.

**Assets.** The memory of the kernel and of every other process; the frames a client lends a driver;
the other devices; interrupt delivery.

**Assumptions.** An IOMMU confines DMA as its specification states, and firmware's DMAR or RIMT
describes the remapping units truly.

**Mitigations.**

- A driver programs its device only with device addresses devmgr returns for frames it maps, and
  where a remapping unit confines the device, the device reaches exactly those frames and its
  reserved ranges ([device-management.md](device-management.md) § DMA Safety Model, § DMA
  Authorisation; `services/devmgr/src/dma.rs`).
- Under the signed boot-time policy's `dma-confinement = required`, devmgr starts no driver for a
  DMA-capable device no unit confines (`firmware::dma::admits` in
  `services/devmgr/firmware/src/dma.rs`; [device-management.md](device-management.md) § Required DMA
  Confinement).
- When a DMA-capable driver dies or is withdrawn, its frames return to the pool only after the
  device is blocked in the IOMMU, or its bus mastering is off, its BARs revoked and its reset
  confirmed; otherwise they stay quarantined for the boot
  ([device-management.md](device-management.md) § DMA-Safe Teardown; `firmware::withdrawal` in
  `services/devmgr/firmware/src/withdrawal.rs`).
- devmgr holds the frames of every standing DMA mapping by a read-only mapping in an address space
  of its own that no thread runs in, which a lender's revoke does not withdraw: memmgr keeps the
  frames out of its pool, and the kernel refuses a retype over them, until the device can no longer
  reach them, and `DMA_MAP` refuses a revoked capability and one whose region holds a kernel object
  ([device-management.md](device-management.md) § DMA-Safe Teardown; `HoldSpace` in
  `services/devmgr/src/dma.rs`).
- devmgr carves each driver's MMIO, interrupt and DMA capabilities from its device's record
  ([driver-binding.md](driver-binding.md) § Declaration Bounds), and only devmgr writes a function's
  MSI-X table; with VT-d interrupt remapping on, a device's interrupt write is delivered only
  through an entry written for its own requester ID, and on riscv64 a confined device reaches only
  the interrupt files its domain maps ([device-management.md](device-management.md) § IOMMU
  Discovery and Programming, § Interrupt Delivery; `carve_pci_device` and `give_msix` in
  `services/devmgr/src/bind.rs`, `services/devmgr/src/intremap.rs`, `reach_interrupt_file` in
  `services/devmgr/src/dma.rs`).
- devmgr's scan of PCI configuration space ends whatever a device answers, and records only values
  in range: each loop has a fixed bound, a capability list ends at a pointer into the standard
  header or after as many entries as it has slots, and an MSI-X table, its Pending Bit Array and a
  `VirtIO` structure are recorded only inside an MMIO BAR the scan sized (`scan` in
  `services/devmgr/firmware/src/scan.rs`; `CapabilityWalk`, `Msi::decode` and `Msix::decode` in
  `services/devmgr/firmware/src/pci.rs`).
- A driver takes a used-ring element only for a chain it has outstanding, with its length clamped
  to the chain's device-writable buffers, and refuses a used index past its outstanding chains,
  freeing nothing on a refusal; it reads each device-written field once and never reads back the
  descriptor table or the available index, and reads a 64-bit configuration field only whole, and
  fields it reads together only all, under one configuration generation (`Chains::take_used` in
  `services/drivers/virtio/core/src/virtqueue.rs`, `settle` and `settle_with` in
  `services/drivers/virtio/core/src/pci.rs`).
- A block driver that loses a request resets its device before it gives the client's memory back,
  and exits without replying when the device does not acknowledge the reset (`quiesce_device` in
  `services/drivers/virtio/blk/src/main.rs`).

**Fuzz targets and proof harnesses.**

- `virtio-core` (`xtask/fuzz/targets/src/bin/virtio-core.rs`) drives
  `virtio_core::property::virtio_core_holds` over the life of a split virtqueue, in which the device
  writes anything into its used ring, its descriptor table and its available index, and over the
  reads of a configuration word and of a 64-bit configuration field, from the seeds in
  `services/drivers/virtio/core/fuzz/virtio-core/seeds/`; a pull request whose change can affect it
  runs it locally (`cargo xtask fuzz virtio-core`), `kani-fuzz.yml`'s `fuzz` job runs it on each
  push to `master`, and the campaign for 30 minutes.
- The `proofs` modules of `services/drivers/virtio/core/src/virtqueue.rs` and
  `services/drivers/virtio/core/src/pci.rs` prove, by induction over a queue's life, that every
  chain submitted and every used element taken keeps the queue's bookkeeping consistent and frees
  only an outstanding chain, and the placement of a configuration word and the settling of a 64-bit
  read ([testing.md](testing.md) § Bounded verification); CI's `kani` jobs run them.
- `devmgr-pci` (`xtask/fuzz/targets/src/bin/devmgr-pci.rs`) drives
  `devmgr_firmware::property::pci_holds` over the scan of a configuration space of up to 8 functions
  of any header, BARs and capability list, each record judged against a second reading of the
  header, and over the scan of a device that answers each read with any bytes, from the seeds in
  `services/devmgr/firmware/fuzz/devmgr-pci/seeds/`; a pull request whose change can affect it runs
  it locally (`cargo xtask fuzz devmgr-pci`), and `kani-fuzz.yml`'s `fuzz` job runs it on each push
  to `master`.
- The `proofs` modules of `services/devmgr/firmware/src/pci.rs` and
  `services/devmgr/firmware/src/scan.rs` prove the start and each step of the capability-list walk
  by induction, the decode of an MSI and of an MSI-X capability of any registers, and the scan's
  steps over a function of any image: the functions probed, a function's identity, its BARs, and the
  message capability or `VirtIO` structure at any slot ([testing.md](testing.md) § Bounded
  verification); CI's `kani` jobs run them.
- The booted `dma-confinement` and `hotplug` cases test the confinement policy and hot-add
  ([testing.md](testing.md) § Gating).
- svctest's `blk_regions` phase tests the hold: a registered region's frames whose lender revoked
  and released them stay deferred until the region ends, and no retype carves a registered region.

**Gaps.**

- With no IOMMU, or none that can be programmed, under the default `opportunistic` policy, every
  DMA-capable driver runs unconfined, and its device can reach any physical address it can address
  ([device-management.md](device-management.md) § DMA Safety Model).
- On x86-64 with interrupt remapping off, a device whose DMA engine writes to the interrupt range
  can raise any vector on any CPU whose APIC id is below `0xFF`, exception vectors included
  ([device-management.md](device-management.md) § Message-Signaled Interrupts). Message-signaled
  interrupts are not yet validated on hardware
  ([#924](https://github.com/kottlerg/seraph/issues/924)).
- A block device reaches a registered client region from its registration to its unregistration,
  not only during one request
  ([services/drivers/virtio/blk/README.md](../services/drivers/virtio/blk/README.md) § DMA
  Discipline).

---

## Boot-Chain Signatures

Implementation status: provisional until v0.13.0
([#686](https://github.com/kottlerg/seraph/issues/686)). [signing.md](signing.md) is authoritative
for this boundary; this section summarizes its threat model.

**Attacker.** Anyone who can write the storage the system boots and runs from (the EFI System
Partition, the bootstrap bundle and the root filesystem) and who holds no private key the system
trusts ([signing.md](signing.md) § Threat Model).

**Assets.** The guarantee that only code and policy signed by a trusted key, in the role it runs in,
at a security version the machine admits, boot and run.

**Assumptions.** The system-wide assumptions above. Secure Boot, where the firmware enforces it,
binds the bootloader to the firmware's db ([signing.md](signing.md) § Secure Boot).

**Mitigations.** Every object carries a composite Ed25519 and ML-DSA-65 signature over its hash,
roles, name, architecture and security version; the bootloader verifies the kernel and every bundle
entry, and procmgr every image it creates and every file a reader asks it to, in the one role the
reader names, each on a copy no other process can write, with one exit on failure and no fallback
([signing.md](signing.md) § Which Stage Verifies What, § Verification, § Verifier Discipline). A
signing key may sign only what every link of its chain allows, a chain of at most three keys, a
root, at most one intermediate and the signing key, each certificate's identifier prefix under its
issuer's and a certificate with a prefix holding the app role alone, and a revoked key id at any
link refuses the record ([signing.md](signing.md) § Certificate Format, Chains). An identifier
prefix on an app-only certificate keeps the key to its party's identifiers in the seals it signs:
`shared/objsig` passes over a record whose chain's prefixes exclude the seal's identifier or a group
(`objsig::app::verify_seal`), and procmgr verifies seals so at a reader's request and at a create
from an app ([signing.md](signing.md) § Seals and Sets). A body procmgr keeps between creates of an
app loads only for a create whose own verified seal names its SHA-512 and length, from a copy
mapped read-only in procmgr alone ([signing.md](signing.md) § Verifier Discipline, Retained bodies).
A machine root counts for the app role
alone, and only in the process trees given it: procmgr builds a tree's anchor set once, on
sessiond's `TRUST_EXTEND`, from trust files of a provisioning statement it verified in the
machine-configuration role under an admitted pin, and every child inherits it
([signing.md](signing.md) § Scopes; `services/procmgr/src/trust.rs`,
`services/sessiond/src/trust.rs`). The machine's security floor is kept in firmware storage and
raised, a bound on the running system only where the firmware confines that storage from it
([signing.md](signing.md) § Trust Store, The effective lock), and the enrolled trust store changes
only by a request signed in the enrolment role or confirmed at the console ([signing.md](signing.md)
§ Rollback Floor, § Trust Store). The boot runs under the stricter of the lock in the enrolled store
and the built-in store's, read once the floor check has passed and before any trust request, and the
variable's lock loosens only under the store's `lock_root` for one `machine_id` and `generation`;
the enrolled store holds root pins, each key in a key file on the ESP used only when its SHA-512
equals the pin, so a deleted key file denies its root and blocks no signed revocation
([signing.md](signing.md) § Trust Store). Code no key signed runs only as an agent of an app entry
that declares `runs-unsealed`, in a process tree its profile flags, under its creator's view: in the
image set the shell's entry and the runner's carry the attribute, as an interpreter's would, since
each runs a file a person names, and no profile the image ships flags a tree, so no shipped session
creates an agent ([signing.md](signing.md) § Code with no signer). The code is `shared/objsig` (the
formats and the verifier), `shared/crypto` (the primitives), `core/boot/src/main.rs`,
`core/boot/src/rollback.rs`, `core/boot/src/enrolment.rs`, `core/boot/src/secure_boot.rs`,
`services/procmgr/src/image.rs`, `services/procmgr/src/retained.rs`,
`services/procmgr/src/app_read.rs`, `services/procmgr/src/app_create.rs` and
`services/procmgr/src/unsealed.rs`.

Planned mitigations, each design intent in [signing.md](signing.md) until its Issue builds it:

- Owner tree sets: an owner root counts for the app role alone, and only in its owner's process
  trees, through the anchor set procmgr builds for a machine root
  (`services/procmgr/src/trust.rs`; [#2172](https://github.com/kottlerg/seraph/issues/2172)).

**Fuzz targets and proof harnesses.**

- `objsig` (`xtask/fuzz/targets/src/bin/objsig.rs`) drives `objsig::property::objsig_holds` over an
  input read as a signed object, signed attributes, a certificate of either version, a trust store
  with its built-in lock, an enrolled store and a trust request of either version with the lock and
  `MACHINE_LOCAL`, a key file under a pin, and a directory or bundle index, from the seeds in
  `shared/objsig/fuzz/objsig/seeds/`: `split` and its records, `Attributes::parse`,
  `Certificate::parse` with the prefix's form, `TrustStore::parse`, `EnrolledStore::parse`,
  `TrustRequest::parse` with `enrol::Lock::decode`, `enrol::key_file_key`, and
  `index::Index::parse_as` under each names rule. A pull request whose change can affect it runs it
  locally (`cargo xtask fuzz objsig`), `kani-fuzz.yml`'s `fuzz` job runs it on each push to
  `master`, and the campaign for 30 minutes.
- `objsig-app` (`xtask/fuzz/targets/src/bin/objsig-app.rs`) drives `objsig::property::app_holds`
  over an input read as each name form, a seal root, a set root, a sub-listing of lines and of rows
  opened under a reference, a file under its hash tree, and a name under prefixes, from the seeds in
  `shared/objsig/fuzz/objsig-app/seeds/`: `app::Seal::parse`, `app::Set::parse`, `app::Listing`'s
  parse and `open`, the lookups, `app::tree::tree_root` and the prefix check of a record. A pull
  request whose change can affect it runs it locally (`cargo xtask fuzz objsig-app`), as it runs
  `objsig`, and `kani-fuzz.yml`'s `fuzz` job runs it on each push to `master`.
- The `proofs` modules of `shared/objsig/src/trailer.rs`, `shared/objsig/src/attrs.rs`,
  `shared/objsig/src/cert.rs`, `shared/objsig/src/prefix.rs`, `shared/objsig/src/store.rs` and
  `shared/objsig/src/enrol.rs` prove the same property by induction over each walk
  ([testing.md](testing.md) § Bounded verification); CI's `kani` jobs run them. The footer, the
  record cut and the close are proven on any input up to their bounds, a record's decode on any
  fields with no certificate, one of either version's length or two, the attributes on any input of
  up to 103 bytes, the certificate on any input of either version's length and on any of up to 17
  bytes, the prefix's form on any input of up to 65 bytes and the rule of a name under a prefix on
  any of up to 6 bytes each, each store's header layout on any input up to one anchor and one
  revoked key id, an enrolled store's or a request's of version 2 with its lock, the lock's read on
  any 91 bytes, a pinned anchor's cut on any, an anchor's check on any anchor, its checks on any
  usage and flags and on label fields of up to 4 bytes, the order of its key id after any key id, a
  second `MACHINE_LOCAL` on any, the order and lookup of revoked key ids on up to 3, and a key
  file's refusal by its length on any of up to 8 bytes. The loops that drive the steps, the SHA-512
  key id of each anchor and a key file's SHA-512 are left to the fuzz target.
- The `proofs` modules of `shared/objsig/src/app/` prove `app_holds`'s steps: each name form on any
  name of up to 4 or 6 bytes, the key order on any two keys of up to 3, the string cut on any input
  of up to 5 bytes, a name under two prefixes on any of up to 5 and 3 bytes, the order of a key
  after another and a sub-listing's range on any keys of up to 3 and 2 bytes, a reference on any
  input of up to 72 bytes, a line on any of up to 141, an entry on any of up to 80 and a row on any
  of up to 140, each with strings of up to 3 bytes, and the tree's shape on any length. The walks
  over a root's and a sub-listing's items, and the tree's hashes, are left to `objsig-app`.
- The primitives are tested against known-answer and Wycheproof vectors, `shared/objsig` is
  host-tested, and the booted `signing`, `rollback`, `enrolment` and `secureboot` cases boot each
  refusal ([testing.md](testing.md) § Gating).

**Gaps.**

- What [signing.md](signing.md) § Threat Model leaves: without Secure Boot an attacker who writes
  the ESP replaces the bootloader and its roots, and a whole older image boots; an image packed with
  a test harness signed `init` boots that harness on a system that trusts its key; a console user
  who confirms an attacker's trust request enrols its roots; an attacker at the firmware's shell can
  delete the enrolled store; on a platform whose firmware refuses the floor's write, the machine's
  floor never rises, so even under Secure Boot a whole older image boots, its bootloader and older
  floor included ([signing.md](signing.md) § Rollback Floor); and an older signed configuration
  directory, or a whole other signed bootstrap bundle with its index, at an admitted security
  version verifies ([#1416](https://github.com/kottlerg/seraph/issues/1416)).
- Secure Boot and a TPM are not required by the platform floor
  ([#1420](https://github.com/kottlerg/seraph/issues/1420)), and no project root key signs releases
  yet ([#1073](https://github.com/kottlerg/seraph/issues/1073)).
- An attacker at the firmware's shell who deletes the enrolled store drops its lock to the built-in
  one.
- On riscv64, and on x86_64 under OVMF built without SMM (the firmware ordinary x86_64 launches
  boot), the machine's floor, the enrolled store and the variable's lock are no boundary against the
  running system, nor, by inference and not measurement, are Secure Boot's keys, which share their
  store: code that holds the supervisor level can lower or delete the floor, enrol roots, delete
  revocations and loosen the lock for the boots after it, so a compromised kernel suffices. A
  userspace program does not: the bootloader hands on no aperture over the store's flash, which
  the firmware reports only as runtime MMIO, so no device window a driver, devmgr or init holds
  reaches it ([core/boot/docs/firmware-parsing.md](../core/boot/docs/firmware-parsing.md)
  § Firmware exclusion). The bootloader logs that the lock is
  not in force at every boot on riscv64, and on x86_64 when the firmware installs no MM
  communication protocol ([signing.md](signing.md) § Trust Store, The effective lock;
  [boot-media.md](boot-media.md) § Firmware Variable Store). On x86_64 under OVMF built with SMM
  the store's flash refuses a direct write from the running system and no aperture covers it.
  Measured on QEMU with the EDK2 and OVMF builds the project runs; hardware firmware and other
  builds are unverified, an x86_64 firmware with SMM included.
- A create from an app that finds its executable's body kept by procmgr ([signing.md](signing.md)
  § Verifier Discipline, Retained bodies) does not open or read the file. A creator whose directory
  names the file but whose server would refuse to open it can so start it, execute without read, of
  bytes its verified seal names; and a file changed on the disk at the same length is not noticed
  until a create reads it, though its changed bytes never run. Whether the body was kept shows to
  the creator, in the create's time and, since the child is charged no frames for the read, in a
  create under a tight memory max that is refused `LIMIT` when it reads and succeeds when it does
  not, so a creator can tell whether some process ran that executable lately.
- An older signed provisioning statement, the machine set in it included, restored while the system
  is off is accepted: the mark a session's start raises holds within one boot, and the statement's
  floor, kept in machine state, is restored with it by the same writer; until the local signer's
  counter ([#1416](https://github.com/kottlerg/seraph/issues/1416)).

---

## Sessions and Apps

Implementation status: partly implemented, and provisional until v0.13.0
([#686](https://github.com/kottlerg/seraph/issues/686)). Sessions run from image profiles, and each
session's leader is the app entry its profile names, whose root is the session view its view
service composes ([session-supervision.md](session-supervision.md) § Sessions); the system's own
programs are packed as base apps, and sessiond's handlers are § IPC Handlers'. Built: procmgr's
creation of a process from an app's entry and the identity it records, the view service and the
session view, sessiond's creation of an app leader from the view service's `RESOLVE_APP` answer
and its install of that leader's view through an installer it mints, the per-session endpoints of
vfsd, fatfs and the view service, and the budget split. Each mitigation below says which of its
parts are built; the rest is planned, under the Issue that builds it.
[application-model.md](application-model.md), [session-supervision.md](session-supervision.md) and
[namespace-model.md](namespace-model.md) § Views are authoritative for the mechanisms it names.

**Attacker.** An app a session runs, whose seal verifies under a root the session's `trust` admits,
acting against the person, the owner or another app: it asks for more than it needs, launches other
apps or passes them trees and working directories to widen its reach, keeps capabilities past its
session, or spends its session's memory to starve the session's services. A job acting against its
session's leader or services is this attacker too.

**Assets.** Each app's own settings and containers; the owner's files and settings; what a grant or
a referral allows; the identity a process is recorded under, on which grants, containers, settings
and log origin key; the log entries of other owners and of the system; the availability of a
session's services; and the end, with the session, of every capability minted for it.

**Assumptions.** The system-wide assumptions above. Seals, sets and profiles verify as
[signing.md](signing.md) specifies (§ Boot-Chain Signatures). sessiond, the view service and the
servers of a session's endpoints execute as built.

**Mitigations.**

- Identity from trust material: procmgr creates a process from an app's entry only when the seal
  verifies in the app role against the root the creator expects and the identifier and seal hash
  equal the ones the creator passes, and records the identity, the entry and the seal hash, as built
  (`services/procmgr/src/app_create.rs`;
  [services/procmgr/docs/ipc-interface.md](../services/procmgr/docs/ipc-interface.md) § Label 39);
  the view service composes no launch view for a process whose record differs from the session's set
  row, as built ([services/viewd/docs/launch.md](../services/viewd/docs/launch.md) § The launch),
  and serves an app leader its app's own storage only by procmgr's record of the leader, read on a
  query-only launcher copy sessiond hands it, never by sessiond's word, as built
  ([services/viewd/docs/ipc-interface.md](../services/viewd/docs/ipc-interface.md) § Label 6);
  and a launcher takes them from the session's set, answered by the view service's
  `RESOLVE_COMMAND` or `RESOLVE_APP` from the set row, as built
  ([services/viewd/docs/ipc-interface.md](../services/viewd/docs/ipc-interface.md) § Label 2:
  `RESOLVE_COMMAND`, § Label 3: `RESOLVE_APP`).
- A parent never holds what its child was granted: `CREATE_FROM_APP` answers its creator with a
  launcher handle alone, which carries no `CONFIGURE_NAMESPACE`, `CHECKPOINT` or `DEBUG` and no
  capability of the child's threads, so the creator cannot replace the code procmgr loaded, and
  `NARROW` gives only a narrower one, as built (`services/procmgr`;
  [services/procmgr/docs/ipc-interface.md](../services/procmgr/docs/ipc-interface.md) § Messages, §
  Label 45); procmgr starts such a child only after a view installer, minted on a session creator
  over a root the child's parent chain reaches, committed its view, and an installer reaches no
  process outside that tree, as built
  ([services/procmgr/docs/ipc-interface.md](../services/procmgr/docs/ipc-interface.md) § Label 49,
  § Label 50); the view service holds an installer scoped to the session's process tree, which
  sessiond mints over the made leader on its session creator and hands it, and it installs the view
  of each child the leader's jobs launch, as built
  ([services/viewd/docs/launch.md](../services/viewd/docs/launch.md)). sessiond creates a session's
  app leader and installs its view itself, through an installer it mints over the leader on its
  session creator and deletes after the commit, so it holds the originals of what it grants the
  leader, its own named entries and the session's resolver
  ([services/sessiond/README.md](../services/sessiond/README.md)); svctest creates the app
  children it starts through the leader of a session of its own, whose view service launches each.
  sessiond is the one holder of a session creator: no other recipe in an image sets the flag that
  asks for one, which every pack's image check holds
  ([xtask/README.md](../xtask/README.md#the-image-check) § The image check).
- Views under the rules of [namespace-model.md](namespace-model.md) § Views: an entry not granted is
  absent and answers not found; the view service composes each granted entry from its own session
  namespace by path, never from a capability a caller hands it; only `/apps/<identifier>` trees pass
  down a job, each named by its session path and accepted only when the launcher's view holds it,
  the child receiving the view service's own node of the session's verified app, and a job badge's
  resolve answers a process the trees of the apps of the commands its view holds and of the
  interpreters of the entries it resolves, besides those its `/apps` lists
  ([services/viewd/docs/ipc-interface.md](../services/viewd/docs/ipc-interface.md) § Resolving on a
  job badge); `/temp` and `/runtime` never pass across an app boundary; an app's own settings,
  container and groups lie under its root pin and are held only by its own entries' declarations, a
  launch naming another app's refused; a working directory passes only when its path is in the
  child's view, under `/scratch` only within the job, and never under `/self`
  (`shared/namespace-protocol`, and `services/viewd`, which composes the session's view and each
  launch view as built; [#2140](https://github.com/kottlerg/seraph/issues/2140),
  [#2141](https://github.com/kottlerg/seraph/issues/2141),
  [#2144](https://github.com/kottlerg/seraph/issues/2144)).
- Grants are ceilings: a manifest requests and never grants. The view service grants an ask only
  under the default rules, an image grant of the session's profile, or a machine grant of it within
  image policy's grants ceiling, whose joined line is its identity's ceiling, an ask beyond it
  withheld and logged. A machine grant names an app by identifier, which does not say which root
  seals it: it reaches an app only where the ceiling's line of the scope the session's tree gives
  the app's root admits it, never an owner root's app, so a provisioner that seals its own app under
  an image app's identifier on a machine root gains nothing the image designer bounded to the
  system scope; it refers an ask beyond the launching job's
  ceiling, and one the rules leave to consent, to the leader, under the stricter rule of every
  identity on the job's creation path, so no child turns a refusal of its job's own app into
  consent ([application-model.md](application-model.md) § Grants;
  [services/viewd/docs/launch.md](../services/viewd/docs/launch.md) § The rules;
  `services/sessiond`, `services/viewd`;
  [#2145](https://github.com/kottlerg/seraph/issues/2145),
  [#2155](https://github.com/kottlerg/seraph/issues/2155)).
- Log reads by read scope: a session's processes read logd's history, slots and origins only
  through the session's `logd.read`, a SEND sessiond mints on the session's log endpoint, and logd
  answers it through the read scope the profile's `log_scope` sets, which only sessiond gives logd
  when it opens the session; the request names no scope and no session, so an app reads its own
  owner's entries, and the system's or another owner's only as its profile allows. A hidden origin
  or slot answers as one logd no longer holds, and a hidden entry wakes no subscriber, as built
  ([services/logd/docs/ipc-interface.md](../services/logd/docs/ipc-interface.md) § Session
  readers; `services/logd`, `services/sessiond`). A session holds the whole-system `logd.query`
  only as a test seed, which only a test image's profile can take.
- Per-session revocation: vfsd, every fs driver, logd and the view service serve a session on an
  endpoint made for it, whose capabilities sessiond or vfsd revokes at the session's end, and each
  client of a server session holds a SEND from a parent sessiond revokes at the client's end, as
  built for server sessions ([capability-model.md](capability-model.md) § Per-session endpoint
  pattern; `services/sessiond`, `services/vfsd`, `services/fs/fat`, `services/logd`,
  `services/viewd`). sessiond's endpoints to vfsd, to logd and to the view service, and vfsd's to
  fatfs, are built
  ([services/sessiond/README.md](../services/sessiond/README.md);
  [namespace-composition.md](../services/vfsd/docs/namespace-composition.md) § Per-session driver
  endpoints).
- The budget split: a session's services and the servers' records for it are charged to a services
  node whose share the jobs node cannot take, as built for the nodes, which sessiond makes from the
  profile's `memory_max` and `services_share`, and for the view service, which sessiond creates in
  the services node and refuses at load for a profile with no finite `memory_max` above its
  `services_share` (`services/sessiond`;
  [services/sessiond/README.md](../services/sessiond/README.md)).
- Code no key signed runs only as an agent of an entry that declares `runs-unsealed`, in a process
  tree its profile flags, under its creator's view, and a leader's file runs as an agent of the
  runner, holding the runner's grants (`services/procmgr`, `services/viewd`, `apps/run`). No
  profile the image ships flags a tree.

**Fuzz targets and proof harnesses.**

- `app-manifest` (`xtask/fuzz/targets/src/bin/app-manifest.rs`) drives
  `app_manifest::property::manifest_holds` over an input read as a manifest, from the seeds in
  `shared/app-manifest/fuzz/app-manifest/seeds/`: `Manifest::decode` against the property's own
  reading of the grammar, each step of its decoder and each line's value read as each field's, the
  accessors of a taken manifest, and `agree` against seals encoded from it, one compared field
  changed at a time. A pull request whose change can affect it runs it locally (`cargo xtask fuzz
  app-manifest`), `kani-fuzz.yml`'s `fuzz` job runs it on each push to `master`, and the campaign
  for 30 minutes.
- The `proofs` module of `shared/app-manifest/src/property.rs` proves the decoder's step by
  induction ([testing.md](testing.md) § Bounded verification): the reading of any key of up to 15
  bytes, an `entry` step from any state its invariant admits on any value of up to 3 bytes, each
  other field's step from any such state on each kind of value, each field's token form on any
  token of up to 6 to 10 bytes, the ask reader (`app_manifest::ask`) on its prefixes, its long
  words and the `:grant` suffix, one step of a list's walk from any point of it, and the first
  token the walk reads. The loops over svc-grammar's lines and over a list's tokens, the scan of the
  text's bytes and the accessors are left to `app-manifest`.
- `sessiond-config` (`xtask/fuzz/targets/src/bin/sessiond-config.rs`) drives
  `sessiond_config::property::sessiond_config_holds` over an input read as an image profile, image
  policy, image grants and image policy's grants ceiling, from the seeds in
  `services/sessiond/config/fuzz/sessiond-config/seeds/`: each decoder against the property's own
  reading of its grammar, each step of its decoder, each value read as each field's, each
  `endpoints` and `uses` entry, its rights and its list, image policy's admission of clients and of
  provisioning statements (`machine-config` and its two counts), and `check_profile` and
  `shutdown_grace_ms` on a profile and a policy both taken. The crate's `proofs` modules prove the
  decoders' steps by induction: each value reader on its short values and its one step, each
  profile, policy and grants line from any state on each outcome of its value, an ask after any ask,
  the leader's words, the `endpoints` and `uses` entries, rights and lists on their short values,
  and the profile's end check.
- `sessiond-records` (`xtask/fuzz/targets/src/bin/sessiond-records.rs`) drives
  `sessiond_config::property::sessiond_records_holds` over an input read as a profile file and as a
  header and a record of the configuration reader's output, from the seeds in
  `services/sessiond/config/fuzz/sessiond-records/seeds/`: the header, a record's head, scalars,
  leader and each list read by the layout of
  [sessiond configuration](../services/sessiond/docs/configuration.md), the encoder's refusals,
  and a profile file written as a record and decoded back, the one encoding of the profile. The
  `proofs` module of `services/sessiond/config/src/record.rs` proves each part of the decoder over
  every input up to its bounds.
- `viewd-apps` (`xtask/fuzz/targets/src/bin/viewd-apps.rs`) drives
  `viewd_apps::property::viewd_apps_holds` over an input read as a request on the apps endpoint, a
  node id, and a file's bytes against a line, from the seeds in
  `services/viewd/apps/fuzz/viewd-apps/seeds/`: the request gate on the fs-driver table and
  `action`'s choice of a handler, `AppNode::unpack`, and `FileCheck` against the property's own
  reading of a line and a tree file it writes and damages, so no byte a check refuses is handed over
  and no change is served. CI's `fuzz` job runs it as it runs `app-manifest`. The crate's `proofs`
  modules prove that a block is handed over only after its path checks to the line's root, at any
  block of a tree of one level of nodes and any two blocks read in turn of a tree of two, and a file
  of one block only after its hash, that every change label is refused and every read takes its kind
  of cap, on every label and cap kind, and that a node id reads back as its node, on every app, node
  and id ([testing.md](testing.md) § Bounded verification). The reads of the store, the tree's build
  and the hashes are left to the fuzz target and the host tests (`services/viewd/apps`).
- Each other decoder the planned mitigations add (the new requests of procmgr, sessiond, vfsd
  and logd) lands with its property, seeds, fuzz target and proof harnesses in the Issue that
  builds it.

**Gaps.**

- Whether `namespace` and `namespace:read` may reach other apps' settings, which hold their tokens
  and configuration, and the account's linger delegation `/unattended`, through which a broadly
  granted tool could plant input for code that runs while no one is logged in, is undecided; a
  security review decides it ([#2181](https://github.com/kottlerg/seraph/issues/2181), v0.5.0).
  Until it decides, `namespace` includes neither.
- Until the attention screen ([#2166](https://github.com/kottlerg/seraph/issues/2166), v0.3.0), no
  person consents: the leader refuses every referral.
- When sessiond stays down after svcmgr's restart budget is spent (its recipe is `critical = no`),
  no restarted sessiond resets vfsd and logd: the servers' per-session records, and any capability
  minted for a session that escaped to a process outside every session, last until the next boot
  ([session-supervision.md](session-supervision.md) § Session end).

---

## Owners and Provisioning

Implementation status: design intent; not yet implemented, and provisional until v0.13.0
([#686](https://github.com/kottlerg/seraph/issues/686)). Today sessiond derives each image profile's
owner, vfsd makes that owner's directory under `/data/owners` on its first session, and sessiond
holds the directory's root for each session and gives a copy to the session's view service, never to
the leader, whose view serves the directory's `files/` and `settings/`. Each mitigation below is
planned, under the Issue that builds it. [filesystem-layout.md](filesystem-layout.md) § Owners and
[session-supervision.md](session-supervision.md) are authoritative for the mechanisms it names.

**Attacker.** Another owner of the same machine: a session of one owner, its leader or any app it
runs, acting against another owner's storage, sessions or servers, among them a person at a shared
seat or a remote peer who opens a session through an interface. And a provisioning statement or an
owner registry that is malformed or hostile in its content, within its signature.

**Assets.** Each owner's directory under `/data/owners` and the spaces granted to it; the servers
an owner's sessions run and their clients; sessiond's availability, on which every session depends;
the console's availability whatever `/data/owners` holds; and machine state on the root partition.

**Assumptions.** The system-wide assumptions above. A provisioning statement verifies in the
machine-configuration role under its signed index, and image profiles and image policy in the
configuration role ([signing.md](signing.md)).

**Mitigations.** Planned:

- An interface opens only the profiles image policy binds to it and, in place of one that uses owner
  storage while no mount is at `/data/owners`, the recovery console its `recovery.<id>` line names,
  which uses none, so a person at a shared seat or a remote peer cannot open another profile's
  owner, as built (`services/sessiond`;
  [sessiond IPC interface](../services/sessiond/docs/ipc-interface.md) § Label 2;
  [sessiond configuration](../services/sessiond/docs/configuration.md) § Image policy).
- A session's owner comes from its profile, never from a request: derived for an image profile,
  recorded for a machine profile, and never a profile field; vfsd mints on the session's
  endpoint only that owner's directory and the spaces granted to it, a read-only grant at
  `LOOKUP|READDIR|STAT|READ` alone (`services/sessiond`, `services/vfsd`;
  [#2141](https://github.com/kottlerg/seraph/issues/2141); [sessiond
  configuration](../services/sessiond/docs/configuration.md) § Spaces).
- A space has an owner of its own, recorded in the owner registry, and reaches only the profiles
  its spaces file grants it to, by name: the image's file, signed in the configuration role, keeps
  a name it defines against a provisioning statement's space of that name, which sessiond refuses
  and logs, and a statement's spaces are judged only when image policy's `machine-config.sections`
  names `spaces` (`services/sessiond/src/spaces.rs`, `services/sessiond/config/src/spaces.rs`). A
  session that uses no owner storage holds none, and a session holds the spaces its profile was
  granted when it opened. The view service refuses a `SPACES` request that names
  one name twice or arrives after `INIT`, and places each root at `/spaces/<name>` of the
  session's view, which lists only a space the session holds
  (`services/viewd/compose/src/spaces/mod.rs`). A statement's space granted to an
  image profile gives the provisioner storage it controls in that session's view, and nothing
  else.
- A server session's endpoints serve only sessions of its own owner unless the image or a statement
  admits another, and each client's badge identity is drawn per (client, endpoint) pair under a key
  only sessiond holds, so two servers cannot correlate a client, as built (image policy's
  `clients.<profile>`, and the `clients` list of the server's image or machine profile;
  `services/sessiond`).
- A profile that sets `private_image` keeps its session's text out of the image shared across
  owners, so another owner cannot time its starts through that image, as built (`services/procmgr`,
  `services/sessiond`; [process-lifecycle.md](process-lifecycle.md) § Tree Attributes).
- One owner's crashes push another owner's cores out of `/data/machine/crash` only while that other
  holds more than an equal share, among the owners that hold a core, of what the byte budget leaves
  beside the new core, so each keeps that share to within one core: crashd names each core by the
  owner of its process's origin, which logd answers on the crash report's `SEND`, and deletes the
  oldest core of the owner holding the most bytes first; the name is the only record of the owner
  eviction reads, and a name crashd did not write is filed under no owner and used for nothing but
  eviction, as built ([services/crashd/docs/core-format.md](../services/crashd/docs/core-format.md)
  § Eviction; `services/crashd/core-file/src/store.rs`, `services/crashd/src/main.rs`).
- The owner registry's records are fixed-size and checksummed, a record that fails to decode refuses
  its own owner's sessions alone, and no record holds an image profile's owner ([sessiond
  Owner Registry](../services/sessiond/docs/owner-registry.md); `services/sessiond`).
- sessiond never decodes a provisioning statement: a configuration reader in a budget node with a
  fixed max, under a deadline, returns fixed-form records, so a hostile or malformed statement costs
  at most its own sessions; an index below the highest `sequence` applied, which sessiond keeps in a
  checksummed record of machine state, is refused, and a damaged record refuses every statement
  until the statement's writer rewrites or removes it (`services/sessiond`; [Session
  Supervision](session-supervision.md) § The configuration reader).
- Machine state lives apart from owners' storage, vfsd never serves a `/data/owners` path from the
  root filesystem, and on the loss of owners' storage sessiond hangs up every session that holds it,
  as built (`services/vfsd`, `services/sessiond`).

**Fuzz targets and proof harnesses.**

- `sessiond-owners` (`xtask/fuzz/targets/src/bin/sessiond-owners.rs`) drives
  `sessiond_owners::property::owner_registry_holds` over a record and a whole registry file, from
  the seeds in `services/sessiond/owners/fuzz/sessiond-owners/seeds/`, and the `proofs` modules of
  `services/sessiond/owners/src/lib.rs` and `services/sessiond/owners/src/registry.rs` prove the
  record decoder over every record, the CRC-32C by its step, the walk of the file and the lookup.
  `kani-fuzz.yml` runs the target and the proofs on each push to `master`. sessiond reads the
  registry at start for its damage, and finds and makes owners in it when it loads machine profiles
  and spaces. The property also drives the sequence record (`sessiond_owners::sequence`) on the
  input and on each of its 32-byte chunks, from the seeds `sequence-record` and
  `sequence-version-2`, and the `every_sequence_record_is_judged_by_its_fields` harness proves its
  decoder over every record.
- `crashd-store` (`xtask/fuzz/targets/src/bin/crashd-store.rs`) drives
  `core_file::property::core_store_holds` over each line of an input read as a core's file name and
  over the whole input read as an eviction scenario of up to 64 cores, from the seeds in
  `services/crashd/core-file/fuzz/crashd-store/seeds/`: `store::classify` and `Owner::parse`
  against the property's own reading of the name and owner forms, each name `store::names` makes
  read back, and each core `store::evict` deletes against the rule recomputed at its step. The
  `proofs` module of `services/crashd/core-file/src/store.rs` proves every owner id's field read
  back, every 33-byte owner field text judged by the field's form, and the eviction from every
  directory of up to 3 cores of four owners by the rule. `store::classify`'s split of a name into
  its sequence number, owner field and label has no harness, since one symbolic name of 12 bytes
  does not finish within the harness time limit; the target and the unit tests check it. A pull
  request whose change can affect it runs it locally (`cargo xtask fuzz crashd-store`), and
  `kani-fuzz.yml`'s `fuzz` job runs it on each push to `master`.
- The profile, image-policy and grants decoders (`services/sessiond/config`), the grants decoder
  reading image grants, a provisioning statement's machine grants, which the view service decodes,
  and image policy's grants ceiling, have the
  `sessiond-config` fuzz target and their crate's proof harnesses; the configuration reader's
  records have the `sessiond-records` target above.

**Gaps.**

- procmgr's seal cache stays shared across owners under `private_image`.
- An older signed provisioning statement restored with machine state while the system is off is
  accepted, since the highest `sequence` applied is kept in that machine state (§ Boot-Chain
  Signatures, Gaps).
- Every person who opens a session of one owner is that owner: people are not principals apart from
  owners until accounts ([#152](https://github.com/kottlerg/seraph/issues/152), v0.5.0;
  § Attackers Out of Scope).

---

## System Sleep

Implementation status: complete on both architectures: the kernel's entry and its resume path
(`core/kernel/src/system_sleep.rs`) and pwrmgr's `SUSPEND` request. No service of the product asks
for a sleep. [power-management.md](power-management.md) is authoritative for this boundary; this
section summarizes what it defends.

**Attacker.** A process that holds the authority to sleep, or that asks for a sleep without it; and
a device that tries to reach memory while no IOMMU translates.

**Assets.** The kernel's control flow at the wake; the memory of every process, which stays powered
and unencrypted across the sleep; the availability of the machine.

**Assumptions.** The system-wide assumptions above, on which a sleep leans harder than a boot does:
firmware runs before the kernel on every wake, with all of memory readable and writable, and
nothing verifies memory afterwards. The kernel trusts firmware to jump to the address the kernel
gave it, to leave alone the memory its own map gives to the system, and to start no DMA of its own
that outlives it.

**Mitigations.** Each is in place.

- Only the kernel chooses where it resumes. In place: `SYS_SYSTEM_SLEEP` takes no address and
  refuses a word it does not define, `SYS_SBI_CALL` rejects System Suspend whatever rights its
  capability carries, and no capability covers the startup page, which the kernel keeps for the
  whole run ([cpu-stop.md](../core/kernel/docs/cpu-stop.md) § The restart). The kernel also drops
  the handover's sleep record when the FACS lies in memory or an aperture it mints a boot capability
  over, the RSDP's page and the device tree among them (`SleepRegisters::check`,
  `platform::init_sleep`). In place too: the kernel gives the firmware the startup page as the
  resume address, on x86-64 through the FACS waking vector and on riscv64 as SUSP's argument
  ([power-management.md](power-management.md) § The Sleep Entry). The page is mapped, writable and
  executable, only from just before the entry to the wake or the refusal, while no other CPU runs.
- A sleep needs a capability. In place: the kernel refuses a caller without one before it reads the
  state of any interrupt line. On x86-64 it is the capability over the sleep control register, which
  acpid and pwrmgr hold and which already lets its holder power the machine off; devmgr keeps the
  wider capability each is derived from. There, a holder of a capability over other ports or another
  aperture is refused too, but learns whether the platform can sleep
  ([syscalls.md](../core/kernel/docs/syscalls.md) § `SYS_SYSTEM_SLEEP`). On riscv64 it is the
  `SbiControl` `Suspend` right, which devmgr keeps and pwrmgr holds a derivation of. In place too:
  devmgr takes the drivers and the devices down on a badge right of their own, `SLEEP_AUTHORITY`, on
  a name svcmgr gives to no caller and that pwrmgr's recipe alone of the product's seeds, and acpid
  prepares the hardware for a holder of `POWER_AUTHORITY`, pwrmgr alone.
- A client asks pwrmgr for a sleep, under a badge right of its own. In place: `SUSPEND` needs
  `SUSPEND_AUTHORITY`, which the shutdown right does not carry and which carries no shutdown, on the
  name `pwrmgr.suspend`, which svcmgr gives to no caller. No process of the product holds it: the
  recipes that seed it are svctest's and those of the `shutdown` case's fixture, in no product
  image. A holder could stop the machine, and every device with it, until a wake source that is
  armed fires, again and again; pwrmgr refuses a sleep that nothing armed would end. It could read,
  write and learn nothing by it, and it could end no process.
- What a misuse of either costs is availability until something wakes the machine. The authority is
  judged at the call and not held through the sleep, so a revoke that returns while a sleep is under
  way does not cancel it: the machine still sleeps once.
- Bus mastering is off on every function and bridge from before the sleep until the IOMMU translates
  again, or until devmgr has failed closed and withdrawn every confined device. In place in devmgr's
  device phase. A RISC-V IOMMU's own function and the bridges above it are
  excepted, and so is a function of the chipset's own whose bit is hard-wired on: one of base class
  06 with a type-0 header, on a root bus, that has no driver bound and is not confined
  ([power-management.md](power-management.md) § Before the sleep). A device cannot claim the
  exception by the class it states. A function that was confined before
  the sleep is confined again or refused, under either value of `dma-confinement`
  ([power-management.md](power-management.md) § DMA until the IOMMU is back).
- A wake event that arrives as the machine goes to sleep refuses the entry, and the kernel checks
  for one last. In place: every wired line goes to the boot CPU, and the check
  (`irq::lines_admit_sleep`) follows the stop of every other CPU, with interrupts disabled from it
  to the entry ([power-management.md](power-management.md) § An event that arrives before the
  sleep).
- One sleep runs at a time, and a caller whose Thread object is freed in one keeps no later one out.
  In place (`system_sleep::Operation`). Two callers do keep later ones out: one whose address space
  is held, until it runs or its Thread object is freed, and one that has exited, killed included,
  while a capability keeps its Thread object. Accepted: the first takes a capability over that space
  and the second one that names the thread, and the cost is a sleep that does not happen.

**Fuzz targets and proof harnesses.** None.

**Gaps.**

- Memory is readable by whoever has physical access to the sleeping machine, as it is while the
  machine runs, and for as long as the sleep lasts (§ Attackers Out of Scope).
- From the wake until the IOMMU driver commits its tables no unit translates. A device that masters
  the bus with Bus Master Enable clear, and DMA the firmware starts, reach any memory in that time,
  as they do at boot before the first commit. So does a chipset function let through with its bit
  hard-wired on: a unit that translates it blocked its DMA before the sleep, since devmgr never
  attached it, and until the commit nothing does.
- No person is asked to prove who they are after a wake: a session open before the sleep is open
  after it. Identity enters with v0.5.0 (§ Attackers Out of Scope).
- Any process can read when the machine last woke, on the uptime clock
  (`SYS_SYSTEM_INFO(WokeAtUs)`), with no capability. One that ran across the wake finds it anyway,
  from the wall time and the uptime it reads on both sides, and how long the machine slept with it,
  which the kernel does not say; one started since learns that the machine slept and when. Accepted,
  as the uptime itself is: it names no address, process or user
  ([Kernel Cross-Boundary Disclosure Inventory](../core/kernel/docs/cross-boundary-disclosure.md)).
- Firmware whose memory map omits memory it writes at a wake corrupts that memory unseen. One build
  of OVMF does so ([power-management.md](power-management.md) § Evidence).

---

## Attackers Out of Scope

No section above is held against these attackers yet. Each enters with the milestone named.

| Attacker | Enters with |
|---|---|
| A remote attacker on a network | v0.4.0, networking ([#151](https://github.com/kottlerg/seraph/issues/151)) |
| Another owner of the same system | v0.1.7, sessions and apps, which § Owners and Provisioning states ([#2112](https://github.com/kottlerg/seraph/issues/2112)) |
| Another person using the same system, apart from the owner whose sessions they open | v0.5.0, identity and authority ([#152](https://github.com/kottlerg/seraph/issues/152)) |
| A co-resident process attacking another through shared microarchitectural state; capability isolation does not stop it ([capability-model.md](capability-model.md) § Microarchitectural Isolation) | v0.5.0, security domains ([#1086](https://github.com/kottlerg/seraph/issues/1086)) |
| A supplier of the toolchain, a dependency or the build host | v0.13.0, whose audit covers the build chain ([#686](https://github.com/kottlerg/seraph/issues/686)) |
| An attacker with the storage while the system is off, against confidentiality | v0.2.7, an encrypted data volume ([#1999](https://github.com/kottlerg/seraph/issues/1999), [#2000](https://github.com/kottlerg/seraph/issues/2000)); v0.2.11, encrypted per-owner datasets ([#2013](https://github.com/kottlerg/seraph/issues/2013)); v0.5.0, per-account unlock at login ([#152](https://github.com/kottlerg/seraph/issues/152)); v0.13.0, root-volume encryption ([#686](https://github.com/kottlerg/seraph/issues/686)) |
| An attacker with physical access to memory or buses, a sleeping machine's included | No milestone yet |
| Malicious firmware | None: firmware is in the trusted base |

---

## Summarized By

None
