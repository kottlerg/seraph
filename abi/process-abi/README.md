# abi/process-abi

Userspace process startup ABI: the binary contract between a process creator
and the created process, plus the `main()` entry point convention for the
processes started through it.

---

## Overview

Process startup in Seraph has two layers:

1. **Handover struct** — a `#[repr(C)]`, version-gated structure the creator
   maps read-only before the new process runs, at a creator-chosen virtual
   address it delivers in the entry register. procmgr produces it for every
   process except memmgr and procmgr, whose `ProcessInfo` init populates. The
   struct provides the process with its initial capability layout, IPC
   buffer, and startup context.

2. **`main()` convention** — the entry point convention for a process started
   from a `ProcessInfo` page: `_start()` reads the handover struct, builds a
   Rust-native view of it, and enters `main()`. std-built services use an
   idiomatic `fn main()` that reads std's own `std::os::seraph::StartupInfo`
   through `std::os::seraph::startup_info()`. memmgr runs on a bespoke runtime
   whose `_start` constructs this crate's `StartupInfo` and passes
   `&StartupInfo` to its `main`. init and ktest consume `InitInfo` in their own
   `_start` and define no `main()` of either shape (see
   [`main()` Signature](#main-signature)).

This crate defines `ProcessInfo` and the memmgr runtime's `main(&StartupInfo) -> !` convention;
the std-built convention and its `StartupInfo` type are defined by
[`runtime/ruststd`](../../runtime/ruststd/README.md) (`std::os::seraph`). init and ktest sit
outside both conventions: their handover struct is `InitInfo` (from
[`abi/init-protocol`](../init-protocol/README.md)), populated by the kernel rather than
procmgr, and each consumes it in its own `_start` without constructing a `StartupInfo` or
calling a `main()`.

---

## ProcessInfo

The creator-to-process handover struct. The creator (procmgr, or init for memmgr and procmgr) places
it in a single read-only page at a virtual address it chooses per process (via `process-layout`) and
delivers it in the entry register (`rdi`/`a0`), analogous to how the kernel places `InitInfo` for
init. The address is not a fixed ABI constant — the process reads it as the argument to `_start`.

The struct MUST be `#[repr(C)]` with stable layout. The process MUST check
`version == PROCESS_ABI_VERSION` before accessing any other field.

The authoritative field list, with per-field doc comments and exact order, is
[`src/lib.rs`](src/lib.rs) (`struct ProcessInfo`). This README summarises the
field groups rather than mirroring every field, so the two cannot drift. As of
`PROCESS_ABI_VERSION` 31 the groups are (every `*_cap` field a `u64` capability
handle):

- **Process identity** — `version`, `self_thread_cap`, `self_aspace_cap`,
  `self_cspace_cap`, `sched_control_cap`, `initial_priority` (the level the
  creator placed the initial thread at; the runtime spawns further threads
  at the same level by default, unless
  `std::os::seraph::thread::BuilderExt::spawn_at_priority` places one
  elsewhere in the band).
- **IPC / bootstrap** — `ipc_buffer_vaddr` (creator-chosen per-process),
  `creator_endpoint_cap`, and `creator_rounds` (v27), the protocol the creator serves on it:
  `CREATOR_ROUNDS_OWN`, the program's own rounds, or `CREATOR_ROUNDS_NAMED`, named rounds the
  runtime takes before `main` ([runtime/ruststd/README.md](../../runtime/ruststd/README.md)
  § Bootstrap caps).
- **Universal service endpoints** — `procmgr_endpoint_cap`, `memmgr_endpoint_cap`,
  `service_registry_cap` (the single system-wide service-discovery handle, zero in a process in a
  session's tree). Every process holds memmgr's endpoint, and memmgr serves each process the coarse
  pool status, the memory-pressure level and the draw room's state with no size (`QUERY_PRESSURE`):
  that is the floor a session's process holds. The full pool status, the machine's memory shape
  (`QUERY_POOL_STATUS`), is served only on a badge carrying memmgr's `POOL_STATUS` right, which
  procmgr asks for every process outside a session's tree: the services init creates, every service
  svcmgr launches, sessiond among them, and every process those create other than through a session
  creator. A process created through a session creator or a tree creator (a session's leader or view
  service, or sessiond's configuration reader) and every process created below it is in a session
  tree and is registered without the right
  ([services/memmgr/docs/ipc-interface.md](../../services/memmgr/docs/ipc-interface.md) § Badge
  Discipline; [docs/process-lifecycle.md](../../docs/process-lifecycle.md) § Tree Attributes).
- **Stdio rings** — `stdin_memory_cap`, `stdout_memory_cap`, `stderr_memory_cap`
  and their six `*_data_notification_cap` / `*_space_notification_cap` wakeup slots. Each
  ring's header carries a waiter word per direction, and an end rings its peer's notification
  only when the peer announced a wait there
  ([shared/shmem/README.md](../../shared/shmem/README.md) § Doorbell protocol).
- **TLS template** — `tls_template_vaddr`, `tls_template_filesz`,
  `tls_template_memsz`, `tls_template_align`.
- **argv / env blobs** — `args_offset`, `args_bytes`, `args_count`,
  `env_offset`, `env_bytes`, `env_count`, each a `u64` (the blobs live in the
  argv/env region after the page, below; the create request that delivers them
  is specified in
  [procmgr's IPC interface](../../services/procmgr/docs/ipc-interface.md#label-1-create_process)
  § CREATE_PROCESS).
- **Namespace** — `system_root_cap`, `current_dir_cap`.
- **Logging** — `log_send_cap`, on the log endpoint whose origin the process's lines take: the
  master one, or its session's.
- **Main-thread layout** — `stack_top_vaddr`, `stack_pages`, `main_tls_vaddr`
  (TLS block base, zero when the process has no `PT_TLS`). The creator chooses
  these VAs per-process (via `process-layout`), so they are runtime fields, not
  ABI constants.
- **Demand-paging pager** (v18, #34; default-on v19, #225) — `pager_endpoint_cap`,
  `pager_badge`. The `Endpoint` cap of the process's pager (memmgr) and that
  cap's derivation badge, which the kernel stamps on the process's fault messages
  (informational: the bind syscall takes no badge).
  Demand paging is the system-wide default (see
  [docs/fault-handling.md](../../docs/fault-handling.md)), so these are nonzero for ordinary
  processes and zero only for pinned ones (`procmgr_labels::CREATE_PINNED`, e.g.
  DMA drivers) and the pre-pager bootstrap. procmgr binds the main thread's fault
  handler to this endpoint at creation, and the runtime copies the spawning thread's
  bindings onto every thread it spawns (`SYS_THREAD_INHERIT_FAULT_HANDLER`), which
  carries it on. Consumers must tolerate zero.
- **Restore word** (v25, #232) — `restore_sp`: zero in a process created fresh; in one procmgr
  restored from a checkpoint, the address of the resume record the process saved at its quiesce
  point, from which the runtime resumes it once it has rebound every handle
  ([docs/checkpoint-restore.md](../../docs/checkpoint-restore.md) § Restore entry and handle
  rebinding).
- **Installed view** (v28) — `bundle_cap`, `granted_count`, `granted`: in a process an
  app's entry made, and in an agent (`CREATE_UNSEALED`), which runs under its creator's view
  (viewd's `INHERIT_VIEW`), the app's bundle directory and the granted table, up to `GRANTED_MAX`
  (16) named capabilities (`GrantedCap`: a cap and a name of up to `GRANTED_NAME_MAX` (64) bytes),
  which the view installer committed and procmgr copies at the start; `ProcessInfo::granted_cap`
  finds an entry by its whole name. The view's root and working directory arrive in the
  **Namespace** fields. Zero and empty in any other process ([procmgr's IPC
  interface](../../services/procmgr/docs/ipc-interface.md) § Label 50). A session's leader and every
  process its view service installs hold the floor's named capabilities (`FLOOR_NAMES`: `timed`'s
  endpoint, the wall clock) whatever its entry asks, in this table
  ([services/viewd/docs/launch.md](../../services/viewd/docs/launch.md) § Named capabilities). A
  child a session process spawns from a file (`CREATE_FROM_FILE`) is given none in this table and
  holds no service registry, so it finds `timed` only in a named round its spawner serves; no
  session process is created with `CREATE_FROM_FILE` in any image.
- **Executable name** (v29) — `exec_identifier_len`, `exec_path_len`, `exec_identifier`,
  `exec_path`: in a process an app's entry made, the executable procmgr loaded, named by the
  identifier of the app whose seal lists it (the interpreter's for an interpreted entry, the
  creator's for a program of the creator's own app), up to `EXEC_IDENTIFIER_MAX` (255) bytes, and
  its seal path there, up to `EXEC_PATH_MAX` (255) bytes, the seal format's bounds.
  `ProcessInfo::exec_name` reads both; empty in any other process
  ([procmgr's IPC interface](../../services/procmgr/docs/ipc-interface.md) § Label 39). In an
  agent (v31), `exec_identifier` is empty and `exec_path` holds the path its creator walked to
  the file it was created from, up to `EXEC_PATH_MAX` bytes: `ProcessInfo::agent_exec` reads it,
  and `exec_name` answers nothing there, since no app's seal names an agent's executable
  ([procmgr's IPC interface](../../services/procmgr/docs/ipc-interface.md) § Label 62).
- **Process numbers** (v30) — `number` and `parent_number`, `u32` each: the number the creator
  gave this process and the creator's own, which procmgr writes from the creator's
  `START_PROCESS` ([procmgr's IPC interface](../../services/procmgr/docs/ipc-interface.md)
  § Label 2). A number is the spawner's word about its child, a name that grants nothing, which
  no service reads; both are 0 when the creator numbered none
  ([runtime/ruststd/README.md](../../runtime/ruststd/README.md) § Process numbers).

Every cap field names a `CSpace` slot (`0` = absent); `*_vaddr` / size / count
fields are plain values.

### argv / env region

The struct fills the `ProcessInfo` page alone (`size_of::<ProcessInfo>()` is const-asserted to fit
it). A creator that delivers argv or env maps their bytes read-only in the pages directly after
it, at `ARGV_ENV_REGION_OFFSET` (one page) from the page base: the argv blob first, then the env
blob, each a concatenation of NUL-terminated UTF-8 strings (env entries `KEY=VALUE`).
`args_offset` and `env_offset` are byte offsets from the page base, so `args_offset` is
`ARGV_ENV_REGION_OFFSET` and `env_offset` `ARGV_ENV_REGION_OFFSET + args_bytes`; an absent blob
has offset, length and count zero. The region holds at most `ARGV_ENV_MAX_PAGES` pages
(`(1 << 18) - 1`, argv and env together, `ARGV_ENV_MAX_BYTES` in bytes): the region tail
`shared/process-layout` leaves after the `ProcessInfo` draw window less the page itself, which
that crate pins with a const assert, so the bound itself costs VA only: the creator maps the
pages the blobs fill, and the child's page tables for them (procmgr funds those from the child's
account). A reader treats fields that name bytes outside the region as no blob.

### Fixed CSpace slot conventions

The fields listed above are the only well-known slots. A capability of one service or device (a
device handle, a BAR or IRQ cap, a block-device endpoint, a registry cap) reaches a process in one
of two ways. A process whose view an installer committed, as an app's is, finds it by name in the
`granted` table. Every other process requests it of its creator over the `ipc::bootstrap` protocol
on `creator_endpoint_cap`.

| Slot | Content |
|---|---|
| 0 | Null (permanently invalid, per [capability model](../../docs/capability-model.md)) |
| `self_thread_cap` | Thread capability (`RIGHTS_THREAD`: Control, Observe, and Upcall) |
| `self_aspace_cap` | AddressSpace capability |
| `self_cspace_cap` | CSpace capability |
| `sched_control_cap` | Baseline `SchedControl` cap, band `[1, band_max]` chosen by the creator (default a copy of the creator's band; if nonzero) |
| `creator_endpoint_cap` | Badged send cap back to the creator's bootstrap endpoint (if nonzero) |
| `memmgr_endpoint_cap` | Badged SEND cap on memmgr's service endpoint (if nonzero) |
| `procmgr_endpoint_cap` | Badged SEND cap on procmgr's service endpoint (if nonzero) |
| `service_registry_cap` | SEND cap on svcmgr's service-discovery endpoint (if nonzero; zero in a process in a session's tree) |
| `log_send_cap` | Badged SEND cap on the master log endpoint, or on its session's log endpoint for a process of a session (if nonzero) |
| `pager_endpoint_cap` | `Endpoint` cap on the demand-paging pager (if nonzero) |

---

## StartupInfo

The Rust-native view of the handover data. It is NOT `#[repr(C)]`. Only
memmgr's bespoke `_start` constructs `process_abi::StartupInfo`, from
`ProcessInfo`, and passes `&StartupInfo` to memmgr's `main`. std's `_start`
(`std::os::seraph::_start`, in `runtime/ruststd/src/os/seraph.rs`) builds its
own same-purpose type, `std::os::seraph::StartupInfo`: a `#[stable]`-attributed
superset that adds `sched_control_cap`, `initial_priority`, and `log_send_cap`,
which std-built binaries read through `std::os::seraph::startup_info()`. init
and ktest construct neither.

The authoritative definition is [`src/lib.rs`](src/lib.rs) (`struct StartupInfo`).
It carries the self caps (`self_thread`, `self_aspace`, `self_cspace`), the IPC
buffer, the creator, procmgr, memmgr, and service-registry endpoints, the stdio
rings and their notifications, the namespace caps, the TLS template, argv/env,
the main-thread layout including `main_tls_vaddr`, and the v18
`pager_endpoint_cap` / `pager_badge`. Cap slots are `u64` handles, and
`args_blob` / `env_blob` are `&[u8]` slices; memmgr's `_start`, the only
constructor, leaves both empty, since init writes no argv or env for memmgr.

Values are copied out of the handover page verbatim, so the struct does
not borrow from it.

---

## main() Signature

A binary on the bespoke `StartupInfo` runtime (memmgr) MUST define `main` with
the following signature:

```rust
fn main(startup: &StartupInfo) -> !
```

`main()` receives a reference to the `StartupInfo` constructed by `_start()`.
It MUST NOT return — the process terminates by calling `sys_thread_exit`. A
std-built binary defines an idiomatic `fn main()` instead and reaches the same
data via `std::os::seraph::startup_info()`; init and ktest define neither.

`_start()` is provided by three distinct runtimes, chosen by build profile:

- **std-built services** — `std::os::seraph::_start` (shipped via the
  [`ruststd/`](../../runtime/ruststd/README.md) overlay) takes the `ProcessInfo` page
  address as its argument (entry register), reads `ProcessInfo`, registers the IPC buffer,
  bootstraps the heap against the `memmgr_endpoint` delivered in
  `ProcessInfo`, registers for memmgr's memory-pressure signal, then jumps to `lang_start` →
  user `fn main`. procmgr is itself a std-built service and follows this path.
- **[memmgr](../../services/memmgr/README.md)** — bespoke `core`-only `_start` and panic
  handler. memmgr cannot heap-bootstrap against itself (it owns the frame pool) and
  uses no `alloc` collections. It is the only std-less process init spawns via raw
  syscalls.
- **init / ktest** — bespoke `_start` entries that consume `InitInfo`
  (defined in [`abi/init-protocol`](../init-protocol/README.md)) rather than `ProcessInfo`,
  because the kernel — not procmgr — is their producer. The kernel chooses the
  `InitInfo` page address and delivers it in the entry register, as procmgr
  does for `ProcessInfo`.

The std variant builds `std::os::seraph::StartupInfo` and the memmgr variant
this crate's `StartupInfo`, each from `ProcessInfo`; the init / ktest variant
builds none and defines no `main()` of either shape.

---

## Relationship to init-protocol

| | init-protocol | process-abi |
|---|---|---|
| Producer | Kernel (Phase 9) | procmgr (init for memmgr and procmgr) |
| Consumer | init, ktest | All other processes |
| Handover struct | `InitInfo` | `ProcessInfo` |
| Page address | Kernel-chosen, delivered in entry register | Creator-chosen, delivered in entry register |
| Contains platform-global state | Yes (all memory caps, all HW caps, firmware tables) | No |
| Contains parent endpoint | No (init has no parent) | Yes |
| `main()` | None (`_start` consumes `InitInfo` directly) | `fn main()` (std) or `fn main(&StartupInfo) -> !` (memmgr) |

[Init-protocol](../init-protocol/README.md) is the kernel-to-init contract: it carries the
full initial CSpace layout, including platform resources only init needs. Process-abi
carries only what a single service or application requires.

---

## Stack-size note (`.note.seraph.stack`)

A binary may declare its main-thread stack size by emitting a custom
ELF note in section `.note.seraph.stack`. The loader (init for
memmgr/procmgr; procmgr for everyone else) reads the note before
mapping the child's stack and substitutes the declared value for
`DEFAULT_PROCESS_STACK_PAGES`. Binaries that omit the note inherit
the default. The declared pages are the ones the loader maps; in a
demand-paged process std's `_start` lets the stack of an `ET_DYN` image
grow on demand below them to 512 pages (see
[docs/userspace-memory-model.md](../../docs/userspace-memory-model.md)
§ Bootstrap Cross-Boundary VAs), so such a binary declares a note only to
commit more than the default up front or to exceed 512 pages. A pinned
process (`CREATE_PINNED`) has no pager and keeps only the declared pages,
so a binary that may run pinned declares the depth it needs.

```rust
// In any std-built binary:
std::os::seraph::stack_pages!(12);   // declare a 48 KiB main-thread stack

// In any no_std binary that depends on `process-abi`:
process_abi::stack_pages!(12);
```

The note expands to a `#[used] #[link_section = ".note.seraph.stack"]`
static of type `StackNote`: this crate's for `process_abi::stack_pages!`,
and `std::os::seraph::StackNote`, std's own copy of its layout, for the
std macro, since an item std reaches through this sysroot-private crate is
`rustc_private`-unstable to std's users. Both macro paths emit the same
bytes: svctest declares its stack through the std macro, and its
`stack_note_parsed` phase reads that note out of its installed image with
the loader's parser, so a std copy that parts from this crate's layout or
values fails the harness. The std macro lets
std-using binaries declare a stack size without an extra Cargo dep on
`process-abi`.

`MAX_PROCESS_STACK_PAGES` (2^18 - 4 pages, just under 1 GiB) is a loader-side hard cap: loaders
refuse a binary whose note declares zero pages or more than it (`resolve_stack_pages`), rather
than clamping. It is the largest stack whose reservation, its guard of `STACK_GUARD_PAGES` (4)
pages included, fills the region tail `shared/process-layout` leaves after each draw window,
which that crate pins with a const assert, so the cap costs VA only. Four pages is the guard
below every main-thread stack `shared/process-layout` places and every thread stack std spawns,
demand-paged or mapped at spawn: on riscv64 two consecutive stack stores of the std target can
lie up to 14312 bytes apart ([docs/build-system.md](../../docs/build-system.md) § Custom
Targets), and a smaller guard could lie wholly between them. Every stack of the `lowuser`
binaries keeps the same guard: init's main stack, which the kernel places, init's log-thread
stack, and ktest's child stacks ([docs/build-system.md](../../docs/build-system.md) § Custom
Targets). The pool's
available RAM is the remaining gate on the resulting `REQUEST_MEMORY_CAPS` calls, with the memory
max of the process's budget node where its creator set one; no default per-process ceiling exists
([services/memmgr/docs/memory-pool.md](../../services/memmgr/docs/memory-pool.md) § Distribution
policy).
`PROCESS_MAIN_TLS_MAX_PAGES` (2^18 pages) bounds the main-thread TLS block the same way: loaders
map the pages the binary's `PT_TLS` memsz needs (`tls_block_layout`) and refuse a larger block.

The on-disk shape is read by `elf::parse_stack_note`, which parses an image held in memory.

## Release note (`.note.seraph.release`)

Every binary declares the release it was built for in an ELF note in section
`.note.seraph.release`, of type `NT_SERAPH_RELEASE` (3) and owner `seraph`, whose descriptor is
a `Release`: `major`, `minor` and `patch`, each a little-endian `u32`, in
`RELEASE_NOTE_DESC_BYTES` (12) bytes. The release is `RELEASE`, the project version this crate
inherits from the workspace ([docs/conventions.md](../../docs/conventions.md) § Project version),
read at compile time from Cargo's `CARGO_PKG_VERSION_MAJOR`, `_MINOR` and `_PATCH`; a component
that is not a decimal `u32` fails the build.

This crate emits the note itself: `RELEASE_NOTE`, a `#[used] #[link_section =
".note.seraph.release"]` static of type `ReleaseNote`, compiled for Seraph's targets only. Every
userspace binary links this crate (a std-built one through std, which depends on it; memmgr, init
and ktest directly or through `shared/process-layout`), so every one carries the note and none
names it. A std-built binary that also depends on this crate links it twice and carries two
identical records; the decoder reads the first. No userspace image links with a linker script, so
the linker places the section by its name, as it places `.note.seraph.stack`
([docs/build-system.md](../../docs/build-system.md) § Custom Targets), and the strip keeps it
(§ Symbols Store there).

`MIN_SERVED_RELEASE` is the oldest release an image of this build serves. Before v1.0.0 it is
`RELEASE`; from v1.0.0 it rises only at a release whose notes announce it
([docs/conventions.md](../../docs/conventions.md) § ABI / wire-protocol versions). Two const
assertions hold it: it is never above `RELEASE`, and before v1.0.0 it equals it.

procmgr checks the note of every binary it creates a process from, after the signature check and
before it builds anything for the child, with `elf::check_release`: a binary with no note, one
whose descriptor is not exactly one `Release`, or one declaring a release newer than `RELEASE` or
older than `MIN_SERVED_RELEASE` is refused with `RELEASE_NOT_SERVED`
([services/procmgr/docs/ipc-interface.md](../../services/procmgr/docs/ipc-interface.md)
§ Image Verification). The note lies in the signed body, so it changes only with a new signature.
memmgr and procmgr, which init loads before procmgr exists, are held to the image's release at
build time instead: every pack's image check reads the note of each binary on the root partition,
the bundle's entries among them, with the same decoder ([xtask/README.md](../../xtask/README.md)
§ The image check).

---

## Versioning

`PROCESS_ABI_VERSION` MUST be incremented on any breaking change to the
`ProcessInfo` layout or field semantics. This mirrors the versioning discipline
in `abi/init-protocol`.

`StartupInfo` and the `main()` signature are source-level conventions, not
binary ABI. Changes to them require recompilation but not a version bump —
they are always compiled together with the consuming binary.

---

## Source Layout

```
process-abi/
├── Cargo.toml
├── README.md
└── src/
    └── lib.rs      # ProcessInfo, PROCESS_ABI_VERSION, process_info_ref / process_info_mut;
                    # the argv/env region bounds (ARGV_ENV_REGION_OFFSET,
                    # ARGV_ENV_MAX_PAGES, ARGV_ENV_MAX_BYTES);
                    # StartupInfo (the memmgr runtime's view); the stack-size note
                    # (StackNote, the stack_pages! macro, stack-page bounds); the
                    # release note (Release, RELEASE, MIN_SERVED_RELEASE,
                    # ReleaseNote, RELEASE_NOTE); the
                    # main-thread TLS bound and TLS block helpers (tls_block_layout,
                    # tls_install_tcb)
```

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/capability-model.md](../../docs/capability-model.md) | Capability types, CSpace, derivation, rights |
| [docs/ipc-design.md](../../docs/ipc-design.md) | IPC buffer, message format, endpoints |
| [docs/architecture.md](../../docs/architecture.md) | Bootstrap sequence, memmgr/procmgr roles |
| [docs/process-lifecycle.md](../../docs/process-lifecycle.md) | Userspace boot order, ProcessInfo handover, memmgr/procmgr authority split |
| [docs/fault-handling.md](../../docs/fault-handling.md) | Demand-paging default, pager binding, CREATE_PINNED exemption |
| [abi/init-protocol](../init-protocol/README.md) | Kernel-to-init handover contract |
| [services/memmgr/README.md](../../services/memmgr/README.md) | Producer of `memmgr_endpoint_cap` (via procmgr-issued REGISTER_PROCESS) |

---

## Summarized By

[Process Lifecycle](../../docs/process-lifecycle.md),
[Userspace Memory Model](../../docs/userspace-memory-model.md),
[runtime/ruststd/README.md](../../runtime/ruststd/README.md),
[Filesystem Driver Protocol](../../services/fs/docs/fs-driver-protocol.md),
[services/procmgr/README.md](../../services/procmgr/README.md),
[svcmgr IPC Interface](../../services/svcmgr/docs/ipc-interface.md),
[shared/process-layout/README.md](../../shared/process-layout/README.md),
[shared/registry-client/README.md](../../shared/registry-client/README.md)
