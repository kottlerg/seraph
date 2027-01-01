# procmgr

Userspace process lifecycle manager. After init transfers authority,
procmgr owns ELF loading, kernel-object allocation
(`AddressSpace`/`CSpace`/`Thread`), `ProcessInfo` population, and
process-death observation. All non-bootstrap process creation in the
running system goes through procmgr.

procmgr is itself a memmgr client: it is std-using and bootstraps its
heap by calling memmgr on its first IPC (see
[docs/process-lifecycle.md](../../docs/process-lifecycle.md) § Init → procmgr). Memory
caps for child stacks, IPC buffers, `ProcessInfo` pages, TLS blocks, and ELF segments
come from memmgr, not from a procmgr-owned pool (see
[docs/process-lifecycle.md](../../docs/process-lifecycle.md) § Authority Boundaries
Between memmgr and procmgr).

---

## Source Layout

```
procmgr/
├── Cargo.toml                  # Workspace member; std-using binary
├── README.md
├── process-table/              # `procmgr-process-table` crate: pure host-tested
│                                 table + badge logic, the create-request
│                                 argv/env header decoder and checks,
│                                 the requested name and the signature
│                                 policy, the verified read's request
│                                 checks, the create-request cap split, the
│                                 fs-reply bounds, the init-reap state
│                                 machine, the first death queue's
│                                 size (`FIRST_POOL_OBSERVERS`), the
│                                 attach and detach refusals and image
│                                 span, the process names, the
│                                 thread registry and crash badges,
│                                 the turns of the exited threads a
│                                 debugger was handed,
│                                 the process tree (parent links,
│                                 destroy marks, re-parenting), the
│                                 image-sharing layout and cache, the
│                                 policy of the retained bodies, a
│                                 snapshot's listing and layout, an app
│                                 request's checks, the seal cache and
│                                 the client waits, the app identity a
│                                 child records, a space's stop and
│                                 capture holds, a process's
│                                 observers, its event queue and
│                                 the end its observers are posted,
│                                 the views view installers
│                                 stage with their rounds' checks,
│                                 and the jobs: job ids and records,
│                                 the tree configuration's rounds,
│                                 the listing keys and the verbs'
│                                 serialisation, and the records of the
│                                 verified-index handles, the anchor
│                                 sets and the tree creators
│   └── fuzz/procmgr-create/seeds/ # The seeds of the create decoders' fuzz
│                                 target, replayed by a host test
├── src/
│   ├── main.rs                 # main() (std runtime), request workers, reaper
│   ├── crash.rs                # Crash endpoint, its decliner, the handover
│   ├── death_queues.rs         # Death-queue ring capacity (`DEATH_EQ_CAPACITY`)
│   ├── image.rs                # One copy of a create's object or of a verified
│   │                           #   read's file, its verification, the read-only hand-over;
│   │                           #   an image object's frames and its seal, a
│   │                           #   retained body's read-only copy
│   ├── image_cache.rs          # The shared image objects, the image store, attachment
│   ├── retained.rs             # The verified bodies of app executables kept between
│   │                           #   creates, the thread that releases them
│   ├── app_read.rs             # READ_APP_FILE: an app's seal and a file it lists, read
│   │                           #   from the directory the sender passes, the seal cache
│   ├── app_create.rs           # CREATE_FROM_APP, QUERY_IDENTITY and QUERY_ROOT: an
│   │                           #   entry's executable found through its seal, the
│   │                           #   interpreter, a root's scope in the sender's tree
│   ├── unsealed.rs             # CREATE_UNSEALED: an agent's file read once and loaded
│   │                           #   with no signature check, its creator's identity
│   ├── snapshot.rs             # SNAPSHOT: the held capture, the image it names, the
│   │                           #   account's grants, the seal
│   ├── endings.rs              # The end of a process: its mark, the stop thread, the teardown
│   │                           #   threads, the retire thread for exited threads' caps
│   ├── request.rs              # A request the gate admitted, as its handlers read it
│   ├── client_wait.rs          # The bound on requests that wait on their senders' servers
│   ├── sleeps.rs               # What the threads know of system sleeps' device phases
│   ├── restore.rs              # CREATE_RESTORE: the reads of a checkpoint's object, the
│   │                           #   new process's bootstrap surfaces and regions
│   ├── job_control.rs          # STOP, CONTINUE, STOP_SELF, OBSERVE, INTERRUPT,
│   │                           #   TAKE_EVENTS and EXIT_AS: the stop's hold of a space
│   │                           #   beside a capture's, observer events, the interrupt's
│   │                           #   upcall and default
│   ├── view_install.rs         # MINT_VIEW_INSTALLER and INSTALL_VIEW: the handles
│   │                           #   they carry, the caps a round moves
│   ├── job_tree.rs             # CONFIGURE_TREE, LIST_JOBS and DESTROY_JOB: the job
│   │                           #   root's mint, a job's pages
│   ├── trust_store.rs          # The trust store the bootloader hands forward
│   ├── trust.rs                # OPEN_INDEX, READ_MEMBER, CLOSE_INDEX, TRUST_EXTEND
│   │                           #   and RELEASE_TREE_CREATOR: a statement's index and
│   │                           #   members, a tree's anchor set and its frames
│   ├── loader.rs               # ELF load pipeline
│   ├── process.rs              # Per-process state, kernel-object allocation
│   ├── init_reap.rs            # Init-reap: reaps init after handover
│   └── arch/                   # Arch-specific helpers
└── docs/
    └── ipc-interface.md        # procmgr IPC interface specification
```

---

## Responsibilities

- **Image verification** — copy each create's signed object, from a boot
  module or a file, into frames only procmgr maps, and verify the copy
  against the trust store the bootloader hands forward, under the name the
  creator gives and the creator's signature policy, before any byte of it is
  parsed; a refusal creates nothing (`SIGNATURE_REFUSED`). See
  [docs/ipc-interface.md](docs/ipc-interface.md) § Image Verification and
  [docs/signing.md](../../docs/signing.md) § Signature Policy in procmgr.
- **Release check** — refuse a verified body whose `.note.seraph.release` note
  declares no release the image serves, before anything is built for the
  child (`RELEASE_NOT_SERVED`); the loader takes only a body that passed the
  check, so every create makes it. See
  [docs/ipc-interface.md](docs/ipc-interface.md) § Image Verification and
  [docs/ipc-design.md](../../docs/ipc-design.md) § Interface Versions.
- **Verified data reads** — copy a data file a process asks for
  (`READ_VERIFIED`) once into frames on that process's account, verify the
  copy in the one role the request names (data, configuration, driver, or a
  machine role; never app), under the name it gives (the driver role only for a
  sender whose signature policy loads drivers), and hand it the run read-only
  with the pin of the root that verified it, so it parses only a verified body
  no other process can write. See [docs/ipc-interface.md](docs/ipc-interface.md)
  § Label 31: `READ_VERIFIED`.
- **Machine statements and anchor sets** — open a machine's provisioning
  statement (`OPEN_INDEX`): verify its index in the machine-configuration
  role under a root among the pins the opener names, and return a handle
  through which the index itself (`READ_INDEX`) and each member are read
  verified (`READ_MEMBER`). Build a
  process tree's anchor set from the statement's trust files for a session
  creator's holder (`TRUST_EXTEND`), charged to the node it names, and mint
  the tree creator on which the tree's first processes are created; every
  process created there, and every child of one, verifies apps against the
  boot store together with that set, and no request widens it. See
  [docs/ipc-interface.md](docs/ipc-interface.md) § Verified-index handle,
  § Tree creator, § Label 54 to § Label 58 and § Label 60, and
  [docs/signing.md](../../docs/signing.md) § Scopes.
- **Apps** — read a file an app's seal lists for a process whose policy holds
  the app role (`READ_APP_FILE`), and create a process from an app's entry
  (`CREATE_FROM_APP`): verify the seal in the app role under the root pin,
  identifier and seal hash the creator passes, check the entry's executable,
  or its interpreter's, against its line, name that executable in the
  child's `ProcessInfo`, and record the app's identity on the child,
  which `QUERY_IDENTITY` answers with the scope the child's tree gives its
  root and the root's label; `QUERY_ROOT` answers that scope of
  any root for the sender's own tree. The creator gets a launcher
  handle alone, which its own gate table serves and `NARROW` narrows, and
  which reaches neither the child's namespace, its memory nor its threads.
  A process of an entry whose seal carries `runs-unsealed`, in a tree
  sessiond marked unsealed and below its leader, or an agent of one, may
  create an agent from a file no signature names (`CREATE_UNSEALED`):
  procmgr reads it once, loads it private through the same load plan as
  every create (`elf::plan`), names its creator's path in its
  `ProcessInfo`, and records the creator's app on it, flagged an agent
  ([docs/ipc-interface.md](docs/ipc-interface.md) § Label 62).
  The child starts only with the view a view installer committed for it
  (`MINT_VIEW_INSTALLER`, `INSTALL_VIEW`): its root, cwd and bundle caps
  and its granted table, which its creator never holds.
  See [docs/ipc-interface.md](docs/ipc-interface.md) § Messages, § Label 38,
  § Label 39, § Label 40, § Label 45, § Label 49, § Label 50 and § Label 59,
  and
  [docs/application-model.md](../../docs/application-model.md).
- **ELF loading** — parse the verified ELF image,
  request memory caps from memmgr, map LOAD segments with correct
  permissions. A demand-paged child attaches the segments that are not
  writable, its text and read-only data, shared from its binary's image
  object (§ Image Sharing), unless its creator asked for a private image.
  Every other segment's pages, and every page of a private or pinned image,
  are fresh pages memmgr allocates to the child, filled by copying the file's
  bytes in, so no other process maps those frames; a debugger's text write
  (`SYS_THREAD_WRITE_MEM` with `THREAD_MEM_TEXT`) patches such a page, while
  the kernel refuses it on a frame mapped more than once or marked as shared
  text, as a shared page's is, until `MAKE_PRIVATE` gives the child a copy of
  its own. Each page a
  child loads private is
  mapped through a copy of its cap derived to the segment's protection
  (`derive_memory_for_prot`): text through Map and Execute, writable data
  through Map and Write, and read-only data and the `PT_GNU_RELRO` pages
  through Map alone, so the kernel keeps each page within that protection
  and a text write reaches text but not read-only data.
- **Process creation** — create `AddressSpace`, `CSpace`, and `Thread`
  kernel objects; configure the thread's address space, CSpace, and
  IPC buffer bindings.
- **Capability delegation** — receive caps from callers (e.g. svcmgr,
  devmgr) for inclusion in the child's CSpace; mint and pass per-process
  initial caps to newly created processes via `ProcessInfo`.
- **memmgr coordination** — call `memmgr.REGISTER_PROCESS` before
  spawning a child to obtain the child's `memmgr_endpoint_cap`, registering
  its budget node under its creator's, or under the node of the handle the
  create charges it to, with the max, the reserve membership and the node
  handle the create asks for (see [docs/ipc-interface.md](docs/ipc-interface.md)
  § Label 1, **Memory max and reserve**); call
  `memmgr.PROCESS_DIED` after a child exits so memmgr can reclaim, or, for a
  started child created with `CREATE_DMA_HOLD`, only once its creator sends
  `RELEASE_HOLD` on the child's release token (see
  [docs/ipc-interface.md](docs/ipc-interface.md) § Label 3: `RELEASE_HOLD`). See
  [docs/process-lifecycle.md](../../docs/process-lifecycle.md) § Steady-State
  Process Creation and § Process Death.
- **Process teardown** — on exit, crash or destroy, revoke the process's
  `AddressSpace` capability (which stops all threads bound to it), notify
  memmgr, and post the process's end once to its death relay and its end
  queue. See
  [docs/process-lifecycle.md](../../docs/process-lifecycle.md) § Process Death.
- **Process tree** — record each process's parent, the process that created
  it; destroy a process together with every process below it, refusing
  creates from that subtree once the destroy begins; re-parent the children
  of a process that ends to its nearest live ancestor, or destroy them when
  it was created contained (`CREATE_CONTAIN`); list a process's children,
  with their subtrees' pages, and destroy one of them (`LIST_CHILDREN`,
  `DESTROY_CHILD`); and keep the end queue a process registers on itself
  (`REGISTER_END_QUEUE`). See [docs/ipc-interface.md](docs/ipc-interface.md)
  § Process Tree.
- **Jobs** — keep a job id on every process, a fresh one for each create
  from a job root, which a session creator's holder marks with
  `CONFIGURE_TREE` before the root starts; act on a whole job through a
  handle that names it (`STOP`, `CONTINUE`, `INTERRUPT`, `OBSERVE`,
  `DESTROY_PROCESS`), and post its end to its observers; and serve the
  job root the mark returns (`LIST_JOBS`, `DESTROY_JOB`). See
  [docs/ipc-interface.md](docs/ipc-interface.md) § Label 51, § Job root,
  § Jobs, § Label 52 and § Label 53, and
  [docs/process-lifecycle.md](../../docs/process-lifecycle.md) § Jobs and Job
  Control.
- **Process registry** — maintain a table of running processes; answer
  queries from svcmgr and other services.
- **Per-child log cap seeding** — derive a badged SEND cap on the
  log endpoint of the child's tree at every spawn (badge = the child's
  process badge): the master log endpoint, or the session's log endpoint
  sessiond states for a session's leader and services with
  `CONFIGURE_TREE`'s `TREE_LOG_SOURCE` round, which every child of
  theirs inherits; install the slot at `ProcessInfo.log_send_cap`, at
  `START` for a process created on a session creator or a tree creator. The
  un-badged source cap arrives in the first of procmgr's two bootstrap
  rounds from init. Children call `seraph::log!` directly through the seeded
  cap; no `GET_LOG_CAP` discovery roundtrip. See
  [docs/process-lifecycle.md](../../docs/process-lifecycle.md) § Runtime
  fields (parent-chosen, per-process).
- **Death-notification fan-out to logd** — accept
  `REGISTER_DEATH_EQ` from real-logd (gated by the
  `DEATH_EQ_AUTHORITY` right of the sender's badge), store logd's `EventQueue` cap in place of
  the one a previous logd instance registered, and post
  to it the death entry `(exit_reason, process badge)` of every process
  procmgr tears down after that (the badge is logd's per-sender slot
  key). The kernel posts nothing to logd's queue: procmgr is the source
  of logd's death events, so the queue needs no death-observer nodes. See
  [docs/ipc-interface.md](docs/ipc-interface.md) § `REGISTER_DEATH_EQ`.
- **Crash endpoint and debug authority** — create one crash endpoint at startup and bind every
  child's exception class to it, badged with the child's process badge; decline its faults on a
  thread of its own (`src/crash.rs`) until a crash service registers (`REGISTER_CRASH_SERVICE`), and
  again once that service is gone. Serve `ATTACH_PROCESS`, which returns a process's Thread caps and
  image placement to a `DEBUG_AUTHORITY` holder, `LIST_PROCESSES`, which pages the live processes
  with their names (each child's first argv string, recorded at creation), and `DETACH_PROCESS`,
  which binds an attached process back to the crash endpoint, as procmgr also does unasked once the
  attached debugger's thread has exited; `MAKE_RESIDENT` and `MAKE_PRIVATE`, which have memmgr make
  a range of a process resident, or give its memory-object pages copies of their own, for a holder
  about to read or patch it; `QUERY_RESIDENCY`, which has memmgr count a range of a process's pages
  by residency state; `HOLD_FAULTED`, which holds the address space of a process at a fault while
  the holder writes its core; `CRASH_REPORTER`, which mints the `SEND` a holder writes a process's
  crash report on; `SNAPSHOT`, which holds a process's address space while it records its pages in a
  memory object charged to the holder; and `DECLARE_NO_DEBUG`, by which a process opts out of the
  crash endpoint and the attach. See [docs/ipc-interface.md](docs/ipc-interface.md) § Crash Endpoint
  and Debug Authority.
- **Thread registry** — keep a cap of each thread a process's runtime spawns,
  which the thread hands over itself (`REGISTER_THREAD`), bounded per process
  and past the first few paid for by it, so `ATTACH_PROCESS` lists every live
  thread; bind each such thread's exception class under a crash badge of its
  own, so a fault names its thread. See
  [docs/ipc-interface.md](docs/ipc-interface.md) § Label 22: `REGISTER_THREAD`.
- **Death observer binding** — serve `BIND_DEATH_OBSERVER` on a process
  handle: bind the caller's `EventQueue` on that process's address space,
  so the first terminal end of any of its threads, a fault or an exit, posts the caller's
  correlator, while the space's Control right stays with procmgr. See
  [docs/ipc-interface.md](docs/ipc-interface.md) § Label 25:
  `BIND_DEATH_OBSERVER`.
- **Init reap** — accept init's `REGISTER_INIT_TEARDOWN` handoff during
  init's Handover stage
  ([services/init/docs/bootstrap.md](../init/docs/bootstrap.md) § Handover):
  kernel-object caps before `HANDOVER_COMPLETE`, reclaimable Memory caps and
  `INIT_TEARDOWN_DONE` after. Then reap init. See the
  [Init reap](#init-reap) subsection below.

---

## Image Sharing

The instances of one binary share the pages of its image that no relocation touches: its text and
read-only data. The first time a demand-paged process is created from a binary, procmgr fills fresh
frames with the segments that are not writable, laid out as the loader lays them in the child
(zeroed, each segment's file bytes at its offset in its first page), and seals them into one memmgr
memory object (`SEAL_OBJECT`). It attaches the object shared to that process and to every later
instance of the binary (`ATTACH_OBJECT`): text readable and executable, read-only data read-only.
The writable segments (data, `.bss`, and the `PT_GNU_RELRO` pages relocations write) are loaded
private. An image in which two segments touch one page, or one segment is both writable and
executable, is refused (`INVALID_ELF`, `process_table::image_load`), so no page holds bytes of both
kinds, and none loses an access its header asks for. memmgr maps an attached page
read-only on the instance's first fault on it
([services/memmgr/docs/memory-pool.md](../memmgr/docs/memory-pool.md#memory-objects) § Memory
objects), so no instance can write it.

- **Key.** An object is the image of one verified body: the body's hash and length, as the
  signature check returned them (§ Responsibilities, Image verification) or, for an app's
  executable, as the line of its verified seal states them. Every instance of the
  same signed bytes shares it, whatever path or name it was created under, and a binary replaced
  by other bytes gets an object of its own.
- **Placement.** The object's bytes depend on where each segment lies in its pages, so procmgr
  shares an image only at a load bias that is a whole number of pages, which every bias it draws
  is (`process_layout::choose_image_bias`).
- **Charging.** The object's frames are charged to the image store, a memmgr record procmgr
  registers at startup (`REGISTER_PROCESS`) for them and the retained bodies (below) alone: a
  top-level budget node outside the system reserve, with no max, so a seal never draws on the
  reserve and the object outlives the instance that sealed it. Each instance is charged the full
  size it attaches as well, as memmgr charges every attacher, so a budget sees no saving from
  sharing; the saving shows as free RAM.
- **Lifetime.** procmgr keeps one object per body while an instance attaches it. The last
  instance's teardown releases it (`OBJECT_RELEASE`), and memmgr frees its frames once no region
  attaches it.
- **Private images.** A creator asks for a private image with `CREATE_PRIVATE_IMAGE`
  ([docs/ipc-interface.md](docs/ipc-interface.md) § Label 1, **Private image**): with std's
  `CommandExt::private_image`, or a svcmgr recipe's `private_image = yes`. Every segment is then
  loaded into frames of the child's own. Asked on a session creator, it sets the private-image tree
  attribute ([docs/process-lifecycle.md](../../docs/process-lifecycle.md) § Tree Attributes): every
  process created below the child is loaded private too, whatever its own create asks, so sessiond's
  leader of a session whose profile sets `private_image` and every process of that session share no
  text with another instance of their images. A key-holding service asks for one, since text it
  shares
  lets the other processes that map it observe, by cache timing, which of its code runs;
  entropyd's recipe does. A pinned process shares nothing, since it has no pager to map an
  attachment.
- **Fallback.** With no image store registered, an object memmgr will not grant or seal, or a
  layout that shares no page, the image is loaded private. An attachment memmgr refuses fails the
  create, and so does a shared image whose pager binding fails, since nothing else maps its pages.
- **Debugging.** Shared text an instance has not touched is not present to the kernel's copy: a
  debugger's read has memmgr map it (`MAKE_RESIDENT`), and its breakpoint gives the instance a copy
  of the page first (`MAKE_PRIVATE`)
  ([docs/fault-handling.md](../../docs/fault-handling.md) § Debugging). crashd's core leaves text
  the process did not touch to the binary
  ([services/crashd/docs/core-format.md](../crashd/docs/core-format.md#page-runs) § Page runs).

**Retained bodies.** An image object lives as long as an instance attaches it and holds only the
segments that are not writable, so it spares a program run again neither the read nor the hash of
its file. For the executables of apps, procmgr therefore keeps the verified bodies themselves
between creates (`src/retained.rs`), whether or not an instance runs:

- **Key.** A body is kept under the SHA-512 and length of the seal line it was checked against,
  the image object's key. A create from an app finds its line in a verified seal at every create,
  so the lookup is made under a hash the creator's own roots signed.
- **Fill.** A create that read an executable, checked it against its line and loaded it copies it
  once more, into frames mapped in procmgr alone, and makes the mapping read-only before the body
  can be found. The body's holders read it by shared reference and have no way to write it.
- **Hit.** A create whose line names a retained body still walks the app's directory to the file
  and requires the line's length of it, and then loads the retained bytes as those of a file just
  read, without opening or reading it. The child's own pages, its relocations and its image object
  are made as at any create.
- **Private images.** A create that loads a private image, by `CREATE_PRIVATE_IMAGE` or its
  tree's attribute, neither takes a retained body nor adds one.
- **What is never kept.** An image created from a file or a boot module (`CREATE_FROM_FILE`,
  `CREATE_PROCESS`), an unsealed agent's, and a file read for a client (`READ_APP_FILE`,
  `READ_VERIFIED`).
- **Bound.** At most 2,048 pages of bodies (`process_table::retained::RETAINED_PAGES_MAX`), those
  of running programs included; the least recently used one goes first, and a body larger than the
  bound is not kept. Any body may go at any time: the next create of its line reads the file again.
- **Charging.** The frames are charged to the image store, so no session's budget holds them. The
  copy a create reads into is the child's as before, so a create that finds its body retained takes
  less of the child's budget while it is made.
- **Memory shortage.** The pressure thread releases every body when memmgr's level is `Low` or
  `Critical`, and none is kept until it is `Normal` again. A create that already holds a body
  keeps its frames until it is done. Without an image store, the thread or its registration for the
  signal, no body is kept.

---

## Init reap

Procmgr accepts init's `REGISTER_INIT_TEARDOWN` handoff during init's Handover stage
([services/init/docs/bootstrap.md](../init/docs/bootstrap.md) § Handover), once, and only on an
un-badged cap, which only init and svcmgr (holding it as a mint source) have; no other process can
stage one. The first round, before init signals `HANDOVER_COMPLETE`, carries init's own
`AddressSpace` / `CSpace` / `Thread` caps, so procmgr's death observers are bound before real-logd
can release init-logd; later rounds carry every reclaimable Memory cap, and `INIT_TEARDOWN_DONE`
ends the handoff. Procmgr binds a death-EQ observer on **both** init threads (main + init-logd) with
`INIT_REAP_CORRELATOR` and reaps once both have exited — init-logd outlives main until the
svcmgr-launched real-logd releases it via `HANDOVER_RELEASE` (see [logd handover
protocol](../logd/docs/handover-protocol.md)). The reap is purely death-driven: procmgr waits for
that natural exit and never force-stops init-logd. If a handover never completes (real-logd crashes
mid-pull or never launches), init-logd serves on and init's memory caps stay held until shutdown — a
benign hold, not a wedge; the all-RAM-accounted identity correspondingly closes only once the
handover completes. The reap path tears down init's kernel objects in order — Threads → AddressSpace
→ donate Memory caps to memmgr via `DONATE_MEMORY_CAPS` → revoke and delete procmgr's CSpace
capability, the last reference to init's CSpace, whose teardown releases the caps init still holds
(see [process-lifecycle.md § Init reap](../../docs/process-lifecycle.md#init-reap)). Just before
that deletion procmgr moves a probe endpoint into init's CSpace. The kernel's reaper frees the
CSpace some time after the delete returns, so procmgr reads whether the endpoint's bytes returned to
their Memory cap on every pass of its own reaper, before each request and after each teardown until
they have, and `QUERY_INIT_REAP` reports what it read. The one init residue is, as an accepted cost,
the kernel-direct page-table nodes behind init's bootstrap mappings, which stay consumed (see
[memory-internals.md § Page Table Node
Ownership](../../core/kernel/docs/memory-internals.md#page-table-node-ownership)). On riscv64
init-logd deletes init's boot UART Mmio capability as it exits, so that capability's mapping record
no longer holds init's AddressSpace and the reap frees it (see process-lifecycle.md § Init reap).
Implementation in [`src/init_reap.rs`](src/init_reap.rs). The two-thread, death-driven reap model is
in [docs/process-lifecycle.md](../../docs/process-lifecycle.md) § Init reap; the hold when a
handover never completes is in
[services/logd/docs/handover-protocol.md](../logd/docs/handover-protocol.md) § Failure modes; the
handoff protocol is in [docs/ipc-interface.md](docs/ipc-interface.md) § `REGISTER_INIT_TEARDOWN` and
§ `INIT_TEARDOWN_DONE`.

---

## What procmgr does NOT do

- **Allocate or own memory caps.** memmgr holds the RAM memory-cap pool. procmgr
  is a memmgr client like every other std-built service. See
  [docs/userspace-memory-model.md](../../docs/userspace-memory-model.md)
  § Ownership Boundaries.
- **Track per-process memory-cap ownership.** memmgr's per-process records
  cover this; procmgr only tracks the kernel objects it owns
  (`AddressSpace`, `Thread`, etc.) plus the procmgr-side process
  registry. See [docs/process-lifecycle.md](../../docs/process-lifecycle.md)
  § Authority Boundaries Between memmgr and procmgr.
- **Choose virtual addresses inside the running child.** procmgr picks
  the bootstrap-cross-boundary VAs (stack, IPC buffer, `ProcessInfo`, TLS
  block) and draws the per-spawn image load bias that places the child's ELF
  segments; the child's runtime (`std::sys::seraph`) owns every remaining VA. See
  [docs/userspace-memory-model.md](../../docs/userspace-memory-model.md)
  § Bootstrap Cross-Boundary VAs and § Image Placement.
- **Hold or distribute namespace caps.** procmgr holds no system-root
  cap and has no broadcast path. A child's `ProcessInfo.system_root_cap`
  is sourced exclusively from the spawner's
  `CONFIGURE_NAMESPACE` call between create and start; if the spawner
  delivered no cap, the slot stays zero and the child has no
  namespace authority. See
  [`docs/namespace-model.md`](../../docs/namespace-model.md).
- **Walk paths of its own.** procmgr holds no namespace cap and walks
  no path from a root. `CREATE_FROM_FILE` and `READ_VERIFIED` require
  the caller to pre-walk and supply a resolved file cap; the walks
  procmgr makes are `READ_APP_FILE`'s and `CREATE_FROM_APP`'s, down
  from the app directory caps their sender passes, to the seals and the
  files the request names, each call bounded by the request's deadline.
- **Supervise services.** Crash detection and restart policy are
  svcmgr's role.

---

## IPC Interface

The full procmgr IPC specification is in
[`docs/ipc-interface.md`](docs/ipc-interface.md). Key operations:

- `CREATE_PROCESS(module_cap, length, name, …)` → suspended process handle,
  child `Thread` cap, from the signed object at the start of the Memory cap,
  verified under `name`
- `CREATE_FROM_FILE(file_cap, file_size, name, …)` → suspended process handle,
  child `Thread` cap. Caller has already walked its own namespace cap to the
  binary and names it by its install path; procmgr opens the supplied file cap
  (`FS_OPEN`) in a session charged to the child, copies the signed object
  through its own open and verifies it.
- `READ_VERIFIED(file_cap, file_size, role, name)` → the verified body of a data,
  configuration or driver file, read-only, in frames on the sender's account; procmgr verifies the
  copy in the role the request names under `name`; the reply also carries the body's SHA-512.
- `START_PROCESS(process_handle)` — start a previously created process
- `STOP`, `CONTINUE`, `INTERRUPT` and `OBSERVE` on a process, launcher or job-control
  handle, and `STOP_SELF`, `TAKE_EVENTS` and `EXIT_AS` on the sender's own cap — stop and continue
  a process through the one kernel hold of its address space it shares with a capture, interrupt it
  with a code its handler takes as an upcall and from its event queue, or with a default when it has
  no handler, end it as it states, and bind an event queue procmgr posts the end to, and each stop
  and continue when the observer asks for them (§ Concurrency;
  [docs/process-lifecycle.md](../../docs/process-lifecycle.md) § Jobs and Job Control)
- `CONFIGURE_NAMESPACE(process_handle)` — install root and (optional)
  cwd caps on the child before start; the sole path that writes
  `ProcessInfo.system_root_cap` / `current_dir_cap`. Procmgr holds no
  namespace cap of its own.

Memory-cap allocation is not part of procmgr's interface; see
[`services/memmgr/docs/ipc-interface.md`](../memmgr/docs/ipc-interface.md).

---

## Process Startup ABI

When procmgr creates a new process, it populates a `ProcessInfo`
handover struct in a read-only page it maps in the new process's address
space, at a virtual address it chooses per process and delivers in the
entry register. This struct tells the process where to find its initial
capabilities, IPC buffer, memmgr endpoint, and startup context. The
handover contract is defined in
[`abi/process-abi`](../../abi/process-abi/README.md).

procmgr produces `ProcessInfo` for every process except init's
raw-bootstrap set, memmgr and procmgr, whose `ProcessInfo` init
populates. Init and ktest use a different handover path
(kernel-produced `InitInfo` from
[`abi/init-protocol`](../../abi/init-protocol/README.md)): each consumes
`InitInfo` in its own `_start`, constructs no `StartupInfo`, and defines
no `main()` of either shape `abi/process-abi` describes.

---

## Process table and death queues

The process table lives on procmgr's heap, sorted by badge, and grows with the live process count; a
spawn fails when the heap cannot grow it. Each child's main thread and address space bind a death
observer, with the child's full `u64` badge as the correlator, on one of procmgr's death
`EventQueue`s. A bind takes one node from its queue's pool, fixed at the queue's creation, so
procmgr keeps a growable set of queues: a bind tries the newest queue first, then the older ones,
whose nodes return as their processes are destroyed, and only when every queue is out of nodes
creates a further queue, funded from procmgr's own memory, with twice the last pool (64 nodes first,
up to `EVENT_QUEUE_MAX_CAPACITY`). A further queue is one contiguous grant from memmgr (about 40 MiB
once a pool reaches the kernel maximum); when memmgr refuses it, procmgr retries at half the pool,
down to the first pool's size, whose request is three pages.

The queues share one wait set, which holds them alone and on which only the reaper waits
(§ Concurrency), and procmgr's death-queue set (`DeathSet`, the
[`shared/death-set`](../../shared/death-set/README.md) crate, following the
`ruststd-death-queues` growth policy) owns that wait set: it starts with room for two members (the
growth policy counts one for a service endpoint, which this set does not hold, beside the first
queue), and when the queues fill it, procmgr creates one with twice the members, up to
`WAIT_SET_MAX_MEMBERS` (1024), moves every member across, and deletes the old one; the reaper waits
on whichever is current. The kernel queues a member that is already ready when it is added, so the
move loses no pending death post. Up to 1023 queues then hold far
more nodes than twice the children procmgr's `CSpace` can hold. In RAM so fragmented that memmgr
refuses every request above three pages, the queues settle at 128 nodes, the largest pool a
three-page request covers, and the wait set at 256 members (a 512-member set is a five-page
request), where 255 queues still hold about 16 K live processes. That is the death-queue set's own
floor, not a cap a system meets: such RAM refuses each spawn's own contiguous grants (a 48-page
`AddressSpace` among them, requested by `create_child_kernel_objects` in `src/process.rs`) first. A
deleted sub-page wait set's bytes return to the runtime's pooled object-slab page; a page-sized
set's (32 members or more) dedicated grant returns to memmgr through
`std::os::seraph::object_slab_release` ([docs/limits.md](../../docs/limits.md)). A bind that still
fails (procmgr out of memory) fails the spawn, the address-space bind included.

Each death queue has a fixed tuning capacity (`DEATH_EQ_CAPACITY`, 256), and
the reaper drains every queue on each death wakeup. The kernel drops a post to a
full queue, so a drain that takes a full queue's worth of events or more from
one queue rescans the table and reaps every entry whose main thread the kernel
reports exited (`CAP_INFO_THREAD_STATE`), or whose address space it reports took
a terminal end (`CAP_INFO_ASPACE_END`, a worker thread's fault or exit
while the main thread runs). Any dropped post leaves a full queue of events
behind it for that drain or the next, so the rescan runs after the drop and
recovers either death. A reaped or destroyed (`DESTROY_PROCESS`) child stays in
a recent-exits record for 30 s, so `QUERY_PROCESS` answers `EXITED` for it,
unless heap exhaustion drops or evicts its record first (see
[docs/ipc-interface.md](docs/ipc-interface.md) § Label 9: `QUERY_PROCESS`).

The teardown of a started child created with `CREATE_DMA_HOLD` parks the child's memmgr record (its
memmgr badge and procmgr's badged memmgr SEND) in a held list (`DmaHolds`) instead of sending
`PROCESS_DIED`; the creator's `RELEASE_HOLD` on the release token marks the record released, and a
teardown thread sends it once the child's kernel objects are gone (§ Process Ends). The token is the
create reply's third cap, badged with a badge of kind `RELEASE_TOKEN` over the child's badge; the
request gate's row for `RELEASE_HOLD` (`procmgr_labels::TABLE`) admits it on no other. procmgr
honours the flag only from a fatal service or the un-badged creator
(`process_table::child_dma_hold`), since a held record and its frames outlive the creator. The room
each record takes is reserved when the create arms the hold, so a create the heap cannot reserve it
for fails with `OUT_OF_MEMORY`, and a teardown never has to free a held child's frames for want of a
record. A held record keeps its badge in use, so badge minting never hands it to a new child, whose
release token would otherwise release it.

---

## Process Ends

A process's end has three parts, each on the threads that can afford it (`src/endings.rs`, and
`process_table::teardowns`, host-tested):

1. **The mark.** A request worker, for a destroy (`DESTROY_PROCESS`, `DESTROY_CHILD`, `DESTROY_JOB`,
   the destroy default of an `INTERRUPT`) or an `EXIT_AS`, or the reaper, for a death, marks the
   process in one hold of the table lock. A destroy marks every process of the subtree, or of the
   job, whatever the subtree's shape, reading each entry of the table a fixed number of times. An
   end by an exit or a fault re-parents the process's children, or marks them when it was created
   contained; a destroy that finds the process ended and not reaped yet marks it as the reaper
   would. A create from a marked process and the start of one are refused, as is each request whose
   error table names a process a destroy has marked. Any other request is served until the process
   is stopped, and from the stop on none finds it. A handler that must refuse a marked process tests
   `ProcessEntry::doomed` itself: `ProcessTable::find_by_badge` hides a process only once its end is
   set, which for a destroy is at the stop.
2. **The stop.** procmgr takes the kernel's hold of the process's address space for good
   (`HoldEvent::Ends`, `SYS_ASPACE_HOLD`): once it is made no thread of the process runs, and no
   later event releases it. The worker that serves a request naming one process stops that process
   itself, before its reply. The **stop thread** (`procmgr-stop`) stops every other marked process,
   one at a time. It runs no teardown and waits for none.
3. **The teardown.** A **teardown thread** (`procmgr-teardown`, `TEARDOWN_THREADS` of them, 3) takes
   a stopped process's entry out of the table, records the exit and parks a held reclaim in one hold
   of the table lock; then, with no lock held, releases the process's kernel objects, sends
   `PROCESS_DIED` to memmgr, and posts the end to the death relay, the end queue, the observers and
   logd. How long that takes is the process's choice: it grows with the capabilities it held. A
   process leaves its job once all of it is done, so the job's end is posted after the end of each
   of its processes, and with the memory of each back.

**At what level.** The release of the kernel objects runs at `RELEASE_PRIORITY` (20), the top of the
fair class, by the rule every service above that class keeps for what a client's capabilities make
long ([`shared/cap-reaper`](../../shared/cap-reaper/README.md#the-level) § The level), and the
thread is back at `PROCMGR_PRIORITY` before it calls memmgr, posts an end, or takes a lock
(`process::at_release_priority`). In the fair class the release gives way to every service of the
levels above, and shares the CPU with the rest, between its syscalls and within the longest of them:
the delete of the `CSpace`, whose length the client chose, and that of the address space give up the
CPU between two steps ([core/kernel/docs/scheduler.md](../../core/kernel/docs/scheduler.md) §
Kernel-Mode Preemption Points), so a service woken on that CPU waits for one step. So under load an
ended process's memory comes back, and its end is posted, later: the release waits while threads of
the strict-priority class keep every CPU, as memmgr's compression worker at the same level does
([core/kernel/docs/scheduler.md](../../core/kernel/docs/scheduler.md) § Priority Authority). Only a
service the image trusts gets a band that reaches that class. The caps of a crash service that is
gone are released the same way, on the crash decliner's thread (§ Concurrency), and so are the
copies of an exited thread's cap, on the retire thread.

**memmgr's part.** memmgr gives a process's memory back one bounded batch a call, at its own level
([ipc-interface.md](../memmgr/docs/ipc-interface.md) § Label 4: `PROCESS_DIED`). How many calls that
takes is a client's choice too: it grows with the memory the process held, and with what others
derived from the grants it took through a charge-only node handle. So while memmgr answers
`TEARDOWN_MORE`, the teardown thread gives way before each next call (`process::give_way`), and the
threads below procmgr wait as they do for the release of the kernel objects:

- It goes down to `RELEASE_PRIORITY` before every one of these calls, so every ready service runs
  first. A call is never split, so a service waits for one call at most of each teardown thread at
  such calls on its CPU.
- It yields there once its turn is over, 20 ms after it last yielded
  (`process_table::teardowns::TEARDOWN_TURN_NS`): the slice of a fair thread of that level
  ([scheduler.md](../../core/kernel/docs/scheduler.md) § Time Slice Policy). All the time since then
  counts, whatever the thread did in it: the turn goes on over a wait for the next teardown, since a
  client that ends one process after another would else begin it again each time. Every ready fair
  thread then goes first, so one waits for a turn and the call that ends it, as for a fair thread of
  level 20, of each such thread.

With no thread ready the next call follows at once. The call itself is made at `PROCMGR_PRIORITY`,
so that its reply waits for no fair thread. A child whose create is refused never ran, so its record
holds only what its create charged to it: its calls follow each other at once, on the create's
worker.

**A thread that exits in a process that runs on.** A sweep of the process's registry finds it, and
deletes procmgr's cap. When an attach had handed copies of that cap out, a debugger chose how many
capabilities lie below it, so the sweep only takes the thread off the list, and the **retire
thread** (`procmgr-retire`) ends them (`process_table::retire`, host-tested): it takes the processes
with such threads in turn, one `SYS_CAP_REVOKE` each, at most 256 capabilities, at
`RELEASE_PRIORITY` with no lock held, and finds the thread again by its process's badge and
its cap's handle before it deletes the cap. The registry is the queue: the thread stays in it,
counted against its process's own bound, so nothing is allocated for it, and a teardown that comes
first ends it with the rest. While services keep every CPU from the retire thread the copies stay,
and only the process whose threads they name can reach its bound for it
([docs/ipc-interface.md](docs/ipc-interface.md) § Label 22: `REGISTER_THREAD`). It is no
`shared/cap-reaper`: that keeps what is owed in a queue of its own, with room promised for each end,
where the registry already holds what procmgr owes.

A declaration ends the same copies for a process that runs on, on the worker that serves it, since
the declarer waits for that end: at most 16 calls a request at procmgr's own level, about a quarter
of a millisecond (16 µs a call on x86-64 under KVM), in which one of the four workers serves no
other request and the threads of lower levels wait on that CPU between two calls
([docs/ipc-interface.md](docs/ipc-interface.md) § Label 21: `DECLARE_NO_DEBUG`).

**Whose turn it is.** A stop or a teardown is picked by process tree. The tree served next is the
one that has waited longest, since it began to wait or since it was last served, whichever is later,
and one tree's processes are taken in the order of their marks. A client makes any number of
processes and no tree: a tree comes from a create by a fatal service, by the un-badged creator or by
a session creator's holder ([docs/ipc-interface.md](docs/ipc-interface.md) § Session creator). So
what one tree ends delays another tree's next stop by one stop, and its next teardown by one
teardown. Three further rules hold of the teardowns:

- A process is torn down after every process below it, so its end is posted once memmgr has back
  what its whole subtree held.
- One teardown of a tree runs at a time.
- At most `SESSION_PLACES` (2) of the teardowns that run are of session trees, so the teardown of a
  process outside every session, a service's among them, never waits for a session's. A process is a
  session's by its tree (`TreeAttrs::session`), which every create passes on and no request clears,
  so no client has its own process counted as one outside.

**What a stop waits for.** A marked process is stopped after the stops of its own tree marked before
it, and one stop of each other tree that has marked processes between two of those. One stop is at
most one kernel hold, which walks the system's thread registry once and waits for the threads that
run to leave user mode, and the commit of the one change of the process's holds that may be in
flight. No stop is queued behind a teardown, the process's own included. Every stop runs at
`PROCMGR_PRIORITY`, a level above every process's but memmgr's
([core/kernel/docs/scheduler.md](../../core/kernel/docs/scheduler.md) § Priority Authority), so a
client's threads and a teardown's release give way to it, between their syscalls or two batches of
a long one: a stop thread woken on a CPU that is inside one waits for the rest of that syscall or
batch.

**The queue** is the process table: a marked process keeps its entry until its teardown takes it, so
marking allocates nothing and no destroy is refused for want of room. The processes that wait are
bounded by those the creators' accounts paid for ([docs/limits.md](../../docs/limits.md)), and their
memory stays charged to them until their teardown. The table counts a teardown in progress, so no
create draws its badge.

**A child whose create is refused** after its entry was inserted (a reply that cannot be delivered,
a hold that cannot be armed) is torn down by the create's worker before its reply. It never ran, and
no attach reaches it before its create is answered, so its teardown takes no longer than its create
did, and runs at procmgr's own level throughout, and its creator holds nothing that would tell it of
a later end.

procmgr stops at its start when it cannot start the stop thread, the retire thread or the first
teardown thread; with fewer than three teardown threads it warns and runs on those it has.

---

## Concurrency

procmgr serves its service endpoint on a pool of four request workers (`RECV_WORKERS`, the main
thread among them), on the [`shared/recv-pool`](../../shared/recv-pool/README.md) crate, and reaps
on a thread of its own, the reaper (`procmgr-reaper`), the only thread that waits on the death
queues' wait set. The stop thread and the teardown threads end what a destroy or a death marked (§
Process Ends), so neither a worker nor the reaper waits for a teardown, and the retire thread ends
the copies of exited threads' caps (§ Process Ends). The pressure thread
(`procmgr-pressure`), waits on memmgr's pressure signal and releases the retained bodies (§ Image
Sharing, Retained bodies); it serves no request, and calls only memmgr and, when it ends, logd. A
create that waits on a slow file server, on memmgr, or on the kernel holds one worker; the others go
on serving, and the reaper goes on reaping. A file server is the creator's to choose, so each call
on a caller-supplied file cap is bounded at `FILE_CAP_CALL_TIMEOUT_MS` (10 s), past which the
create, or the verified read (`READ_VERIFIED`), fails with `IO_ERROR`, as it does when the whole
read passes its deadline: `FILE_REQUEST_DEADLINE_MS` (30 s), and for a fatal service 40 ms more for
each page of the file, 194 s at most, the longest one worker is held
([docs/ipc-interface.md](docs/ipc-interface.md) § Label 13: `CREATE_FROM_FILE`). An agent's create
(`CREATE_UNSEALED`) reads its file as `CREATE_FROM_FILE` does, under the same bounds. An app read
(`READ_APP_FILE`) and a create from an app (`CREATE_FROM_APP`) wait on the directory servers their
sender chose in the same way, each call bounded by what remains of the request's 30 s deadline
(`APP_REQUEST_DEADLINE_MS`) as well, and so do an index's open (`OPEN_INDEX`), a member's read
(`READ_MEMBER`) and a trust extension (`TRUST_EXTEND`) on the directory of a signed statement, under
the same deadline. A `SNAPSHOT` or a `CHECKPOINT` holds one worker, and the target's address space,
for its capture, and waits on the account the sender presents, each call on it bounded at
`ACCOUNT_CALL_TIMEOUT_MS` (10 s) and all of them at `ACCOUNT_WAIT_MS` (30 s), and on the swap
service for `CAPTURE_SWAP_WAIT_MS` (30 s) at most. A sender has one of these ten requests in flight
at most (a `CHECKPOINT` counted under the process its handle names), and three wait on servers their
senders chose in all, so they never take the last worker, two at most from senders other than the
fatal services, so they never take the place kept for the fatal services (recorded at their create,
`CREATE_FATAL`), and one at most from a process tree, its trees served in the order they were
refused; a request past a bound is refused `BUSY` with its caps, and its caller sends it again after
a pause (`process_table::client_waits`; [docs/ipc-interface.md](docs/ipc-interface.md) § Requests
that wait on a sender's server). Under a capture's hold the worker calls only memmgr and writes no
log line, so no held target can stall it ([docs/ipc-interface.md](docs/ipc-interface.md) § Label 33:
`SNAPSHOT`, § Label 35: `CHECKPOINT`). A `CHECKPOINT` takes the table lock under the hold too, once,
to check that the quiesce point it found is still recorded. A caller past the four workers waits in
the endpoint's queue. procmgr's own `ProcessInfo` names no procmgr endpoint, so its threads send no
`REGISTER_THREAD` and start without waiting on one
([runtime/ruststd/README.md](../../runtime/ruststd/README.md) § Thread registration).

The shared state is behind these locks:

- The table lock guards the process table and the recent-exits ring (`process::Tables`). Its holder
  makes syscalls that do not block on another process, the create reply among them (sent alone
  from the worker's `Reply::pooled` slot by its `flush`, under the lock so a destroy marks the
  child either before the reply or after it), and no IPC call but the two below; every other call,
  to memmgr for a child or for a verified read's sender, or to a file server, is made after it is
  released. A
  verified read derives its copy of the sender's memmgr SEND under it, a syscall, and makes its
  calls with that copy after.
- The death-set lock guards the death queues and their wait set. A bind that grows the set funds
  the new queue or wait set from memmgr while it holds the lock; memmgr calls no procmgr label, so
  that call cannot wait on a lock procmgr holds.
- The init-reap lock guards the init-reap state (§ Init reap). `REGISTER_INIT_TEARDOWN` binds init's
  death observers on the death set while it holds it.
- The crash-registration lock guards the record of the registered crash service. It is taken by
  `REGISTER_CRASH_SERVICE`, by the undoing of a registration whose reply failed, and by the check
  that takes the crash endpoint back from a crash service that is gone, which every worker makes
  before it serves a request. No holder does work whose length a client chose: a take-back leaves
  the caps in the record and wakes the crash decliner, which revokes and deletes them with no lock
  held, at `RELEASE_PRIORITY` (§ Process Ends), before it receives again. A registration
  waits for that release on the lock's condition variable, `RELEASE_WAIT` (1 s) at most, then claims
  the record under the lock, waits for the decliner to park, at most about `PARK_CHECK_MS`, with no
  lock held, and takes the lock again to record its service; a second registration is refused
  meanwhile, and a check finds none to take back.
- The table lock also guards each process's space holds (`process_table::holds`), a stop's, a
  capture's and a dump's share of the one kernel hold of its address space. A `STOP`, `CONTINUE`,
  capture or dump marks the change in flight under the lock, releases it, makes its
  `SYS_ASPACE_HOLD` or `SYS_ASPACE_RELEASE` call on a copy of the space's cap, and takes the lock
  again to commit; a request that finds a change in flight waits on the table's condition variable
  (`Tables.holds`), which every commit wakes. No lock is held across a kernel hold call, and the
  observers' posts of a stop or a continue are made at its commit, non-blocking, under the lock
  ([docs/process-lifecycle.md](../../docs/process-lifecycle.md) § Stop, Capture and Dump Holds).
- The `CSpace` top-up lock (§ CSpace headroom) is only tried, never waited on.
- The seal-cache lock guards the seal cache (`process_table::app_read::SealCache`), whose holder
  looks a seal's root up and copies it, or stores one, and the client-waits lock guards the count
  of requests waiting on servers their senders chose (`process_table::client_waits`), whose holder
  counts. Neither holder takes another lock or makes a call.
- The image-cache lock guards the shared images' objects (`image_cache::CACHE`). Its holder looks an
  image up, adds one, or takes one out, takes no other lock, and makes no call but the one a growth
  of its entries can make for procmgr's heap.
- The retained-bodies lock guards the bodies kept between creates (`retained::BODIES`). Its holder
  looks a body up, adds one, or takes one out, and takes no other lock. A body is copied before the
  lock is taken and dropped after it is released, since each calls memmgr.
- The logd-queue lock guards the cap on logd's death queue (`process::LOGD_DEATH_EQ`). Its holder
  makes one non-blocking syscall, a death forward's post or a `REGISTER_DEATH_EQ` swap, takes no
  other lock, and makes no IPC call, so a registration that replaces the queue never deletes a cap
  a forward is posting to. A forward's failure line is written after it is released.

Under any of these locks, one IPC call can still happen, a departure from holding no lock across a
call ([docs/ipc-design.md](../../docs/ipc-design.md) § Multi-threaded servers), stated where each
lock is defined: a growth of procmgr's heap calls memmgr, which calls no procmgr label. A log line
is queued for the log sender and calls nothing; only when no sender could be started does it call
logd, for a bounded time and without waiting on the lock (§ Log sender).

The init-reap lock, then the death-set lock, is the only order in which two of them are held. The
table lock is never held with the death-set lock: the reaper copies each pass's death events out
under the death-set lock and handles them after releasing it, and a create binds its child's death
observers before it takes the table lock to insert the entry.

A create reserves its badge under the table lock, with its creator beside it, which keeps a
concurrent create from drawing it, and builds the child (its kernel objects, its image, its death
observers, its pager and crash bindings) with no lock held. It inserts the complete entry last,
taking the parent from the reservation, so no other worker sees a half-built child, and an insert
whose creator a destroy has marked meanwhile is refused. The entry stays the create's until the
create reply delivers the child: a destroy that marks it first leaves it, and the create refuses
itself and destroys the child without posting to its relay.

The marks of a process's end, the choice of the next stop and of the next teardown, and the take of
an entry are each one hold of the table lock, none of which grows with what the process holds, so
one child with many capabilities delays no request that reads the table. Every stop and every
teardown runs with the lock released (§ Process Ends), and so does every revoke below a thread's cap
of a process that runs on. The retire thread's look for its next thread reads one thread of each
entry, so it grows with the live processes as other walks of the table do, not with their threads.
Three condition variables of the table lock wake the stop thread, the teardown threads and the
retire thread: a mark wakes the first; a stop, the end of a teardown and a `RELEASE_HOLD` the
second; and a sweep that retired a thread the third. Until a teardown thread takes its entry, a
marked process stays in the table: `LIST_PROCESSES` and `QUERY_LIVE_PROCESSES` still name it, so a
process neither names runs no thread, and no create draws its badge before its teardown has ended. A
`RELEASE_HOLD` that finds the child still in the table lifts its hold, and one that comes during its
teardown marks the parked record, whose `PROCESS_DIED` a teardown thread sends after it, so memmgr
takes the child's frames back only once its page tables are gone.

The reaper checks, after each pass, for a gone crash service, for gone debuggers and for gone
dumpers, whose deaths woke it. A worker makes the same checks before it serves each request: the
watch of a debugger or a dumper that is a thread other than its process's main thread posts no death
when it exits, and a crash service's death may not have reached the reaper yet. procmgr's stop of a
process posts no death either ([docs/process-lifecycle.md](../../docs/process-lifecycle.md) § Exit
reason), so each teardown thread makes them after its teardown. All three also read the init reap's
release probe until init's CSpace is freed (§ Init reap), an event that wakes no thread of
procmgr's.

---

## Log sender

A restart of logd is made of procmgr's work: svcmgr has it stop the dead instance, waits for the end
of its teardown, and has it create the next one, all while no logd receives. procmgr therefore
starts its log sender (`std::os::seraph::log::send_from_thread`,
[runtime/ruststd/README.md](../../runtime/ruststd/README.md#log-sender) § Log sender) at its start,
so no request, stop or teardown waits on logd, and no lock is held across a call to it: a line is
queued, and the sender, a runtime thread, sends it, to the next instance when none receives. The
lines before that are sent as they are logged, to init-logd: procmgr starts its sender once every
step whose failure ends it has succeeded, since a queued line would be lost with it.

A sender that cannot be started is not fatal: std says so once, and procmgr sends each line as it
logs it. Its lines never wait on logd's hold window (`set_no_wait`), so a line then waits only for
logd to answer, up to `LOG_CALL_TIMEOUT_MS` (5 s), whichever lock its thread holds; logd's owner
thread, which answers, calls no thread of logd's and no service but memmgr
([services/logd/docs/ipc-interface.md](../logd/docs/ipc-interface.md) § Owner thread), so the wait
ends. svctest's `procmgr_log_sink_stopped` phase checks that procmgr answers while logd is stopped.

---

## CSpace headroom

procmgr holds several capabilities per live child (its address space, CSpace, thread, slab, and
memmgr caps), so spawning draws its own `CSpace`'s slots. A `CSpace` keeps its last
`CSPACE_IPC_RECV_RESERVE` free slots for IPC capability transfer, and general allocations fail
first ([docs/capability-model.md](../../docs/capability-model.md) § Address-space and CSpace
growth budgets). procmgr holds its headroom above a low-water mark through
`std::os::seraph::CSpaceHeadroom`, whose rule
[runtime/ruststd/README.md](../../runtime/ruststd/README.md) § CSpace slot headroom states: before
it serves each request, a request worker holds it, and below `CSPACE_LOW_WATER` (256 slots) plus a
page for its body arena procmgr funds the slot-page pool from memmgr for `CSPACE_TOPUP_SLOTS`
(1024). The mark leaves room for every worker's request while one worker tops up. A failed top-up
is retried on the next request, and the worker that finds a run of failures unreported logs it
once. While the headroom is short of the mark and its top-up was refused, procmgr refuses with
`OUT_OF_MEMORY` the requests whose capabilities it keeps in a number that grows with requests:
`CREATE_PROCESS`, `CREATE_FROM_FILE`, `CREATE_FROM_APP` and `CREATE_UNSEALED`, each child's caps,
`OBSERVE`, an event queue for each of up to `OBSERVERS_MAX` observers of every process and every
job, `INSTALL_VIEW`, the caps of the view it stages for each process an app's entry made,
`OPEN_INDEX`, the caps of each of up to `INDEX_HANDLES_PER_PROCESS` open indexes of every process,
and `TRUST_EXTEND`, those of each anchor set a tree creator binds, up to `TREE_CREATORS_PER_PROCESS`
of every process that holds a session creator, before they are served
(`process_table::headroom_refusal`), and `REGISTER_THREAD`, a cap for each thread and for each page
the process pays for its threads, at its reservation, after the label's own checks, so a debugger's
binding on the refused thread is taken back as for any refusal there
(`ThreadRegistry::reserve_within`). Every other request keeps no capability, or a fixed few per
process or for the boot, so the slots left and the IPC receive reserve the next top-up's reply needs
stay free. A segment load holds a capability of each of the segment's pages until the segment is
mapped, up to `IMAGE_PAGES_MAX` of them, so it holds the headroom again before every 16 pages
(`loader`).

---

## Relationship to memmgr

procmgr and memmgr are sister tier-1 services with disjoint authority.
memmgr owns the memory-cap pool; procmgr owns process lifecycle. procmgr is
the only privileged caller of memmgr's procmgr-only labels
(`REGISTER_PROCESS`, `PROCESS_DIED`, `DONATE_MEMORY_CAPS`,
`DELEGATE_ASPACE`, `MAKE_RESIDENT`, `MAKE_PRIVATE`, `CAPTURE_CHUNKS`,
`MARK_CHECKPOINT`, `MARK_NO_LEND`, `QUERY_RESIDENCY`); no other service can
mint or retire process badges against memmgr, or donate Memory caps into its pool. See
[`docs/process-lifecycle.md`](../../docs/process-lifecycle.md) §"Authority
Boundaries Between memmgr and procmgr" for the full split.

---

## Relationship to svcmgr

svcmgr monitors services and requests restarts via procmgr's IPC
interface. svcmgr holds no process-creation capabilities: every process
other than init (kernel-created) and init's raw-bootstrap set (memmgr and
procmgr) is created through procmgr. procmgr is in the core set: svcmgr
does not restart it, and its death powers the system off (see
[docs/supervision.md](../../docs/supervision.md#core-set-and-system-death)
§ Core Set and System Death).

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/architecture.md](../../docs/architecture.md) | System design, init/procmgr/svcmgr roles |
| [docs/process-lifecycle.md](../../docs/process-lifecycle.md) | Boot order, ProcessInfo handover, process-death flow |
| [docs/supervision.md](../../docs/supervision.md) | Core set: procmgr's death is system death |
| [docs/userspace-memory-model.md](../../docs/userspace-memory-model.md) | Memory ownership, memory-cap contract, page-reservation contract |
| [docs/capability-model.md](../../docs/capability-model.md) | CSpace, AddressSpace, Thread caps |
| [services/memmgr/README.md](../memmgr/README.md) | Sister tier-1 service for the memory-cap pool |
| [abi/boot-protocol/](../../abi/boot-protocol/) | Boot module format (`BootModule` type) |
| [abi/process-abi](../../abi/process-abi/README.md) | Process startup ABI: ProcessInfo, StartupInfo, main() |
| [docs/coding-standards.md](../../docs/coding-standards.md) | Formatting, naming, safety rules |

---

## Summarized By

[Architecture Overview](../../docs/architecture.md), [Capability
Model](../../docs/capability-model.md), [Namespace
Model](../../docs/namespace-model.md), [Process
Lifecycle](../../docs/process-lifecycle.md),
[Supervision](../../docs/supervision.md), [Userspace Memory
Model](../../docs/userspace-memory-model.md),
[runtime/ruststd/README.md](../../runtime/ruststd/README.md),
[services/init/README.md](../init/README.md),
[services/memmgr/README.md](../memmgr/README.md)
