# svctest

Services-surface test harness. A std-built binary installed at `/system/tests/svctest` that
exercises the services tier (procmgr, memmgr, vfsd and fatfs, devmgr and the authority gates of its
serial, input, framebuffer, and hwrng drivers, svcmgr, pwrmgr, timed, entropyd, logdisk), the kernel
objects those services hand out, and the `ruststd` runtime layer end to end. `svcmgr` spawns it from
the `svctest.svc` recipe, which lives in `/system/config/svcmgr/tests/` and runs only when staged
into `/system/config/svcmgr/services/` by `cargo xtask mkdisk --svctest <set>`, which co-stages the
set's fixtures, the test class files of `/system/config/devmgr/tests/` into
`/system/config/devmgr/classes/`, and the set's `SVCTEST_FIXTURES` record into the recipe's
environment, per [docs/testing.md § Gating](../../docs/testing.md#gating). The `svctest_fixtures`
phase fails the run unless the image stages exactly the fixtures the record declares, and oomd and
sessiond; a phase whose fixture the set does not declare skips and logs
`phase=<phase> skipped: <recipe> not staged`. The same phase fails an image that stages crashd when
the record selects phases, and one that does not when it selects none. Every set stages oomd's test
recipe (`/system/config/svcmgr/tests/oomd.svc`) and logdisk's
(`/system/config/svcmgr/tests/logdisk.svc`) over the default ones. The `ci`, `burn-in` and `none`
sets stage crashd's test recipe (`/system/config/svcmgr/tests/crashd.svc`) over the default one; the
`crash-endpoint` set stages no fixture and no crashd and records `SVCTEST_PHASES=crash_endpoint`,
and svctest then runs only its startup phases, `svctest_fixtures` and `crash_endpoint`. The devmgr
phases also need a boot with `cargo xtask run --test-devices`; a phase that finds the devices
missing fails, naming the flag. Every svctest boot also passes `--suspend`: the `system_sleep_abort`
and `system_sleep` phases ask for a sleep of the machine, and fail, naming the flag, without it.

---

## Source Layout

```
services/svctest/
├── Cargo.toml
├── fair-judge/                # `svctest-fair-judge` crate: the fair_load phase's per-call
│                              #   judgement under a load, the calls the late-tick record's
│                              #   host holds account for left out; host-tested
├── fixtures/                  # `svctest-fixtures` crate: the fixtures, the named sets
│                              #   `mkdisk --svctest` stages, and the SVCTEST_FIXTURES record;
│                              #   the test sets' catalogue, their fixture apps and refusal
│                              #   fixtures (apps.rs; xtask/README.md § Apps and sets)
├── README.md
└── src/
    ├── main.rs                # Child-mode check, no-debug, bootstrap, phases, markers, shutdown
    ├── bootstrap.rs           # Decodes the creator-endpoint bootstrap rounds into `Caps`
    ├── runner.rs              # `Phase` type, per-phase log envelope, failure hooks, markers
    ├── put_back.rs            # Files a phase changes on the disk, put back when it ends or fails
    ├── reentry.rs             # argv-role dispatch into each phase module's child mode
    ├── thread_util.rs         # Thread-control helpers shared across phase modules
    ├── suspend.rs             # Threads suspended, redirected and killed through an upcall
    ├── arch/
    │   ├── mod.rs             # Arch dispatch: the one file with `cfg(target_arch)`
    │   ├── x86_64/mod.rs      # Register-file layout, an illegal instruction, RTC driver name
    │   └── riscv64/mod.rs     # Register-file layout, an illegal instruction, RTC driver name
    ├── ipc_util/
    │   ├── mod.rs             # Raw-IPC helpers shared across phase modules
    │   ├── fs.rs              # `FS_*` wire transactions
    │   ├── gate.rs            # `GateCheck`: the refusals of a server's request gate
    │   ├── ns.rs              # `NS_LOOKUP`, `NS_FORWARD`, `NS_STAT`, `NS_READDIR`
    │   └── time.rs            # Wall-clock conversion helpers
    └── phases/
        ├── mod.rs             # Ordered phase registry; one module per surface under test
        ├── startup.rs         # argv, env, stack envelope, TLS at entry; unset cwd path
        ├── memmgr.rs          # Heap; the request gate's refusals; donation; stray caps;
        │                      # retyped grant; CSpace funding;
        │                      # CSpace low-water hold; CSpace funded from no free slot;
        │                      # object-slab release; deferred
        │                      # reclaim; identity; physical base withheld; frames
        │                      # zeroed at hand-out
        ├── layout.rs          # Growth zones, one large alloc, reserve holes, wide TLS,
        │                      # spawned IPC buffers in the arena; stack note parse
        ├── log_client.rs      # Log-call bounds against a log receiver that never answers; held
        │                      #   log lines sent in order at the outermost hold's end and
        │                      #   before a panic's (program-modes heldpanic); a log sender's
        │                      #   lines in order before a panic's (program-modes senderpanic)
        ├── logd_handover.rs   # logd's handover from init-logd complete beside the initflood
        │                      #   fixture's flood
        ├── crash_block.rs     # A crash report whose logd dies with its lines unwritten, whole in
        │                      #   the next instance's history: logd's own report with the serial
        │                      #   driver stopped, and a child's with logd ended while crashd waits
        ├── logd_restart.rs    # logd killed through an attach and restarted: svcmgr's lines,
        │                      #   names restored by refusal, the new instance's wall clock notice,
        │                      #   a death forward on the new instance, an operator session's
        │                      #   lines on both instances with its leader's app identity; and
        │                      #   restarted while memory is critical (logd in the reserve)
        ├── logd_sinks.rs      # logd's sinks: serial and framebuffer drivers attachable; lines
        │                      #   answered with either stopped, and with the framebuffer killed
        │                      #   and restarted; a debug line retained and not on serial; and
        │                      #   logd's flush barrier
        ├── logd_follow.rs     # Following logd's journal and steering its sinks: a subscription's
        │                      #   signalled lines read oldest first, with and without the severity
        │                      #   filter; the subscription pools; `SINK_LIST` and `SINK_SET`
        ├── logdisk.rs         # logd's disk sink: lines logged in the files in order, rotated at
        │                      #   the size bound; logdisk killed and restarted into a new file
        ├── logd_flood.rs      # Probe lines logged between `log-flood begin` and `end` while two
        │                      #   processes flood logd, which refuses the flooders
        │                      #   `WINDOW_FULL` and not the probe; `run --whole-lines`
        │                      #   checks the log
        ├── console_whole_lines.rs # Four threads log numbered lines for up to 3 s between
        │                      #   `whole-lines begin` and `whole-lines end senders=4 lines=N` while
        │                      #   `relrofault` faults in a loop and `capexhaust` wedges its CSpace;
        │                      #   `run --whole-lines` checks the log
        ├── serial_transmit.rs # With the serial driver's transmitter stopped: numbered lines
        │                      #   written between `serial-burst begin` and `end` answered from
        │                      #   its ring, a read answered beside more SERIAL_WRITE_SENT writes
        │                      #   than the driver has service threads, which wait until the
        │                      #   transmitter is started; `run --whole-lines` checks the log
        ├── thread_exits.rs    # Another process ended through an attach from a worker thread,
        │                      #   then its main thread, each by an exit syscall it is pointed at
        ├── threading.rs       # Threads, per-thread stdio/alloc, TLS, identity, sync primitives;
        │                      # spawn priority; heap lock under cross-class contention
        ├── procmgr.rs         # `Command` spawn, cwd, errors; refusals;
        │                      # large-module create; death queues; logd death
        │                      # forward; init reap; the release fixtures refused
        │                      # by both creates (`procmgr_release_refusals`);
        │                      # the per-sender and per-tree bounds' `BUSY`
        │                      # refusals, another tree admitted beside them, and
        │                      # the fatal services' place (`procmgr_concurrent_spawn`)
        ├── progress.rs        # The bound of a wait on the system: its progress, read from logd's
        │                      #   history, not a time the work must fit in
        ├── process_faults.rs  # Stack-guard and RELRO-seal faults
        ├── process_tree.rs    # procmgr's process tree: subtree destroy, re-parenting,
        │                      #   destroy after an end, containment, child list and
        │                      #   destroy, end post, end queue
        ├── destroy_share.rs   # Three children that hold many capabilities destroyed at once: no
        │                      #   destroy's reply and no stop of another tree's job waits for a
        │                      #   teardown
        ├── crash.rs           # procmgr's crash endpoint: registration, handover, take-back
        ├── crashd.rs          # crashd over `crashme`: fault deaths with a fault-class exit, the
        │                      #   core each leaves, a live core and its refusal
        ├── crashd_hold.rs     # crashd's hold: a fault resumed, timed out in three ways, held
        │                      #   beside a process that fills the slots, and not begun by a
        │                      #   forged reason
        ├── deadline.rs        # The `deadline` fixture: worker cancelled, call deadlines
        ├── debugger.rs        # The `debugger` fixture: breakpoints, memory, single-step, upcall;
        │                      #   a thread held in a call to a server that is held too, and one
        │                      #   held again before it ran or while it is held
        ├── threadchurn.rs     # The `threadchurn` fixture: bounded CSpace-slot growth
        ├── threadstack.rs     # The `threadstack` fixture: stack growth, guard, overflow modes
        ├── pipestress.rs      # The `pipestress` fixture: spawn-drain loop, slot-growth bound,
        │                      #   doorbell trial, in a `pipestress-spawner` child
        ├── exit_code.rs       # Child exit-code propagation to `ExitStatus`
        ├── setup_failure.rs   # A spawned thread's setup-failure exit ends the process
        ├── fixtures.rs        # The staged fixture set: the image checked against the record;
        │                      #   the skip line of a phase whose fixture is not declared
        ├── random.rs          # `SYS_GETRANDOM`, hash seeding, ASLR layout divergence
        ├── entropyd.rs        # a restarted entropyd's first contribution accepted by the kernel
        ├── pmu.rs             # The `pmu_authority` copy svcmgr delivers; a loop counted
        │                      #   through `bench::EventCounters`, or the open refused
        ├── recv_guard.rs      # Shared `RecvGuard` recv-loop failure policy
        ├── recv_pool.rs       # Worker-pool receive helper under concurrent nested IPC;
        │                      #   the pool's request gate; concurrent logging through logd
        ├── no_receiver.rs     # A call queued on an endpoint whose last Receive right dies,
        │                      #   and the call after it, fail with `NoReceiver`
        ├── bootstrap_rounds.rs # The bootstrap rounds' request gate, svctest the creator
        │                      #   of two children served in turn: a refused message of the
        │                      #   awaited child ends its round, another sender's does not
        ├── devmgr.rs          # Block, shutdown, bind, class-kind deny; the registry's gate;
        │                      #   input ordinal; on-demand driver bind; DMA confinement and
        │                      #   the DMA endpoint's gate; MSI delivery, forge, churn, and
        │                      #   release, with the CPU left to a thread below devmgr
        ├── acpi.rs            # acpid's results read from devmgr (`acpi_host_bridges`); the
        │                      #   `ACPI_AUTHORITY` gate (`acpi_authority_deny`); acpid's
        │                      #   request gate (`acpid_gate`)
        ├── devmgr_sleep.rs    # The device phase of a sleep, with no sleep in it
        ├── drivers.rs         # Serial, input, framebuffer, and hwrng right deny; the gates of
        │                      #   those drivers and the RTC's; serial registrations; hwrng
        │                      #   read; hwrng killed and restarted
        ├── pager.rs           # Demand paging: backed, declined, pinned; forged-badge bind;
        │                      #   page-table drain; teardown;
        │                      #   faults and a CSpace top-up on a fragmented pool; the
        │                      #   fault window of ascending, descending, sparse and
        │                      #   interleaved touches; a
        │                      #   sparse large region; concurrent faults of one
        │                      #   process per CPU
        ├── pager_declines.rs  # Refused access and exceptions, declined by memmgr
        ├── budget.rs          # Create-time memory max: clamp, grants to it, LIMIT, decline 10,
        │                      #   pages back after the destroy; reserve and max refusals
        ├── node_handle.rs     # memmgr node handles: gate refusals, sub-node clamp, a max set
        │                      #   while the child runs, LIMIT, limit event, lowering reclaims
        │                      #   nothing, released and dead handles refused; two children
        │                      #   charged to one sub-node share its budget; a sub-node chain
        │                      #   refused with LIMIT at MAX_NODE_DEPTH, freed by one release
        ├── node_reclaim.rs    # memmgr floors and weights: two sub-nodes of differing weight under
        │                      #   a held `LOW` level, the heavier keeps more resident; weight
        │                      #   refusals; all-RAM-accounted identity
        ├── numa_refill.rs     # memmgr backs a demand fault from the faulting CPU's NUMA node: a
        │                      #   child touches a region on the first CPU of each node, and
        │                      #   `QUERY_RESIDENCY` counts at least 7/8 of its pages on that node;
        │                      #   a superpage window it fills moving between the nodes' CPUs lies
        │                      #   whole on one node; a node word past the node count refused;
        │                      #   skipped on one node
        ├── heap_commit.rs     # Committed heap growth: max refusal as an allocation error, a grant
        │                      #   past the promised bound, no fault declined, committed region
        │                      #   register, extend, shrink; all-RAM-accounted identity
        ├── discard.rs         # DISCARD_RANGE and SHRINK_REGION return frames; discarded pages
        │                      #   refault zero-filled and, committed, from the promise they keep;
        │                      #   the std heap's discard and trim; all-RAM-accounted identity
        ├── memory_objects.rs  # memmgr memory objects: seal refusal and charge, attach refusals,
        │                      #   shared and private attachments in svctest and a child, a
        │                      #   private write seen by no other attacher, a shared write kills
        │                      #   its writer, release, the zero object; early in the run, a
        │                      #   32,768-page object sealed, read back and released
        ├── object_io.rs       # OBJECT_READ, FILL_REGION and MARK_CHECKPOINT: an object's pages
        │                      #   read into a grant and filled into a demand region, the
        │                      #   refusals, no mark from svctest
        ├── memory_object_text.rs # executable memory objects: svctest and children call a sealed
        │                      #   function; a text write refused until MAKE_PRIVATE, then
        │                      #   patching one child alone; MAKE_PRIVATE refusals
        ├── image_sharing.rs   # procmgr image sharing: a text write refused on a shared
        │                      #   image and made on a private and a pinned one and on a
        │                      #   private app instance (app_create.rs), untouched
        │                      #   text read through MAKE_RESIDENT, a breakpoint on it after
        │                      #   MAKE_PRIVATE, the free RAM a shared instance saves
        ├── snapshot.rs        # procmgr SNAPSHOT of a live child: one point in time against a
        │                      #   writer thread that never registered, the child resumed, the
        │                      #   object charged to svctest and released; the regions and
        │                      #   every page origin: image, object, zero and demand pages
        │                      #   the child never touched; the refusals
        ├── checkpoint.rs      # procmgr CHECKPOINT of a child at its quiesce point: the
        │                      #   runtime's refusals, the section read back, Captured; the
        │                      #   refusals of a child at no point and of a pinned child
        ├── capture_bound.rs   # SNAPSHOT and CHECKPOINT held by accounts svctest serves: the
        │                      #   per-sender bound's and the tree's place's `BUSY`
        │                      #   refusals, std's take sent again until admitted, a
        │                      #   READ_MEMBER's bad handle refused before
        │                      #   admission
        ├── thread_bound.rs    # The threads one process registers with procmgr, refused
        │                      #   `THREAD_LIMIT` at `REGISTERED_THREADS_MAX`, past the free ones
        │                      #   for pages of its own account
        ├── lent_threads.rs    # What a debugger derives from an attached child's thread caps:
        │                      #   ended apart from the attach that finds the thread gone, and
        │                      #   all of it at the child's declaration
        ├── job_control.rs     # procmgr STOP, CONTINUE, STOP_SELF and OBSERVE: a call in
        │                      #   flight across a stop, a delegate's hold refused, a stop
        │                      #   of itself, a stopped process destroyed, captures of a
        │                      #   stopped process and beside stops, an ends-only observer
        │                      #   posted its end past stops and continues, the observer
        │                      #   bound, each end and stop posted, the wrong kinds refused
        ├── restore.rs         # Command::restore of a checkpoint: each held value refusing the
        │                      #   quiesce, two restores resumed with their state and every
        │                      #   handle rebound, distinct HashMap keys; the refusals, that of
        │                      #   a child that replaced a page of its text among them
        ├── swap.rs            # memmgr evicts a child's cold chunks into its store under a
        │                      #   held `LOW` level and restores them: debugger reads and
        │                      #   `MAKE_RESIDENT`; at `CRITICAL`, with oomd suspended, restores
        │                      #   from the restore headroom and by direct reclaim; a no-evict
        │                      #   region, logd's reserve stack; all-RAM-accounted identity; each
        │                      #   swap phase ends with no run stranded, no page in no account
        │                      #   past its start and the charge below svctest's node back to its
        │                      #   start, not judging svctest's own charge or a process outside
        │                      #   that subtree
        ├── swap_client.rs     # memmgr's disk tier with svctest as a second swap client beside
        │                      #   swapd, over a RAM slot store, registering nothing: take, done,
        │                      #   stale restores, a restore ahead, `ipc::make_resident` of a
        │                      #   chunk whose slot holds no seal, so memmgr loses it, and the
        │                      #   fixture killed on a fault in it; all-RAM-accounted identity
        ├── swap_raw.rs        # memmgr's raw chunks, as that second swap client: a chunk of
        │                      #   noise held raw and counted swapped only once written, its
        │                      #   pages sealed alone in a whole slot, restored; one mapped
        │                      #   back by `MAKE_RESIDENT`, the rest and one in flight by faults;
        │                      #   swapd's write-out counted by `QUERY_RESIDENCY`, its refusals
        ├── superpage.rs       # memmgr's aligned 2 MiB windows: one backed whole from an
        │                      #   aligned run, and a hot page not keeping its window's cold
        │                      #   chunks resident under pressure
        ├── swap_sleep.rs      # The disk tier across the device phase of a sleep: a write and a
        │                      #   read held with the disk at the growth floor, who answers, and
        │                      #   the pages intact after; the wake's processes in the reserve
        ├── system_sleep.rs    # A sleep of the machine through pwrmgr, ended by the clock's alarm,
        │                      #   with a process's pages on the swap disk
        ├── system_sleep_abort.rs # A sleep the kernel refuses, the alarm having passed before it
        ├── swapd.rs           # swapd's disk tier end to end: memmgr serving with a write and a
        │                      #   restore in flight and swapd's threads stopped, write-out at
        │                      #   `CRITICAL`, the storage path's stacks never evicted, the want
        │                      #   path, its request gate, no slot free after `SWAP_LOST` until
        │                      #   swapd, killed and restarted, registers again, the fault path
        │                      #   through the next instance; all-RAM-accounted identity
        ├── swap_commit.rs     # Commitment backed by swap slots: admitted past the free pages by
        │                      #   the overcommit allowance and refused past it; with crashd's
        │                      #   hold, a child writes a commitment past the draw room and reads
        │                      #   it back, served by direct reclaim or a hold, neither required;
        │                      #   then one cold at the floor, served by lent chunks
        ├── shmem.rs           # Kernel shared-memory objects
        ├── pipes.rs           # Kernel pipes: piped stdio, death-bridge EOF; `stdiotest` output
        ├── std_runtime.rs     # std's runtime in children: `Command::output` past the rings and of
        │                      #   a stdin reader, two writers of one stdout, a closed stdout, the
        │                      #   caps a `Command` holds, a quiesce and restore with a log sender
        ├── namespace.rs       # vfsd namespace protocol, sandboxing, startup cwd; the driver
        │                      #   table's gate on vfsd and fatfs (`ns_gate`)
        ├── ns_replies.rs      # A namespace server's malformed `NS_LOOKUP` replies, refused by
        │                      #   `ns-client` and by std with no capability kept, and a walk
        │                      #   it never answers, ended at the caller's bound
        ├── fs_ipc.rs          # Raw `FS_*` IPC against vfsd and fatfs
        ├── fs_opens.rs        # Per-open fatfs state: dead-open reclaim, close
        ├── fs_lent_pages.rs   # The pages FS_READ_MEMORY lends: what they show, their bounds, no
        │                      #   cache slot held, an image's read at procmgr's max, a release that
        │                      #   does not wait for what was derived from the page
        ├── fs_sessions.rs     # fatfs sessions: charge on the client's node, LIMIT, return
        ├── fs_create_open.rs  # A create that opens its file in one request: no entry left at
        │                      #   the node's max; a create through a grant-less root refused
        ├── fs_std.rs          # `std::fs` over the FS IPC contract
        ├── fs_faults/
        │   ├── mod.rs         # Own fatfs under block faults: failed writes, removes, renames
        │   ├── flush.rs       # Own fatfs on a disk with a write cache: what it answers is durable,
        │   │                  #   and a disk without the flush is served
        │   ├── pressure.rs    # Own fatfs gives idle cache pages back at memory pressure Low
        │   ├── ramdisk.rs     # RAM FAT16 volume and block server with armed faults, read and
        │   │                  #   write logs
        │   ├── run_fill.rs    # Own fatfs fills sequential reads in runs; chain cursor retired
        │   └── run_write.rs   # Own fatfs writes a page as one block request; a dropped run
        │                      #   rolls back
        ├── block_layer.rs     # blockd killed: a MOUNT refused at once, the mounted filesystems
        │                      #   serving on, its restart, and its restart budget spent
        ├── blk_regions.rs     # virtio-blk's registered DMA regions on a scratch partition:
        │                      #   a round trip, the refusals, one region per cap, the bound,
        │                      #   many grants' regions, unregistration, a killed child's
        │                      #   registration ended, devmgr suspended with a map and an unmap
        │                      #   outstanding, one grant's backlog delaying no other,
        │                      #   a retire ending its holder's caps, and one that does not
        │                      #   wait for what was derived from them; the flush and a durable
        │                      #   write, a read-only grant's refusals, the disks of the driver
        ├── app_read.rs        # procmgr's read of an app's file by its seal: a program file
        │                      #   returned as stored, an unlisted name refused, each refusal
        │                      #   fixture refused as its defect says, and more seals than
        │                      #   the seal cache holds each read twice
        ├── app_agents.rs      # procmgr_app_create's agents: CREATE_UNSEALED through a
        │                      #   host of the agents app in the unsealed job-leader
        │                      #   session, the agent's identity and path, its refusals
        ├── app_create.rs      # procmgr's create from an app's entry and the identity it
        │                      #   records: identity, interpreted, own-program and hidden
        │                      #   entries, creates from a view's trees with the seal
        │                      #   cache cycled, the launcher handle and its refusals, NARROW,
        │                      #   a job-control handle's stop, continue and observer,
        │                      #   each refusal fixture answered as its defect says,
        │                      #   more seals than the seal cache holds each created twice
        ├── interrupt.rs       # procmgr INTERRUPT, TAKE_EVENTS and EXIT_AS on the identity
        │                      #   app: each default with no handler bound, an interrupt of
        │                      #   a stopped process taken after its continue, the queue's
        │                      #   bound and drop count, a stated end; the refusals
        ├── jobs.rs            # procmgr's jobs: a session's jobs listed and ended through
        │                      #   sessiond's stop endpoint, STOP and CONTINUE on a job,
        │                      #   also after its first process exits, and the job's end
        │                      #   event, also to an ends-only observer past the verbs
        ├── verified_read.rs   # procmgr's verified read of a data file: the body returned and
        │                      #   charged while held, the build's root pin reported; another
        │                      #   name, another role, a flipped byte, no signature, past the
        │                      #   bound, and no length refused
        ├── pwrmgr.rs          # Request gate, terminal shutdown, `reboot` role
        ├── svcmgr.rs          # Request gate, and the stopsrc fixture's; badged SEND; seed-only;
        │                      #   round 2; stray caps
        ├── svcmgr_log.rs      # svcmgr, procmgr and stopsrc answering while logd is stopped
        ├── sessiond.rs        # sessiond's profiles loaded and started at boot; its operator
        │                      #   interface: profile bindings, restarts, the opt-out, private
        │                      #   images, gate and registration refusals, a session's leader,
        │                      #   listed jobs, stopped whole
        ├── session_crash.rs   # The crash-read capability: an administrator session's job
        │                      #   reads a core, one without the grant or the key holds none
        ├── session_servers.rs # An app-led server's endpoint kept over its restart: a client's
        │                      #   identity, the owner-storage server's held restart; the wait for
        │                      #   the boot servers before a phase fills memmgr's pool, and
        │                      #   before `fair_load`
        ├── session_share.rs   # What one operator badge can take of sessiond: end queues revoked,
        │                      #   the quota of interfaces, a flood of opens beside other requests
        ├── session_restart.rs # sessiond killed through an attach and restarted: the boot
        │                      #   servers started again, an older session's key gone
        ├── session_shutdown.rs # END_SESSIONS and RESUME_SESSIONS answered while every service
        │                      #   thread of sessiond is held
        ├── session_trust.rs   # The machine scope of a session's tree: the machine set
        │                      #   composed, an older one refused, an unsigned statement's
        │                      #   session and one whose trust rule excludes the machine
        │                      #   scope refused the machine app, the identity's scope
        ├── machine_config.rs  # The provisioning statement read through sessiond's configuration
        │                      #   reader (`READ_STATEMENT`): a read refused as image policy
        │                      #   admitting none, the crashing reader, two wrong-role indexes, the
        │                      #   machine profiles taken and refused, a session of the owned
        │                      #   profile in its registry owner's directory, its machine
        │                      #   grants taken and a line beyond the ceiling logged, its
        │                      #   statement space written at /spaces and the image's and
        │                      #   an unheld space absent, a machine client of another owner
        │                      #   answered on the machine server's endpoint its own clients
        │                      #   admits it to, an older statement refused below
        │                      #   the floor, a second read applying nothing
        ├── oom.rs             # Out-of-memory policy: memhog filled until oomd stops it, a
        │                      #   stop source's job stopped first, a held write resumed
        ├── timed.rs           # `SystemTime::now()` through svcmgr and timed; a timed whose RTC
        │                      #   driver never answers it serves, no wall clock; one whose driver
        │                      #   holds the read has it read again; a timed started
        │                      #   after the RTC driver's restart serves the wall clock; the
        │                      #   RTC driver's create refused under memory pressure, retried
        ├── fair_load.rs       # timed and logd calls with no load, then timed's alone, no log
        │                      #   line between them, under seven CPU-bound fair threads of
        │                      #   svctest (nine timed calls in ten within
        │                      #   2 ms, each the kernel delayed holding at most a turn and
        │                      #   a quarter of each spinner beside the probe in spinner
        │                      #   time, 25 ms at 2 CPUs or more, the median within 10
        │                      #   times the quiet one), two pinned beside the probe (all
        │                      #   seven on one CPU) as the witness that tells a kernel miss
        │                      #   from a stall of the probe's CPU, which is a host stall (at
        │                      #   most 3, left out) when that CPU's host holds account for
        │                      #   it, and judged otherwise; seven logd callers, logged; and
        │                      #   both, with every logd call judged against the per-call
        │                      #   bound of § Service Call Latency for the layout (395 ms)
        │                      #   over at least 10 calls, the load run again (5 runs at most)
        │                      #   while fewer are left, whatever the cause (at one CPU the
        │                      #   probe makes about six a run), the median
        │                      #   logged, a call past the bound left out only when the time
        │                      #   inside it at which the host held every CPU (its path, as
        │                      #   logd is not pinned) brings it within the bound, which can
        │                      #   leave a call the host delayed judged, and excuses guest work
        │                      #   only where it needs no tick and coincides with a hold of
        │                      #   QEMU's main loop under TCG without icount, at most the hold's
        │                      #   length, at most one call in 2 left out (more runs the load
        │                      #   again);
        │                      #   the host holds are each CPU's late-tick record, read by an
        │                      #   RT reader pinned there: the host part of each tick a period
        │                      #   or more late, which holds no time the guest ran with
        │                      #   interrupts masked but an NMI or SSE handler in the idle
        │                      #   halt; a hold that ends in the kernel reads as the guest's,
        │                      #   and a call that guest work delayed stays judged but for a
        │                      #   hold of QEMU's main loop under TCG without icount
        ├── unmount.rs         # vfsd `UNMOUNT`: refusals, busy then forced, stale handles,
        │                      #   fall-through, remount, a mapped page across the unmount,
        │                      #   a killed fs driver, its death's reason from a worker's exit
        ├── vfsd.rs            # The service endpoint's request gate; `MOUNT`'s mounted-path and
        │                      #   short-path rejections
        ├── session_minters.rs # The session-minter SENDs `vfsd.sessions.test` and
        │                      #   `logd.sessions.test`: vfsd refuses every client label on its
        │                      #   minter kind, and logd serves no query label on its own
        ├── logd_sessions.rs   # logd's session-minter labels on `logd.sessions.test`: the resync
        │                      #   that evicts dead senders' slots, a session's open and end, its
        │                      #   lines' origin in `QUERY_SLOTS` and `QUERY_ORIGIN`, the refusals
        │                      #   of its endpoint's table, the drain of its endpoint at its end
        │                      #   while a process sends, reset, and the end of a session whose
        │                      #   receive side is revoked
        ├── logd_readers.rs    # A session's readers on logd's session endpoint: the slots, lines,
        │                      #   origins and wakes its read scope shows, the quota of its
        │                      #   subscriptions, the gate's refusals, and a reader dead at its end
        ├── crash_reports.rs   # A crash report's SEND on logd: its flagged slot apart from its
        │                      #   process's, under the process's origin, read by its owner's
        │                      #   reader alone; `CRASH_ORIGIN`; procmgr's `CRASH_REPORTER` for a
        │                      #   system process and an operator session's leader, and its refusals
        ├── crash_origin.rs    # crashd's blocks and cores by origin: a session job's block in a
        │                      #   flagged slot of its session, read whole; a forged block in none;
        │                      #   eviction by owner against `core_file::store::evict`; `INTERRUPT`
        ├── vfsd_sessions.rs   # vfsd's session-minter labels on `vfsd.sessions.test`: a session's
        │                      #   open, its refusals and its end, the dead caps of an ended
        │                      #   session, a receive side revoked with a call queued, a session's
        │                      #   end that does not wait for what was derived from its caps
        │                      #   nor for all of another session's, a session's walks while a
        │                      #   driver is silent, its roots (a synthetic node, an anchor and
        │                      #   vfsd's refusals on it, an owner directory's first and second
        │                      #   session), the anchors of one session and the sessions of
        │                      #   vfsd to their bounds, `RESET_SESSIONS`, and the owners watch
        │                      #   across an unmount and remount of `/data/owners`
        ├── vfsd_relay_caps.rs # The end of a cap vfsd lent the `/esp` driver, which derived more
        │                      #   from it than one revoke call ends and did not answer: the
        │                      #   relaying thread makes one call, and vfsd's reaper the rest
        ├── vfsd_caps.rs       # Caps a request on vfsd's namespace endpoint carries, deleted
        │                      #   whatever its label, through a synthetic intermediate; the
        │                      #   node caps of fall-through lookup replies not delivered
        ├── wall_clock.rs      # timed's time and logd's after the machine slept, against the RTC
        ├── held_clients.rs    # What each other client of a filesystem driver does in the phase of
        │                      #   `vfsd_held_disk.rs`
        └── vfsd_held_disk.rs  # vfsd's and the other clients while the device phase of a sleep
                               #   holds the disks past their bounds: a delay and no failure
```

Each module under `phases/` covers one surface and exports its `Phase` entries;
`phases::all()` composes them in an order that encodes their dependencies (startup first, the
relative-open phase that installs a process-global cwd cap late, the unmount phases after every
phase that uses `/data/owners` or the cwd, the all-RAM-accounted identity last).

---

## Run Sequence

`main` registers the log name `svctest`, so every line carries the `[svctest]` prefix. It then
installs the failure hooks, declares itself undebuggable to procmgr (`DECLARE_NO_DEBUG`, as
a debug-authority holder; it asserts `SUCCESS`), requests the bootstrap rounds, hands the hooks
the authority-badged pwrmgr cap, logs `starting`, and runs each registered phase in order inside
the envelope `phase=<name> starting` / `phase=<name> passed`, except that the phases of the
concurrent group run at once, each on a thread of its own, and are joined before the next phase
([`phases/mod.rs`](src/phases/mod.rs) § Concurrent group). After the last phase it logs
`ALL TESTS PASSED`, the marker defined in
[docs/testing.md § Reporting marker](../../docs/testing.md#reporting-marker), and sends
`SHUTDOWN` on the authority-badged pwrmgr cap. On success the platform powers off; a reply,
or an IPC error, is logged and svctest exits, leaving the system idle.

A failing phase panics. svctest's targets abort on panic, so nothing unwinds to the runner. Instead,
`runner::install_failure_hooks` installs two hooks. Both first let every thread a phase holds
suspended run on (`suspend::release_all`), since the failure is logged through logd and the files
are put back through vfsd and the disk's driver. The panic hook then has std's default hook print
the panic. The allocation-error hook runs when a heap request fails, which aborts without a panic;
it logs the failed size. The panic hook next puts back the files on the disk that the
`session_trust` and `machine_config` phases had recorded as changed (`src/put_back.rs`), its calls
bounded at 5 s in all; the allocation-error hook, which must not allocate, does not. Any other file
a phase makes stays when the phase fails. Each then logs `SOME TESTS FAILED`, the failure marker of
[docs/testing.md § Reporting marker](../../docs/testing.md#reporting-marker), and sends the same
`SHUTDOWN`, so a failed run also ends in a power-off. The hooks cover any thread of the parent run;
child modes keep std's default hooks. Whichever path claims the marker first logs it, so a run logs
exactly one. A failing thread that finds the marker already claimed yields until the run ends
instead of aborting, so its abort cannot cut off the claimant's marker or `SHUTDOWN`.

Some failures still end the run idle. A panic or allocation failure during the declaration or the
bootstrap rounds (a refused `DECLARE_NO_DEBUG` among them) logs `SOME TESTS FAILED` but sends no
`SHUTDOWN`, because the hooks get the pwrmgr cap only after the rounds return. A `SHUTDOWN` that
pwrmgr answers, or whose call fails, is logged and leaves the system idle, as on the pass path. A
fault in svctest's own process (a stray access, a stack overflow) kills it without running either
hook, so it logs neither marker; svcmgr then logs `service died: svctest`, which `cargo xtask run`
reads, before the pass marker, as a FAIL, and ends the boot at its fail grace window
([xtask/README.md § `cargo xtask run`](../../xtask/README.md#cargo-xtask-run)). The `ns` phase
(`caps[0]`) logs the skip and returns when its cap is zero; the devmgr class-deny phase (`caps[2]`,
`caps[3]` and `caps[35]`), the bind-deny phase (`caps[2]`), the registry gate phase (`caps[3]` and
`caps[7]`), the sleep phase (`caps[2]`, `caps[6]` to `caps[8]`, `caps[13]`, `caps[16]`, `caps[19]`,
`caps[25]`, `caps[34]` and `caps[37]`), the machine's sleep phase (the same but `caps[2]` and
`caps[34]`, with `caps[35]`, `caps[36]` and `caps[38]`), the refused sleep's phase (the same but
`caps[35]` and `caps[38]`), the acpid gate phase (`caps[28]`), the pwrmgr gate phase (the queried
`pwrmgr.deny` cap, `caps[30]` and `caps[36]`), the timed gate phase (`caps[31]`), the crashd gate
phase (`caps[21]`), the svcmgr gate phase (`caps[20]` and `caps[38]`), the stopsrc gate phase
(`caps[32]`, with `stopsrc` staged), the input-ordinal phase (`caps[8]`), the device-location phase
(`caps[7]` and `caps[8]`), the on-demand-bind phase (`caps[3]`, `caps[8]`, and `caps[10]`), the DMA
confinement and the DMA endpoint's gate, MSI delivery, forge, churn, and release phases (`caps[9]`),
the drivers request-gate phase (`caps[7]`, `caps[8]`, `caps[13]`, `caps[16]`, and `caps[19]`), the
drivers rx-notify flood phase (`caps[7]`), the drivers hwrng read phase (`caps[16]`), the drivers
hwrng restart phase (`caps[16]` and `caps[37]`), the drivers deny phase (`caps[11]` to `caps[13]`
and `caps[17]`), the `logd_sinks` phase's framebuffer-killed and framebuffer-restarted cases
(`caps[13]`), the svcmgr seed-only phase (every seed-only seed, plus the public `svcmgr`,
`pwrmgr.deny`, `acpid.deny`, `sessiond.deny` and `crashd.deny` names it resolves), the svcmgr
second-seed-round phase (`caps[4]` and `caps[5]`), the svcmgr stray-cap phase (`caps[20]`), the vfsd
and vfsd unmount phases (`caps[4]`, `caps[5]`), the `vfsd_namespace_stray_caps` phase (`caps[4]`),
the `logd_death_forward`, `logd_concurrent`, `logd_reserve`, `logd_restart`, `logd_crash_block`,
`logd_sinks`, `entropyd_contribution`, `devmgr_on_demand_bind`, `devmgr_iommu_restart`,
`rtc_create_retry`, `svcmgr_boot_death`, `oom_policy`, `oomd_stop_in_restart`, `memmgr_swap_commit`,
`memmgr_commit_lend` and `timed_rtc_restart` phases (`caps[6]`), the `logd_follow` phase (`caps[6]`
and `caps[23]`), the `logd_gate` phase (`caps[6]`, `caps[22]` and `caps[24]`), the `logd_control`
phase (`caps[6]` and `caps[24]`), the `logd_flood`, `logd_sinks`, `logd_flush`, `logd_restart` and
`logd_crash_block` phases (`caps[22]` and `caps[24]`), the `rtc_create_retry` phase (`caps[19]`),
the `vfsd_gate` phase (`caps[4]`, `caps[5]`, `caps[14]` and `caps[26]`), the `blk_regions` phase
(`caps[25]` and `caps[37]`), the `memmgr_swap_client`, `memmgr_swap_raw` and `swapd` phases
(`caps[18]`), the `swapd` phase (`caps[29]`), the `devmgr_sleep` and `swap_sleep` phases (`caps[34]`
and `caps[37]`), the `vfsd_held_disk` phase (`caps[4]`, `caps[7]`, `caps[8]`, `caps[13]`,
`caps[15]`, `caps[16]`, `caps[26]`, `caps[34]`, `caps[35]` and `caps[37]`), the `sessiond_operator`
phase (`caps[15]`, `caps[33]` and `caps[38]`), the `sessiond_shutdown` phase (the same), the
`vfsd_block_layer_death` phase (`caps[4]`, `caps[6]` and `caps[37]`), the
`oom_policy` phase's session case (`caps[15]` and `caps[38]`), the `sessiond_share` phase
(`caps[15]`), the `crash_report_badges` phase (`caps[6]`, `caps[15]`, `caps[27]` and `caps[37]`),
the `crash_origin` phase (`caps[6]` and `caps[15]`), the `logd_restart` phase's session
(`caps[15]`), the `sessiond_restart` phase (`caps[15]`, `caps[37]` and `caps[38]`), the
`vfsd_unmount_remount` phase's `owner-server` case (`caps[38]`), the wait for the boot servers of
each phase that fills memmgr's pool and of `fair_load` (`caps[37]` and `caps[38]`), the
`crash_endpoint`, `entropyd_contribution`, `logd_reserve`, `logd_restart`, `logd_crash_block`,
`logd_sinks`, `logd_flush`, `memmgr_swap`, `memmgr_node_reclaim`, `memmgr_swap_client`,
`memmgr_swap_raw`, `memmgr_superpage`, `swapd`, `swap_sleep`, `vfsd_driver_death`,
`vfsd_session_driver_restart`, `vfsd_session_receive_revoked`, `vfsd_session_silent_driver`,
`vfsd_relay_caps`, `devmgr_iommu_no_answer`, `rtc_create_retry`, `procmgr_snapshot`,
`procmgr_lent_threads`, and `timed_rtc_restart` and `logdisk` phases, and the drivers hwrng restart
phase (`caps[37]`), the `svcmgr_stop_service` phase (`caps[38]`, and `caps[37]` with `stopsrc`
staged), the `svcmgr_log_sink_stopped`, `svcmgr_log_sink_stopped_death` and
`procmgr_log_sink_stopped` phases (`caps[6]`, `caps[37]` and `caps[38]`), the
`stopsrc_log_sink_stopped` phase (`caps[37]` and `caps[38]`), and the no-stop cases of the
`oom_policy`, `logd_reserve` and `rtc_create_retry` phases (`caps[38]`), and the `pmu_authority`
phase (`caps[39]`), instead fail their assertions. The seed-only phase thus fails the run on a zero
`caps[1]` before the terminal pwrmgr shutdown phase, so that phase's own zero-cap skip is not
reached; the panic hook's `SHUTDOWN` is then skipped for the same zero cap, and the run ends idle.

The startup phases assert the recipe's launch surface: argv is exactly `svctest run`, walked from
the front, from the back, and from both ends at once, and env carries `SERAPH_TEST=1` and
`SERAPH_MODE=boot`.

### Waits on the system

A wait whose work is many steps of other processes lasts for as long as the system makes progress
([`progress.rs`](src/phases/progress.rs)): a wait for a service, a driver or a session to start,
restart or end, for memory that memmgr, swapd or a dead process's teardown moves, for a level of
memory that oomd's stops change, or for a line another component logs. So a slow host fails one only
when it keeps the whole system silent for the bound below. svctest logs nothing while it waits, so a
new entry in the history, read through `caps[6]`, is a step; while no logd serves, a change of the
logd processes listed is, and for the stream of `devmgr_iommu_restart` and the files of
`devmgr_sleep` a round that ends. Memory given back, evicted or written to disk is not logged as it
moves, so in a wait for a count of it, a count nearer its goal than every one before is a step too.
The wait fails once none has come for 30 s, or once 300 s have passed whatever the history shows,
which ends a wait beside a component that logs without end. Work that may log nothing for longer has
a longer silence: 60 s for oomd's stops and the boot servers' starts, for logdisk's writes and
restart, and for a round of `devmgr_sleep`'s files, 60 s to 120 s for what memmgr, swapd or a
filesystem driver gives back, evicts or writes, and 90 s for devmgr's restart of a driver, with its
retries. A wait that is one call to a service, such as that of `timed_rtc_restart` for the restarted
timed, ends only at the 300 s when the service stays down. The sessions `sessiond_share` opens
beside its flood are calls and reads with no bound: a thread of the phase fails it, naming the step,
when one of their steps takes 300 s. In the critical window of `logd_reserve` svctest reads no
progress: the wait ends on what svcmgr and procmgr do ([Capabilities](#capabilities), `caps[6]`),
and after the 300 s when they do nothing. A phase that compares memmgr's totals, which other
processes move too, runs several windows, and one ends without a match once the runs it gave back
have left memmgr's deferred list and the totals still differ. A child of svctest that waits for a
count has no history to read, and only the count's steps. A wait on one step of a child has a bound
of its own, and so have a time a phase judges and each wait this document gives a time for. A
process whose recipe seeds no `logd.query`, or that has not armed it (`progress::arm`), would see no
step, so such a wait fails there at once and says so.

---

## Capabilities

The bootstrap rounds from the creator endpoint deliver the recipe's seeds in this order, four slots
to a round (`caps[0]` to `caps[3]`, `caps[4]` to `caps[7]`, `caps[8]` to `caps[11]`, `caps[12]` to
`caps[15]`, `caps[16]` to `caps[19]`, `caps[20]` to `caps[23]`, `caps[24]` to `caps[27]`, `caps[28]`
to `caps[31]`, `caps[32]` to `caps[35]`, and `caps[36]` to `caps[39]`), `caps[26]` and `caps[27]`
being the session-minter SENDs of `vfsd.sessions.test` and `logd.sessions.test`, and the last three
(`caps[37]` to `caps[39]`) the debug-authority cap the recipe's `debug_authority = yes` grants, the
stop-authority cap its `stop_authority = yes` grants and the `PmuControl` copy its
`pmu_authority = yes` grants; [service-definitions.md §
`seed`](../svcmgr/docs/service-definitions.md#seed) defines each name's cap shape and the zero slot
an unresolved name leaves. With no creator endpoint, every slot stays zero.

| Slot      | Seed              | Use in svctest                         |
|-----------|-------------------|----------------------------------------|
| `caps[0]` | `rootfs.root`     | `ns` phase                             |
| `caps[1]` | `pwrmgr.shutdown` | Authority cap for the final `SHUTDOWN` |
| `caps[2]` | `devmgr.registry` | devmgr class-deny, shutdown-deny, bind-deny and `acpi_authority_deny` phases; `devmgr_sleep` phase: the steps refused without the sleep authority; `swap_sleep` phase: devmgr asked while the disk is held |
| `caps[3]` | `devmgr.bind`     | devmgr class-deny, `devmgr_registry_gate`, and on-demand-bind phases: the `SEND\|GRANT` registry cap `BIND_DRIVERS` needs |
| `caps[4]` | `vfsd.mount`      | `vfsd_gate` phase: the request gate's refusals on a mount-authority badge; vfsd `MOUNT` rejection phases; vfsd unmount phases: `UNMOUNT`, the remounts, and the fs-driver death phase's remount; `vfsd_namespace_stray_caps` phase: its `UNMOUNT` and both its `MOUNT`s; `vfsd_held_disk` phase: its `UNMOUNT`; `vfsd_block_layer_death` phase: its `UNMOUNT` and its `MOUNT`s |
| `caps[5]` | `vfsd.deny`       | `vfsd_gate` phase: each client label refused for its right; `UNMOUNT` deny case; `swap_sleep` phase: vfsd asked while the disk is held |
| `caps[6]` | `logd.query` (`SEND\|GRANT`) | `logd_handover`, `logd_death_forward`, `logd_concurrent`, `svcmgr_log_sink_stopped`, `svcmgr_log_sink_stopped_death`, `procmgr_log_sink_stopped`, `logd_reserve`, `logd_restart`, `logd_crash_block`, `logd_sinks`, `entropyd_contribution`, `devmgr_on_demand_bind`, `devmgr_iommu_restart`, `rtc_create_retry`, `svcmgr_boot_death`, `oom_policy`, `oomd_stop_in_restart`, `memmgr_swap_commit`, `memmgr_commit_lend`, `vfsd_driver_death`, `procmgr_snapshot`, `sessiond_profiles`, `sessiond_operator`, `sessiond_restart`, `timed_rtc_restart`, `devmgr_sleep`, `vfsd_block_layer_death` phases: read logd's slots and history; `logd_restart` phase: `QUERY_ORIGIN` and `QUERY_SLOT_IDENTITY` of its session leader's slot; `logd_gate` phase: logd's request gate must refuse each request on it the gate's table does not admit; `logd_follow` phase: `LOG_SUBSCRIBE` from the interactive pool, the signalled lines read oldest first with and without the severity filter, and `QUERY_STALE` on another epoch; `logd_control` phase: the lines logged while a sink is off, and the slots of a previous boot; `crash_report_badges` phase: the crash-report slots of svctest and of an operator session's leader, and the origin of the latter; `crash_origin` phase: the crash-report and job slots of an operator session's jobs, their origin, and their history; `system_sleep_abort` and `system_sleep` phases: the same history, for what the RTC driver, acpid and the IOMMU driver logged |
| `caps[7]` | `devmgr.class.serial` | device-location, drivers request-gate and rx-notify flood phases, and the `serial_transmit` phase: the `serial` class SEND; `devmgr_sleep` phase: the serial driver, kept at its registers until it is withdrawn, and served again; `vfsd_held_disk` phase: the serial driver served again after the hold; `system_sleep_abort` and `system_sleep` phases: the serial driver served again after the sleep asked for |
| `caps[8]` | `devmgr.class.input` | input-ordinal, device-location, and drivers request-gate phases: the `input` class SEND; `devmgr_sleep` phase: the input driver withdrawn and served again; `vfsd_held_disk` phase: the input driver served again after the hold; `system_sleep_abort` and `system_sleep` phases: the input driver, the same |
| `caps[9]` | `devmgr.class.test-dma` | DMA confinement, DMA gate, DMA mapping bound, IOMMU driver restart and no-answer, and MSI delivery, forge, churn, and release phases: the `test-dma` class SEND |
| `caps[10]` | `devmgr.class.test-fault` | on-demand-bind phase: the `test-fault` class SEND |
| `caps[11]` | `devmgr.class.serial-deny` | drivers deny phase: a `serial` class SEND without the driver's rights |
| `caps[12]` | `devmgr.class.input-deny` | drivers deny phase: an `input` class SEND without the driver's rights |
| `caps[13]` | `devmgr.class.framebuffer-deny` | drivers deny phase: a `framebuffer` class SEND without the driver's rights; `logd_sinks` phase: the class it waits on for the killed framebuffer driver's withdrawal and queries for the restarted instance at ordinal 1; drivers request-gate phase: its framebuffer case; `devmgr_sleep` phase: the framebuffer driver, when one runs, withdrawn and served again; `vfsd_held_disk` phase: the same, after the hold; `system_sleep_abort` and `system_sleep` phases: the framebuffer driver, when one runs, the same |
| `caps[14]` | `vfsd.swap`      | `vfsd_gate` phase: `GET_SWAP_PARTITION` refused for a data word it does not take, swapd holding the partition; `vfsd_session_minter` phase: every other client label refused for its right |
| `caps[15]` | `sessiond.operator` (`SEND\|GRANT`) | `sessiond_operator` phase: `OPEN_SESSION`, `REGISTER_INTERFACE`; `sessiond_share` phase: the same labels from many threads and under many nonces; `oom_policy` phase: opens the operator session whose leader runs the large job; `logd_restart` phase: opens the operator session whose leader logs a line to each logd instance; `crash_report_badges` phase: opens the operator session whose leader's crash report it checks; `crash_origin` phase: opens the operator session whose jobs fault, and the job-leader session whose app it interrupts; `vfsd_held_disk` phase: opens a session before the hold and one during it |
| `caps[16]` | `devmgr.class.hwrng` | drivers hwrng read, hwrng restart, and request-gate phases: the `hwrng` class SEND; `devmgr_sleep` phase: the hwrng driver withdrawn and served again, or kept when it is the TPM's; `vfsd_held_disk` phase: the same, after the hold; `system_sleep_abort` and `system_sleep` phases: the hwrng driver, the same |
| `caps[17]` | `devmgr.class.hwrng-deny` | drivers deny phase: an `hwrng` class SEND without the driver's rights |
| `caps[18]` | `memmgr.swap` (`SEND\|GRANT`) | `memmgr_swap_client`, `memmgr_swap_raw` and `swapd` phases: memmgr's swap labels, as a second swap client beside swapd, registering nothing, over a RAM slot store |
| `caps[19]` | `devmgr.class.rtc` | `rtc_create_retry` phase: the `rtc` class SEND, on which it waits for devmgr to serve the RTC driver its create retry started; drivers request-gate phase: its RTC case; `devmgr_sleep` phase: the RTC driver from before the phase still serves; `system_sleep_abort` and `system_sleep` phases: the time of day before and after, and the RTC driver from before still serves |
| `caps[20]` | `svcmgr.grant` | `svcmgr_gate` phase: svcmgr's gate refuses `QUERY_ENDPOINT` of a wrong shape through it; svcmgr stray-cap phase: the `SEND\|GRANT` on svcmgr's service endpoint, under the published `svcmgr` SEND's badge, on which it sends requests that carry caps; `svcmgr_worker_fault_restart` phase: the call it lets expire, whose cap shows that svcmgr never received it |
| `caps[21]` | `crashd.core` (`SEND\|GRANT`) | `crashd_gate` phase: crashd's gate refuses `LIVE_CORE` of a wrong shape through it, caps deleted; `crashd_live_core` phase: `LIVE_CORE` of `crashme live`, `crashme live-no-core` and `crashme live-declare`; zero in a boot that stages no crashd |
| `caps[22]` | `logd.flush`      | `logd_flush` phase: checks logd's flush barrier; `logd_gate` phase: the refusals of logd's request gate on it; `logd_sinks` phase: waits on it before its framebuffer cases, before its serial case and after it; `logd_flood` phase: its probe waits on it for room in its hold window, beside `SINK_LIST` on `caps[24]`; `logd_restart` and `logd_crash_block` phases: wait on it until serial holds the log before their kill of logd, and the second finds logd's serial writer thread by the flush it holds back; svcmgr seed-only check |
| `caps[23]` | `logd.follow` (`SEND\|GRANT`) | `logd_follow` phase: `LOG_FOLLOW_AUTHORITY`-badged cap on the master log endpoint; fills the external sinks' subscription pool beside the subscription logdisk holds, requires one more refused `QUERY_FULL`, and a subscription accepted once logd has ended one whose token was deleted; svcmgr seed-only check |
| `caps[24]` | `logd.control` (`SEND`) | `logd_control` phase: `SINK_LIST` and `SINK_SET`, which sets the framebuffer sink's level and back and turns it off and on again; `logd_gate` phase: the refusals of logd's request gate on it; `logd_flood` phase: `SINK_LIST`, to read whether the `hold` sinks are served; `logd_sinks` and `logd_flush` phases: `SINK_LIST`, to log the burst before each flush of their running case only while the `hold` sinks are served; `logd_restart` and `logd_crash_block` phases: `SINK_LIST`, for the same wait as the `logd_sinks` phase's; svcmgr seed-only check |
| `caps[25]` | `devmgr.class.block` | `blk_regions` phase: the `block` class SEND, on which `QUERY_DEVICE` answers with the first live device's `MOUNT_AUTHORITY`-badged whole-disk cap, to register a scratch partition in the GPT gap; `devmgr_sleep` phase: the disk held, asked during the hold, and served again; `system_sleep_abort` and `system_sleep` phases: the block driver from before still serves |
| `caps[26]` | `vfsd.sessions.test` | `vfsd_gate` phase: a request with a capability too many refused, the capability deleted; `vfsd_session_minter` phase: every client label of vfsd's service endpoint through it refused for its kind; `vfsd_session_open_end`, `vfsd_session_roots`, `vfsd_session_receive_revoked`, `vfsd_session_silent_driver`, `vfsd_session_bounds`, `vfsd_session_reset`, `vfsd_owners_watch`, `vfsd_relay_caps`, `vfsd_held_disk` and `fs_client_bounds` phases: the session-minter labels; svcmgr seed-only check |
| `caps[27]` | `logd.sessions.test` (identity 1) | `logd_session_minter` phase: logd's request gate refuses every label through it but the minter's own; `logd_dead_senders` phase: it opens the session whose senders' slots a resync evicts; `logd_sessions` phase: its session-minter labels open, end and reset a test session; `logd_session_receive_revoked` phase: it opens three sessions, one of whose receive sides svctest revokes; `logd_readers` phase: it opens the sessions whose readers it checks; `crash_report_badges` phase: it opens the two sessions on whose endpoint it derives a crash report's SEND; svcmgr seed-only check |
| `caps[28]` | `acpid.power.test` (`SEND\|GRANT`) | `acpid_gate` phase: acpid's gate refuses requests of a wrong shape through it, caps deleted; `swap_sleep` phase: acpid asked while the disk is held; svcmgr seed-only check |
| `caps[29]` | `swapd.restore` (`SEND\|GRANT`) | `swapd` phase: the refusals of swapd's request gate, which admits nothing on its badge; svcmgr seed-only check |
| `caps[30]` | `pwrmgr.shutdown.test` (`SEND\|GRANT`) | `pwrmgr_gate` phase: pwrmgr's gate refuses requests of a wrong shape through it, caps deleted; svcmgr seed-only check |
| `caps[31]` | `timed.test` (`SEND\|GRANT`) | `timed_gate` phase: timed's gate refuses requests of a wrong shape through it, caps deleted; svcmgr seed-only check |
| `caps[32]` | `stopsrc.ctl.test` (`SEND\|GRANT`) | `stopsrc_gate` phase: the fixture's gate refuses requests of a wrong shape and the stop labels through it, caps deleted; zero in a boot that does not stage `stopsrc` |
| `caps[33]` | `sessiond.shutdown` | `sessiond_operator` phase: the gate of sessiond's shutdown endpoint refuses the labels it does not serve and requests of a wrong shape; `sessiond_shutdown` phase: `END_SESSIONS` and `RESUME_SESSIONS` while every service thread of sessiond is held |
| `caps[34]` | `devmgr.sleep` | `devmgr_sleep` phase: the steps of a system sleep's device phase, to its last step before the sleep and back; `vfsd_held_disk` phase: the same steps around a hold of 65 s; `swap_sleep` phase: the steps to the last before the sleep, and the steps after the wake; svcmgr seed-only check |
| `caps[35]` | `devmgr.phase` | `vfsd_held_disk` phase: `QUERY_DEVICE_PHASE` before, in and after the hold; devmgr class-deny phase: every other label of the registry refused on it; `system_sleep` phase: when the device phase opens; svcmgr seed-only check |
| `caps[36]` | `pwrmgr.suspend` | `system_sleep_abort` phase: `SUSPEND` of 1 s, refused once the alarm has passed; `system_sleep` phase: `SUSPEND`, refused without a wake source and then a sleep of 20 s; `pwrmgr_gate` phase: pwrmgr's gate refuses `SHUTDOWN` and `REBOOT` on it, and a `SUSPEND` of a wrong shape; svcmgr seed-only check |
| `caps[37]` | (`debug_authority`) | `crash_endpoint` phase; each phase that fills the pool, and `fair_load`: finds the processes without a name, the boot servers' leaders among them, and attaches to each; `svcmgr_log_sink_stopped`, `svcmgr_log_sink_stopped_death`, `procmgr_log_sink_stopped`, `stopsrc_log_sink_stopped`, `logd_reserve` and `logd_restart` phases: find and attach to logd, which the first four stop and start, and the `logd_reserve` phase to the `fatfs:/` and `fatfs:/data/owners` drivers; `logd_restart` phase: finds, attaches to, stops, and starts the serial driver; `logd_crash_block` phase: finds and attaches to logd, suspends its serial writer thread, and binds its main thread's exception class; `logd_flush` phase: finds, attaches to, stops, and starts the serial driver; `logd_sinks` phase: finds, attaches to, stops, and kills the sink drivers, and finds, attaches to, and stops the restarted framebuffer driver; `serial_transmit` phase: finds and attaches to the serial driver, and stops and starts its transmitter thread; drivers hwrng restart phase: kills the virtio-rng driver; `devmgr_sleep` phase: finds the drivers that run, to know which it withdrew; `vfsd_held_disk` phase: finds the `fatfs:/data/owners` driver and the `service-modes` fixtures; `entropyd_contribution` phase: finds and kills entropyd, and finds its next instance; `blk_regions` phase: finds and attaches to each virtio-blk driver, and suspends and releases its main thread, and to devmgr, and suspends and releases its threads; `rtc_create_retry` phase: finds devmgr and the RTC driver, attaches to devmgr, stops and starts its main thread, and kills the RTC driver; `timed_rtc_restart` phase: finds and kills the RTC driver and timed; `logdisk` phase: finds and kills logdisk; `vfsd_driver_death` phase: finds and kills the `/data/owners` fatfs driver, `RESTART_BURST` plus one times, the first time by pointing two of its threads at exit syscalls; `vfsd_session_driver_restart` phase: finds and kills that driver, and finds vfsd, attaches to it, and stops and starts its two threads that create a filesystem driver; `vfsd_block_layer_death` phase: finds and kills blockd, and finds vfsd, attaches to it, and stops and starts the same two threads; `vfsd_session_receive_revoked` phase: finds vfsd, attaches to it, and reads what each of its threads waits in; `vfsd_session_silent_driver` phase: finds the `fatfs:/esp` driver, attaches to it, and suspends its threads; `vfsd_relay_caps` phase: the same, and runs syscalls on that driver's main thread, and finds vfsd, attaches to it, and suspends its reaper; `memmgr_swap` phase: finds the fixture child and attaches to it and to logd, reads their memory, and sends `MAKE_RESIDENT` for every process; `memmgr_node_reclaim` phase: sends `MAKE_RESIDENT` for every process; `memmgr_swap_client` phase: the same for its fixture child, and every other process's ranges; `memmgr_swap_raw` phase: the same, and `MAKE_RESIDENT` of one chunk of its fixture child, and `QUERY_RESIDENCY` of its main region, and for its badge once it has exited; `memmgr_superpage` phase: finds its fixture child, attaches to it and reads its memory, and sends `MAKE_RESIDENT` for every process; `swapd` phase: the same, and attaches to, stops, and reads the stacks of swapd, devmgr, virtio-blk, and the IOMMU driver, and kills swapd; `swap_sleep` phase: lists the processes at its start and end, attaches to each a wake runs through, stops and starts oomd, asks procmgr while the disk is held, and sends `MAKE_RESIDENT` for every process; `devmgr_iommu_restart` phase: finds and kills the IOMMU driver; `devmgr_iommu_no_answer` phase: finds and attaches to it, and suspends its threads; `svcmgr_stop_service` phase: `LIST_PROCESSES` for `stopsrc`'s job; `memmgr_memory_object_text` phase: finds its child and svctest itself, and sends `MAKE_PRIVATE` for each; `procmgr_image_sharing` phase: finds its children, and sends `MAKE_RESIDENT` and `MAKE_PRIVATE` for them; `procmgr_snapshot` phase: finds its children and sends `SNAPSHOT` for them, and for the first one's badge once it has exited; `memmgr_swap` and `swapd` phases: send `SNAPSHOT` for the fixture child; `procmgr_capture_bound` phase: finds its child and sends `SNAPSHOT` for it; `procmgr_lent_threads` phase: finds its child and attaches to it; `memmgr_numa_refill` phase: finds its fixture child and sends `QUERY_RESIDENCY` of its regions by node; `sessiond_operator` phase: finds the leaders of a private and an operator session and their jobs, attaches to each and writes a page of its text; `crash_report_badges` phase: finds svctest itself and an operator session's leader, and sends `CRASH_REPORTER` for each and for a badge no process carries; svctest declares itself undebuggable at startup; `system_sleep_abort` phase: finds and attaches to acpid, and suspends its threads; both it and `system_sleep`: find the drivers that run, to know which devmgr withdrew; `system_sleep` phase: the fixture child and oomd, as `swap_sleep` |
| `caps[38]` | (`stop_authority`) | `svcmgr_gate` phase: the gate of svcmgr's stop endpoint refuses the client labels, which it does not serve, and the stop labels of a wrong shape; `svcmgr_log_sink_stopped` phase: svcmgr's refusals of `STOP_CANDIDATE` with logd stopped; `svcmgr_log_sink_stopped_death` phase: `STOP_CANDIDATE` and `LIST_CANDIDATES` of crasher-worker with logd stopped; `stopsrc_log_sink_stopped` phase: `LIST_STOP_SOURCES` for stopsrc's stop SEND; `svcmgr_stop_service` phase: svcmgr's `STOP_CANDIDATE`, `LIST_CANDIDATES` and `LIST_STOP_SOURCES`; `sessiond_operator` phase, `sessiond_shutdown` phase, each phase that fills the pool and `fair_load`: `LIST_STOP_SOURCES` for sessiond's stop SEND; `oom_policy`, `logd_reserve` and `rtc_create_retry` phases, no-stop case: `LIST_CANDIDATES` and `STOP_CANDIDATE` of memhog |
| `caps[39]` | (`pmu_authority`) | `pmu_authority` phase: checks the copy carries `Configure` alone, refuses an event set a reading cannot hold, and, pinned, counts a loop's instructions and core cycles through `bench::EventCounters` where the CPU has counters (riscv64 under QEMU), or requires the open refused `NotSupported` where it has none (x86-64 under QEMU) |

No shipped service definition seeds `devmgr.class.block`, which hands its holder every block
device's whole-disk cap; svctest's test recipe alone does, for the `blk_regions` phase.

The svcmgr seed-only phase also reads every seed-only slot and fails when any is zero, as evidence
that its name is published, the eleven `devmgr.class.*` names, `logd.follow`, `logd.control` and
`logd.flush` among them. It fails too when a staged recipe provides a seed-only name that is not
among those it checks. `caps[2]` carries `REGISTRY_QUERY_AUTHORITY` alone, so it drives the devmgr
deny phases, which require devmgr's request gate to refuse the class labels and `MINT_CLASS_SEND` on
`caps[2]` and `caps[3]`, neither of whose badges is of the class kind or carries `CLASS_AUTHORITY`,
and `QUERY_SHUTDOWN_DEVICE` and `BIND_DRIVERS` on `caps[2]`. `caps[35]` carries `PHASE_QUERY` alone,
and the gate must refuse every label but `QUERY_DEVICE_PHASE` on it. `caps[3]` carries
`REGISTRY_QUERY_AUTHORITY | BIND_AUTHORITY` as a `SEND|GRANT`, since `BIND_DRIVERS` moves a cap to
devmgr; it is the one devmgr seed that arrives with GRANT, and the on-demand-bind phase sends
`BIND_DRIVERS` on it. `caps[7]` and `caps[8]` are the `serial` and `input` class SENDs. The
input-ordinal phase waits on a `WATCH_CLASS` watch, for as long as the system makes progress
([Waits on the system](#waits-on-the-system)), until devmgr serves
an input driver, then requires a cap from `QUERY_DEVICE` on `caps[8]` at instance ordinal 0 and
`NO_DEVICE` past the one keyboard of every boot's device set. The device-location phase waits, the
same way, until devmgr serves an input and a serial driver, then requires `QUERY_DEVICE_LOCATION` on
`caps[8]` to locate instance ordinal 0, a PCI function, and to answer `NO_DEVICE` at ordinal 1, and
on `caps[7]` to answer `NO_LOCATION` at ordinal 0, the serial driver's UART being a platform device.
The drivers request-gate phase takes granted SENDs on the serial, input, virtio-rng and RTC drivers'
endpoints through `caps[7]`, `caps[8]`, `caps[16]` and `caps[19]` (`QUERY_DEVICE`), and requires
each driver's gate to refuse, as `GateCheck` (`ipc_util/gate.rs`) checks it, a label the driver does
not serve, a real fault message, and a word or a cap more or fewer than each of its labels admits,
the caps deleted. It checks the serial driver's receive side the same way, through a SEND
`SERIAL_OPEN_RECEIVE` gives it, and that each of the driver's two endpoints refuses the other's
labels. A `SERIAL_WRITE_BYTES` admits every word a message carries, so for it the phase checks that
the driver answers `BAD_LENGTH` to one whose words do not carry its length. The framebuffer driver
is reached through a SEND from `caps[13]`, which has no right, so its gate shows the phase its
unknown-label and fault refusals alone; on a headless boot, with no framebuffer driver, that case
logs `framebuffer case skipped`. The drivers rx-notify flood phase opens the serial driver's receive
side 512 times, giving each SEND back, and sends 512 `SERIAL_REGISTER_RX_NOTIFY` calls there in each
of two cases: a stray SEND, which the driver refuses as not a notification it may signal, deleting
it and keeping the one registered before, and a fresh notification, which each call stores in place
of the one kept before, which it deletes; the UART line stays bound to the driver's transmitter. It
requires each call's reply and each cap to leave svctest's `CSpace`. A driver that keeps a cap it
should delete exhausts its `CSpace` within one case and exits on its failing receive; logd's writes
stall on it, and the boot ends as a `HANG`. The svctest staging drops the terminal's recipe, so no
terminal reads the UART or the input driver beside these phases. `caps[11]` to `caps[13]` are the
`serial-deny`, `input-deny`, and `framebuffer-deny` class SENDs, and `caps[17]` the `hwrng-deny`
class SEND, each published from a class file of `/system/config/devmgr/tests/` that names its class
with `class =` and carries `grants = client`, the client kind with no right; a `QUERY_DEVICE` on one
hands the drivers deny phase a SEND on the serial, input, framebuffer, or hwrng driver's endpoint
badged with none of the driver's rights. That phase requires the driver's gate to refuse, for its
missing right, each of the serial driver's labels, `INPUT_READ_EVENTS` (at once, without blocking
for a key), `READ` on the `hwrng-deny` SEND, and `FB_WRITE_BYTES` and `FB_SET_ATTRS` when a
framebuffer driver runs; on a headless boot (CI's debug svctest cells) devmgr runs none and the
framebuffer case logs a skip, which fails CI's release svctest cells and the framebuffer device cell
([docs/testing.md](../../docs/testing.md#coverage-tiers) § Coverage tiers), both of which boot a
framebuffer. The `logd_sinks` phase's framebuffer cases log the same skip on such a boot
([`logd_sinks.rs`](src/phases/logd_sinks.rs) states its cases). The drivers hwrng read phase waits
the same way for a granted SEND from `caps[16]`, then requires two `READ` calls of
`MAX_READ_BYTES` (504) each to answer `SUCCESS` with at least 16 and at most 504 bytes, the two
answers to differ, and `READ(0)` to answer zero bytes; a `NOT_READY` reply, which the driver gives
when its device fills nothing within its wait, is asked again for up to 10 s (`HWRNG_READY_BOUND`).
The drivers hwrng restart phase kills the virtio-rng driver through `caps[37]`, requires its ordinal
on `caps[16]` to answer `WITHDRAWN` and the class's next ordinal to answer with a new instance, and
requires a `READ` through that instance to answer with bytes. The `rtc_create_retry` phase runs just
before `timed_rtc_restart`; it skips when the staged fixture set does not declare memhog, or, when
oomd stops memhog, does not declare [stopsrc](../fixtures/service-modes/README.md#stopsrc), and logs
the skip line ([docs/testing.md § Gating](../../docs/testing.md#gating)). It stops devmgr's main
thread, which runs every driver restart, through `caps[37]`, kills the RTC driver and waits until
logd has evicted its slot for the death, which procmgr posts once memmgr has reclaimed the driver,
then has [memhog](../fixtures/service-modes/README.md#memhog) fill the pool down to the growth floor
and, once the level reads `CRITICAL`, starts devmgr's main thread again, so devmgr's restart of the
driver makes its create while no page is left to a driver outside the system reserve, and procmgr
refuses it. Nothing bounds how long devmgr's reads before that create take, so the window lasts
until the restart has settled: with oomd's stop mode the phase sets stopsrc's gate before the fill,
which holds every act of oomd's off memhog, and in the window queries `caps[19]` back to back until
the dead driver's ordinal answers `WITHDRAWN`, which makes it likely, not certain, that a query
naming the dead driver is in flight when devmgr withdraws it, and fails on such a reply that arrives
as `IPC_REPLY_TRANSFER_FAILED` (devmgr sends it before the withdrawal revokes its cap,
[services/devmgr/docs/responsibilities.md](../devmgr/docs/responsibilities.md)); its closing line
counts the answers that named the dead driver, which shows whether such a query was made, so the
phase alone does not reliably catch a reply sent outside devmgr's registry hold. It then queries the
next ordinal, which devmgr answers once the restart's job is done: `NO_DEVICE` when the create was
refused, and a driver served there fails the phase. The phase then withdraws the gate, and oomd's
next act stops memhog, or svctest stops it through `caps[38]` when no oomd stops it. It requires
devmgr's line for the refusal and its first retry in logd's history through `caps[6]`, stamped after
the kill; once the window has ended, devmgr serving the retried driver at the `rtc` class's next
ordinal on `caps[19]`, before the next phase kills it, since devmgr restarts no driver
that dies before its batch settles and serves it, and that driver a new process; and devmgr's line
for a retry of its create ([devmgr
responsibilities](../devmgr/docs/responsibilities.md#create-retry)). The `timed_rtc_answer` phase
uses no seed: it starts three instances of timed's binary of its own, one after another, serves each
its bootstrap round, a service endpoint and an `rtc` class SEND of the phase's, and answers its
`QUERY_DEVICE` with a SEND on an endpoint the phase serves as the RTC driver. One driver answers
timed's `RTC_GET_EPOCH_TIME` with a capability beside the time, which timed must take as no answer;
one with the time alone at each read, which timed must serve; and one holds the read for 6 s, as a
kept driver does through a device phase, and answers each read after it at once: timed must read the
clock again and serve its time. The `timed_rtc_silent_start` phase starts a fourth in the same way,
whose driver never receives the read, and the `timed_rtc_silent` phase asks it for the time: timed
must answer `GET_WALL_TIME` `WALL_CLOCK_UNAVAILABLE`, once its wait for the clock (60 s) has passed.
The `vfsd_held_disk` phase, which holds the disks for 65 s, runs between the two, so that wait adds
nothing to the boot. The `timed_rtc_restart` phase kills the RTC driver (`cmos-rtc` on x86-64,
`goldfish-rtc` on riscv64) through `caps[37]` and waits for devmgr's restart of it, then kills timed
(its recipe's `argv = timed` names it), and requires `SystemTime::now()` to give a time between 2024
and 2100 again: the restarted timed resolves the RTC past the withdrawn ordinal
([services/timed/README.md](../timed/README.md)). Both waits are bounded as [Waits on the
system](#waits-on-the-system) says.

The `logd_handover` phase ([`logd_handover.rs`](src/phases/logd_handover.rs)) runs first of the
phases after the fixture check, while logd's history still holds the boot's start, and skips when
the staged fixture set does not declare [initflood](../fixtures/service-modes/README.md#initflood),
which floods init-logd until logd answers. Through `caps[6]` it requires the fixture's line, with
a line of control characters taken and no more of them than init-logd's console budget lets one
sender write by the time init-logd had taken the flood's last message (`console::most_taken_in`), so
the flood ran until init-logd stopped serving and init-logd held it to that budget, and logd's
`handover complete` line with at least 32 history entries (`ENTRIES_MIN`). logd pulls each entry in
a call of its own, so a handover whose calls waited behind the flood ends with fewer ([logd handover
protocol](../logd/docs/handover-protocol.md#waiting-for-real-logd)).

The `logd_sinks` phase's framebuffer-restarted case waits until devmgr serves the framebuffer
class's ordinal 1 through `caps[13]`, finds, attaches to, and stops the instance devmgr restarted
through `caps[37]`, sends as many lines at critical as the stopped case, each answered within half
logd's stall bound, starts the instance, and requires through `caps[6]` a notice of the
framebuffer's drops that logd's history did not hold before the stop: a new one, or one logd updated
in place with a new count.

The `logd_follow`, `logd_gate` and `logd_control` phases
([`logd_follow.rs`](src/phases/logd_follow.rs) states their cases) run right after `logd_sinks`'s
phases. `logd_follow` subscribes through `caps[6]`, reads the signalled lines oldest first with and
without the severity filter, requires `QUERY_STALE` on another epoch, fills the `caps[23]` pool and
requires one more subscription refused `QUERY_FULL` and one accepted once logd has ended a
subscription whose token was deleted; it also requires a subscription whose signal lacks the notify
right refused `QUERY_INVALID` with logd keeping no copy. `logd_gate` requires logd's request gate to
refuse, on `caps[6]`, `caps[22]` and `caps[24]`, a label it has no row for, another badge kind's
label, a label whose right the badge lacks, and a data word or a capability too many or too few, and
to keep no capability of a refused request. `logd_control` lists the sinks through `caps[24]`, and
sets the framebuffer sink's level and back, and turns it `off` and on again, which must start its
cursor past a line logged while it was off.

The `logdisk` phase ([`logdisk.rs`](src/phases/logdisk.rs) states its cases) runs right after
`logd_follow`, whose pool count holds logdisk's subscription. It sends 320 numbered lines at debug,
past svctest's own level, a batch at a time, each batch awaited in `/data/machine/log`, and requires
them in the files in the order logged, any one missing after a drop line; the files' numbers
consecutive and at most 64; each file within its 32 KiB bound and, but for the newest, a run of
whole lines left only for a line past the bound, or at a failed write, which the drop line opening
the next file counts; each file the running logdisk wrote opening with its layout line,
`# logdisk layout 2`, which the other checks read past; and the first and the last line in different
files. It then kills logdisk through `caps[37]` and requires svcmgr's restart of it, whose start
line, written to the files alone and never through logd, opens the first file past the killed one's
start file that opens with one after its layout line, the file before it, the killed one's last,
unchanged unless the count kept deleted it, and a line sent after the restart in the files.

The `logd_flush` phase ([`logd_sinks.rs`](src/phases/logd_sinks.rs) states its cases) checks logd's
flush barrier through `caps[22]`: a flush is answered `FLUSHED` with the serial driver running,
after a burst of lines logged only while `SINK_LIST` on `caps[24]` reports every `hold` sink served,
since a sink that a stop of its driver stalled paces no burst. With the serial driver stopped
through `caps[37]`, a flush is answered `FLUSH_PENDING` before the stall bound has passed and
`FLUSHED` within twice it. After each serial stop, this phase's and `logd_sinks`'s, the phase that
stopped the driver waits on the barrier with the driver running before it judges the case: the stop
leaves the serial sink stalled, and a power-off does not wait on a stalled sink, so a failure's
marker would not reach serial.

`caps[4]` and `caps[5]` are SENDs on vfsd's service endpoint, badged `MOUNT_AUTHORITY` and the
no-authority `DENY_BADGE` (services/vfsd/docs/vfs-ipc-interface.md § Endpoint). The vfsd phases
require the request gate to refuse a label it does not serve, a `MOUNT` of too few data words, a
session-minter label on a client badge, a capability too many on `caps[26]`, and each client label
on a badge without its right (`vfsd_gate`); a `TABLE_FULL` reply on `caps[4]` to `MOUNT` of the root
role at `/` and of the data role at `/esp`, both already mounted, in each of six rounds (vfsd checks
the mount point before it registers a partition or spawns a driver, so a rejection that started a
spawn first would change a later reply); a `NOT_FOUND` reply to a `MOUNT` whose path length exceeds
the path bytes it carries; and that the mounted filesystems still answer afterwards. The vfsd
unmount phases require the gate's refusal of `UNMOUNT` on `caps[5]`, forced or not, and
`UNAUTHORIZED` on `caps[4]` of `/`; `NO_MOUNT` for a path with no mount; `NOT_FOUND` for a short
path; then, on `caps[4]`, `BUSY` with svctest's open files counted, a forced unmount of
`/data/owners`, and the mounts and unmounts of the data partition below;
services/vfsd/docs/vfs-ipc-interface.md § Label 11 owns the wire shape. Once the forced unmount, and
the teardown after the fs-driver death phase's spent restart budget, have removed the mount at
`/data/owners`, sessiond must answer an `OPEN_SESSION` of the `operator` profile, which uses owner
storage, with a session of the services layer's recovery console, `scratch` (`recovery.remote`), its
reply carrying `OPENED_RECOVERY`, whose leader echoes and writes and reads back a file of its
in-memory `/files`, and so must a second open beside it and an open of `needs-server`, whose
required server uses owner storage too; every other open of a named profile must reply
`OPENED_ASKED`; a session of the operator profile opened before the forced unmount must be hung up,
its relay giving an end its leader's `exit` did not; and once the data partition is mounted there
again it must open one, whose leader echoes ([sessiond](../sessiond/README.md)). `caps[14]` is a
SEND on the same endpoint badged `SWAP_AUTHORITY`; the `vfsd_gate` phase requires the gate to refuse
`GET_SWAP_PARTITION` on `caps[4]` and `caps[5]` for the right, and on `caps[14]` for a data word it
does not take; no hand-out is made, since a hand-out would revoke the partition cap swapd holds. The
`vfsd.mount` and `vfsd.deny` seeds ride in a second bootstrap round, so every svctest boot receives
a seed list longer than one round, and the svcmgr second-seed-round phase fails the run when either
arrives empty. The `vfsd_session_minter` and `logd_session_minter` phases, registered right after
vfsd's phases ([`session_minters.rs`](src/phases/session_minters.rs)), check the session minters,
`caps[26]` and `caps[27]`, each a SEND of its server's session-minter kind, on which vfsd serves
only its session-minter labels (the `vfsd_sessions` phases) and logd only its (the `logd_sessions`
phase, [`logd_sessions.rs`](src/phases/logd_sessions.rs)). The first requires every client label of
vfsd's service endpoint through `vfsd.sessions.test` to be refused by the request gate for the
badge's kind, and every client label but `GET_SWAP_PARTITION` through `vfsd.swap` for the right it
lacks. The second requires logd's request gate to refuse every label of the master log endpoint but
the minter's own, the stream labels among them, through `logd.sessions.test` for the badge's kind,
and `QUERY_SLOTS` through `logd.query` to list no slot under its badge. The `vfsd_session_bounds`
phase opens one session with a root at each of `MAX_ANCHORS` anchors and requires one more refused,
then opens sessions until vfsd refuses one `TABLE_FULL`, and ends them all. The `fs_client_bounds`
phase ([`fs_client_bounds.rs`](src/phases/fs_client_bounds.rs)) opens a session, takes filesystem
sessions of the root's driver in it until one is refused `TOO_MANY_OPEN`, then lent pages until one
is refused the same on an open that holds fewer than an open may, and requires an inline read still
served and a page given back to make room for one. With that client at both bounds it requires a
second session's filesystem session, open and lent-page read, and an open and a read through std on
the service endpoint, to succeed, and every page charged to the first's node to come back once it
ends. The bounds grow with the guest's RAM, and the phase reaches them at any size. The
`logd_dead_senders` phase sends a line on each of up to 256 process badges no process has, through a
session's endpoint, and requires logd to evict one of their slots by a resync. The `logd_sessions`
phase opens a session through `logd.sessions.test` and requires logd to show the lines of a process
and a service of the session under its origin, `QUERY_ORIGIN` to read its class, owner and profile,
ended once the session ends, and the endpoint's table to refuse its labels outside their badge's
kind. It then ends a session in sessiond's order while a thread sends lines on the SEND of one of
the session's processes: once logd has answered seventeen lines, one past its hold window, or
refused one `WINDOW_FULL`, which the thread sends again after its retry hint, it revokes every SEND
derived from the session's parent SEND, then sends `END_SESSION`; past 24 answered lines, fewer than
logd keeps of one sender, the thread waits for the revoke before its next line. The sending thread's
last call must fail within the unserved bound, every line logd answered must be in the history of
the process's badge, and a SEND derived from the session's endpoint after the end must go
unanswered: the endpoint is drained and dead. The `logd_session_receive_revoked` phase revokes the
receive side logd holds for one of two sessions while a call is queued on its endpoint, and requires
logd to end that session, serve the other, and serve one opened after. The `logd_readers` phase
([`logd_readers.rs`](src/phases/logd_readers.rs)) opens three sessions whose read scopes are their
own owner's, their own and the system's, and another session's owner's, and requires each session's
reader to list only the slots and lines its scope shows, `QUERY_ORIGIN` and `QUERY_SLOT_IDENTITY` of
what it hides to answer `QUERY_STALE`, a reader's subscriber to be signalled for a line its scope
shows and not for one it hides, a session's third subscription to be refused `QUERY_FULL`, and its
reader to die with the session's parent SEND. The `crash_report_badges` phase
([`crash_reports.rs`](src/phases/crash_reports.rs)) opens two sessions of different owners through
`logd.sessions.test` and, on the first one's endpoint, derives a process's SEND and its crash
report's (`ipc::log_labels::crash_report_badge`). It requires the crash report's name registration
refused `NAME_REFUSED`, its `CRASH_ORIGIN` to read the session's class and owner and the process's
to be refused by the endpoint's table, and the first session's reader to list the two slots apart,
the crash report's flagged and named `crash-report` and the process's, whose line is shaped as a
crash report's, not flagged; the second session's reader lists neither. Through `caps[37]` it then
asks procmgr's `CRASH_REPORTER` for svctest itself, a system process that declared itself
undebuggable, whose crash report's `CRASH_ORIGIN` must read the system's origin and whose slot is
flagged and of no session, and for the leader of an operator session it opens through `caps[15]`,
whose crash report's `CRASH_ORIGIN` must read the class and owner `QUERY_ORIGIN` reads of its slot's
session, with the operator profile, and whose slot must be evicted by the leader's death once the
session ends. For a child it kills (`crashme live`), the crash report's line must be taken while the
child lives and, once the death has evicted the slot, be refused `CRASH_REPORT_ENDED`, reported not
taken by `std::os::seraph::log::emit_line_on`, and be in no history. `CRASH_REPORTER` on svctest's
own procmgr SEND must be refused by procmgr's request gate, and for a badge no process carries
`INVALID_BADGE`. The `crash_origin` phase ([`crash_origin.rs`](src/phases/crash_origin.rs)), with
crashd's test recipe staged, requires a line it sends on its log `SEND` past a call deadline
(`std::os::seraph::log::emit_line_on`, crashd's call) to be reported not taken and absent from the
history, then opens an operator session through `caps[15]` and requires: a fault of its job
(`crashme vm`) to leave one new slot flagged and named `crash-report`, keyed by the crash-report
badge over the job's identity, under the session's origin (operator profile, class `interactive`),
whose history read through `caps[6]` holds the block from `CRASH-BEGIN` to `CRASH-END`, and one new
core whose name carries the session's owner; a complete block its job writes on its own log cap
(`crashme forge`) to sit only in unflagged slots; faults of svctest's own `crashme vm` children,
processes of the system, until a system core is evicted, then faults of its jobs, under the recipe's
`CORE_DIR_BYTES`, to leave after each dump the listing before it less what `core_file::store::evict`
chooses, until a system core and then a core of the session's owner have been evicted, the system
keeping a core throughout; and crashme in its `oom-hold` mode, created by a job-leader session's
host and ended by `INTERRUPT` with the destroy default, to leave no new core and no new flagged
slot. The svcmgr stray-cap phase sends svcmgr, through `caps[20]`, eight calls of each of four
cases, every call carrying `MSG_CAP_SLOTS_MAX` caps, each refused `REQUEST_REFUSED` for its own
reason: an unknown label, `HANDOVER_COMPLETE` and `PUBLISH_ENDPOINT` for their missing right, and
`QUERY_ENDPOINT` for its cap count. The caps are SENDs on an endpoint of svctest's. The phase
requires each call's reply, with no cap, each cap to leave svctest's `CSpace`, and svctest's own cap
to be the endpoint's only reference afterwards, so svcmgr kept none. `caps[6]` is a `SEND|GRANT` on
the master log endpoint badged `LOG_QUERY_AUTHORITY` ([logd IPC
interface](../logd/docs/ipc-interface.md) § Queries); the `logd_death_forward` phase reads the
retired slots and history of its two dead children, which register one name, through it, requires
their instance numbers to be 1 and 2, and requires logd's request gate to refuse a query on
svctest's own log cap. The `logd_restart` phase kills logd through `caps[37]`: it finds logd by name
(`LIST_PROCESSES`), attaches to it, requires the attach to report logd on the core path
(`ATTACH_FLAG_NO_CORE`), suspends its main thread by an upcall, sets the thread's instruction
pointer to 0, and resumes it, so the thread faults and the fault takes the path any fault of logd
takes, to crashd when the boot stages it, else to procmgr's decliner, and svcmgr restarts logd. It
writes no log line until it finds, through `caps[6]`, svcmgr's `service died: logd` and `service
restarted: logd` lines in the new instance's history, which svcmgr writes once the instance's gate
is open, and fails when the restart stops making progress first ([Waits on the
system](#waits-on-the-system)). It then requires svcmgr's open line of the new instance, `log sink
open: logd`, stamped after the kill: svcmgr logs it once it reads the instance's gate bit, so the
bit reached svcmgr and ended its watch of the instance's gate (Restart Protocol, [§ Log sink start
and emergency print](../svcmgr/docs/restart-protocol.md#log-sink-start-and-emergency-print)); the
`logd_reserve` phase requires it too. It logs how long the restart took, as svctest's first line to
the new instance, whose table holds no name for svctest, and requires that line retained once, in a
live slot named `svctest`: the line carried `SENDER_NAMED`, so the new instance refused it until
svctest's log client registered the name again ([logd IPC interface](../logd/docs/ipc-interface.md)
§ `stream_labels::STREAM_REGISTER_NAME`). A `logd-name-probe-child` then sends the new instance raw
stream messages: it registers an empty name, so its live slot holds none, and requires a line
without `SENDER_NAMED` accepted, a line and a record with it refused `NAME_UNKNOWN`, and, once it
has registered a name, a line with it accepted; the phase requires logd's history of the child to
hold the two accepted lines alone. Before the kill it opens an operator session through `caps[15]`,
and both before the kill and after the name probe the session's leader logs a line (the leader
fixture's `log` command): each must reach the history of the instance then serving, in a slot of a
session origin whose `QUERY_ORIGIN` reads the operator profile, and the slot's `QUERY_SLOT_IDENTITY`
must read, once logd's ask is answered, the leader's app and entry, so a session's lines still
arrive after a restart, under their origin and app. Last, it runs the `logd_death_forward` check
again, against the new instance's fresh table and the death queue it registered.

On an image that stages crashd three phases end a logd that took lines of a crash report, and the
report must be whole in the history the next instance took itself (`ORIGIN_LIVE`), since crashd
sends a report again whole to the next logd once the first has ended ([crashd block
format](../crashd/docs/block-format.md#delivery) § Delivery). In the `logd_reserve` phase it is the
report of logd's own fault while memory is critical; the phase asks for it once the level has
fallen, and never takes the report of the worker it faults after logd for it. In the `logd_restart`
phase it is logd's own report too. The phase stops the serial driver before the kill and lets it run
once procmgr no longer lists the killed logd, so nothing of the report reaches serial from the
instance that took it, and logd's flush answers that the log is written because the sink is stalled;
and a child process named `logd` runs from before the kill until the report is found, so a process
of that name does not pass for the instance that ended. The `logd_crash_block` phase, after it, has
a child fault while logd's serial writer thread is suspended with nothing to write, so logd takes
the head of the child's report, up to its hold window, writes none of it and refuses the rest. Once
the history shows that head, the phase ends logd with no report of crashd's own: it has bound the
exception class of logd's main thread to an endpoint of svctest's, points the thread at an unmapped
address, and declines its fault itself. When that head has not come 2.5 s after the fault, the phase
lets the writer run, waits until logd has the whole report of that child, and begins again with
another. svcmgr allows three restarts of logd within its restart window, and `logd_reserve`,
`logd_restart` and `logd_crash_block` use them. Without crashd on the image `logd_reserve` and
`logd_restart` kill logd alone and `logd_crash_block` logs its skip.

crashd's bounds are times, 5 s after the decline on a logd that serves and 10 s on a report sent
again, logd's restart included ([crashd operation](../crashd/docs/operation.md#bounds) § Bounds), so
on a slow host it may give a report up. Each phase then logs that the report is not checked, with
the time, and goes on, in these cases alone: the next instance first answered later than 5 s after
the fault and holds crashd's line that the report is cut, stamped 10 s or more after the fault; it
first answered later than 10 s after the fault; or, in `logd_crash_block`, logd was dead only 5 s or
more after the child's fault; or, in `logd_reserve` and `logd_restart`, procmgr listed the killed
logd for 0.5 s or more after its main thread ended and the log holds no cut line: crashd waits 1 s
for that teardown, after which a logd that still answers may tell it that the report is written. The
last three are taken only once crashd can send no line any more, 13 s after the fault, and only when
the next instance holds no line of the report, since a line there shows that crashd did send it
again. A report found whole until then is the check made. In `logd_crash_block` there is one case
more: a child's head came too late, and crashd cut its report, with the line stamped 5 s or more
after the fault; the phase then ends there, without ending logd. Any other missing report fails the
phase.

The line names the report's id, or says that it is unknown (`crash_report::UNCHECKED_TAG`). `cargo
xtask run --crash-reports` reads it, accepts that report without its last lines, which it lacks when
crashd gave it up partway, and names it in the run's report
([docs/testing.md](../../docs/testing.md#crash-reports) § Crash reports).

Every logd query svctest makes through `caps[6]`, and every stream send of the
`logd-name-probe-child` and `logd-reclaim-child`, is bounded by `LOGD_CALL_BOUND` (5 s): a query
not answered within it fails, and a child whose send is not answered within it exits with a code of
its own, which the phase names. The `logd_reserve` and `logd_restart` phases' waits for the new
instance take a failed read as a logd not yet serving and read again until the wait's bound
([Waits on the system](#waits-on-the-system)), then fail naming whether `LIST_PROCESSES` lists a
next instance, and the last failed read, so svctest reaches its failure line and its shutdown
request whatever logd does. The `logd_call_bound` phase, before both, requires an unanswered query
to fail within the bound: it queries an endpoint svctest holds the receive side of and never
receives on.

The `logd_reserve` phase, just before it, skips when the staged fixture set does not declare
`memhog`, or, when oomd stops memhog, does not declare
[stopsrc](../fixtures/service-modes/README.md#stopsrc), and logs the skip line. It requires logd's
budget node to be a system-reserve node, as logd's recipe's `reserve = yes` makes it ([`.svc`
Service Definitions](../svcmgr/docs/service-definitions.md) § `reserve`): the attach to the running
instance and the attach to the next must each report `ATTACH_FLAG_RESERVE`. Between them it kills
logd in the same way while [memhog](../fixtures/service-modes/README.md#memhog) holds memory at the
system reserve, and requires the next instance to run and serve before the level falls. Outside the
reserve the create of the next instance and every first touch of its heap and stacks are refused
while memhog holds the pool, except from the frames the kill frees until memhog's next tick takes
them back, so the attach flags, not the timing, are what fail for a logd outside the reserve. It
attaches to logd before the fill and, when oomd stops memhog, sets stopsrc's gate, which holds every
act of oomd's off memhog; has memhog fill the pool; faults logd's main thread once the level reads
`CRITICAL` and the cold walks of check 5 and the creates of checks 1, 2 and 4 below are done; and
waits, still in the window, until the new instance's history holds svcmgr's `service died: logd` and
`service restarted: logd` lines stamped after the kill, which svcmgr writes once it reads the
instance's gate bit, so the instance serves. That wait looks every 10 ms, allocates nothing, and
sets the restart no time, so a slow host does not fail it. It ends without the instance serving when
the restart was not made: svcmgr restarts logd on its main thread as soon as it reads the death, so
once `LIST_PROCESSES` no longer names the killed instance, a svcmgr that answers 20 queries over at
least 2 s while no next instance is listed has put the restart in the log sink's memory wait, which
a failed create of the next instance enters. That wait counts its retries (one a second) at
`CRITICAL` too and leaves logd down after 10 ([Restart Protocol](../svcmgr/docs/restart-protocol.md)
§ Decision tree), so most are left for a restart once the level has fallen. It also ends when
`LIST_PROCESSES` no longer names a next instance that has not served, and 300 s after the kill
whatever they show. Only then does the window end: the phase withdraws the gate and oomd's next act
stops memhog, or svctest stops it through `caps[38]` when no oomd stops it. The phase, not the
timing, thus orders the restart before the stop. oomd's own stop, its grace after the level reads
`CRITICAL`, would race logd's death, which reaches svcmgr only once crashd, which every svctest set
but `crash-endpoint` stages, has reported the fault, within its `FAULT_BOUND` (2 s): a stop svcmgr
served first would let the level fall before the restart. svcmgr's stop thread lists stopsrc to oomd
whatever its main thread does, and stopsrc answers oomd while no logd receives
(`stopsrc_log_sink_stopped`), so no restart, however slow, has oomd miss the gate. A wait that ends
without the instance serving ends the window too, and the phase fails once the level has fallen. The
phase checks the order inside the window: as soon as `LIST_PROCESSES` names the next instance, the
memhog instance that filled the pool must still answer `PROBE` that it holds pages. svcmgr stops
memhog by procmgr's destroy of it, which ends it, so the answer shows that the restart came before
the destroy, whoever asked for the stop. It then requires, through `caps[6]`, svcmgr's `stop memhog`
line in the new instance's history stamped after the kill, and memhog's next instance to answer
`PROBE` with a new nonce and no pages. The line shows no order: svcmgr's log sender keeps a line it
logged while no logd received and sends it to the new instance, stamped late by its wait ([svcmgr §
Log sender](../svcmgr/README.md#log-sender)). The phase's report dates the restart by the instance's
creation: the stamp of svcmgr's `log sink open: logd` line less its gate time. It prints the time
from the kill to that creation (`took=`), and nothing limits that time. A create of the next
instance that fails in any way, procmgr's refusal for want of memory or any other failure, moves the
restart into the log sink's memory wait, whose timed retry at `CRITICAL` can restart logd inside the
window, and whose retry once the level has fallen restarts it after a wait that outlasted the window
and the stop. So before the order check the phase fails naming the wait when the new instance holds
svcmgr's `restart of logd waited <n> timed retries, first_failure=<failure> <cause>` line stamped
after the kill: it reports the failure the line names, `out-of-memory` for procmgr's refusal for
want of memory, `not-read` for a create whose binary was not read, `not-released` for one not made
because procmgr had not torn the last logd down in time, and `other` for any other, with the cause
the line carries (the step that failed, how, and its time), and the stamp of the stop line. Before
the kill the window makes check 5's cold walks, which precede every step that frees frames, and then
the creates of checks 1, 2 and 4; after it, only check 3's fault, through a call bounded by the time
left to 300 s after the kill, and the wait above, so nothing unbounded runs between the kill and the
window's end. crashd logs nothing after it declines logd's fault until procmgr has torn the old
instance down, so a block it reports after logd's, that of the worker fault check 3 makes among
them, reaches the new instance whole.

Before the window the phase attaches to the root mount's filesystem driver, `fatfs:/`, which must
report `ATTACH_FLAG_RESERVE`, and to the `/data/owners` mount's, `fatfs:/data/owners`, which must
not: every process a reserve service's restart reads its binary through is a reserve node
([services/memmgr/docs/memory-pool.md](../memmgr/docs/memory-pool.md) § Distribution policy,
**System reserve**). On a tree where vfsd creates the root mount's driver outside the reserve, this
check fails. In the same window the `logd_reserve` phase makes five more checks
(`critical_creates.rs`), the second, third and fourth skipped, each logging the skip line, when the
staged set does not declare their fixture; they share its window because svcmgr restarts memhog at
most three times a window and the boot's other memhog windows spend them. Before the kill, check 1:
svctest's own raw `CREATE_FROM_FILE` of `/system/tests/fixtures/programs/spawn-target`, outside the
reserve, must be refused with `OUT_OF_MEMORY` and no other label, the one label svcmgr's memory wait
for a restart holds; the phase destroys each child it creates, waits for memhog's next tick to take
back what the destroy freed, and tries up to four times. Check 2 runs when the set declares
`reserve-creator`: the fixture, a service in the system reserve, makes a `CREATE_FROM_FILE |
CREATE_RESERVE` of `/system/tests/fixtures/programs/spawn-target` inside the window, which must
succeed. After the kill, check 3 runs when the set declares `crasher-worker`: the phase has the
fixture's worker fault inside the window, through a call that fails the check when the fixture does
not answer it within the time left to 300 s after the kill, and requires the fixture's next instance
to answer, after the window, with a new nonce. Check 3 passes whether or not its restart falls in
the gap the killed instances' freed frames open before memhog's next tick, as for logd above, so it
shows the restart is held and made, not that the refusal was `OUT_OF_MEMORY`, which check 1 shows.
Check 4 runs with check 2: before the window svctest copies `spawn-target` to
`/data/owners/svctest/reserve-staged` and renames the copy to `/data/owners/svctest/reserve-target`,
and inside it the fixture walks to the renamed file and makes a `CREATE_FROM_FILE | CREATE_RESERVE`
of it, which must succeed: a rename makes the destination's node for the endpoint it came in on, the
one the fixture walks on too, so the walk is warm and takes no page of the driver's node table
(svctest cannot write the root volume, and the `/data/owners` driver runs the same code). Check 5,
first in the window, before the kill: svctest walks each of the 192 empty files under
`/system/tests/fixtures/cold-names/`, which the build installs on the root volume of a
services-layer image or a test image and nothing walks before (`svctest_fixtures::COLD_NAMES`); each
walk must succeed or be refused `OutOfResources`, and at least one must be refused, since their
nodes need a page of the root mount's driver's node table, which the driver charges to a sub-node
outside the reserve. After the window the first name refused must walk, so a refused walk leaves no
entry behind. The walks precede every step of the window that frees frames (the kill, the destroys
of checks 1 and 2, the worker's fault): memhog takes back freed frames only at its next tick, and a
walk in that gap would take its page from them whatever its node. The phase's line `logd_reserve:
creates at critical memory, ...` reports `renamed_create`, `cold_walks_refused=<n>/192` and
`cold_walks_ms`, how long the walks delayed the kill.

Every seed is seed-only in svcmgr's registry. The no-authority `pwrmgr.deny` cap, which pwrmgr's
test recipe publishes in the svctest images, is public, so svctest resolves it through
`QUERY_ENDPOINT` on its per-process `service_registry_cap` and spends no seed slot on it; it drives
the `pwrmgr_gate` phase, which requires pwrmgr's request gate to refuse each of pwrmgr's labels
through it for the missing right; through `caps[30]` to refuse an unknown label, `SHUTDOWN` and
`REBOOT` with a word or a cap too many, `SHUTDOWN` without its word, and `SUSPEND`, whose right is
another; and through `caps[36]` to refuse an unknown label, `SHUTDOWN` and `REBOOT` for the missing
right, and `SUSPEND` with a word too many and without its word. The public
`acpid.deny` is resolved the same way and drives the `acpid_gate` phase, which requires acpid's
request gate to refuse each of acpid's labels through it for the missing right, and through
`caps[28]` to refuse an unknown label and requests with a word or a cap too few or too many. The
public `sessiond.deny`, which sessiond's test recipe publishes, is resolved the same way by the
`sessiond_operator` phase. The public `crashd.deny`, which svctest's crashd recipe publishes, is
resolved the same way and drives the `crashd_gate` phase, which requires crashd's request gate to
refuse `LIVE_CORE` through it for the missing right, and through `caps[21]` to refuse an unknown
label and `LIVE_CORE` with a word or a cap too few or too many. The `timed_gate` phase requires
timed's to refuse, through `caps[31]`, an unknown label and `GET_WALL_TIME` with a word or a cap too
many, and through the public `timed` SEND, which svctest badges of the stop kind, `GET_WALL_TIME`
for the badge's kind.

The `svcmgr_gate` phase requires the request gate of svcmgr's service endpoint to refuse, through
the per-process `service_registry_cap`, `HANDOVER_COMPLETE` and `PUBLISH_ENDPOINT` for their missing
right and `STOP_CANDIDATE`, `LIST_CANDIDATES` and `LIST_STOP_SOURCES` as labels it does not serve;
requires the gate of its stop endpoint to refuse, through `caps[38]`, the handover, the publish and
`QUERY_ENDPOINT` as labels it does not serve, and each stop label with a word too few or too many;
requires the service endpoint's to refuse, through `caps[20]`, `QUERY_ENDPOINT` with a word too few
or too many or with a cap; and through each, an unknown label. The `svcmgr_published_send_badged`
phase requires the published `svcmgr` SEND to be badged and the gate to refuse the publish and the
handover through it for their missing right.

The `recv_pool` phase, and `bootstrap_gate` below, check the gate of an endpoint svctest serves with
the shared code a service serves its own with. `recv_pool` requires a `RecvPool` to refuse an
unknown label, a request with a word too few, one with a cap, one for a missing right and one for
the badge's kind. init-logd has exited before svctest starts, so host tests check its two tables
(`shared/ipc/src/init_log.rs`).

The `stopsrc_gate` phase skips when the staged fixture set does not declare `stopsrc`; declared, it
requires the fixture's request gate to refuse, through `caps[32]`, an unknown label, each of the
fixture's own labels with a word or a cap too many, those that carry a word without it, and
`STOP_CANDIDATE` and `LIST_CANDIDATES` for the badge's kind.

The `bootstrap_gate` phase uses no seed: it creates an endpoint, serves two children's bootstrap
rounds on it in turn from a thread of its own (`ipc::bootstrap::serve_round_watched`), and sends as
the children. It requires the rounds' request gate to refuse an unknown label, `REQUEST` with a word
or a cap too many, and `REQUEST` on a badge of the stop kind; each refusal on the awaited child's
badge, and no other, to end the round it reached; and each child's well-formed `REQUEST` to be
served its round, a `REQUEST` of the child not awaited being answered `NO_CHILD` before the first
child's first round, between its rounds, and after its last.

The `svcmgr_worker_fault_restart` phase skips when the staged fixture set does not declare
`crasher-worker`; declared, it fails if `crasher.worker` is never published. It reads the
instance's nonce with `PROBE_INSTANCE`, sends `PROBE_FAULT_WORKER` so a worker thread of the fixture
faults, and requires a different nonce from the instance svcmgr restarts
([crasher](../fixtures/service-modes/README.md#crasher)). Before the fault it sends svcmgr a request
through `svcmgr.grant` that expires unreceived, while two threads at svcmgr's level spin on every
CPU, so a woken svcmgr waits out a whole time slice of one of them, past the call's 1 ms. The
request carries a cap, still svctest's after the expiry, which shows that svcmgr never received it.
svcmgr's next receive so finds nothing queued and must return to the wait set that reports the
death.

The `svcmgr_boot_death` phase skips when the staged fixture set does not declare `crasher-boot`;
declared, it fails if `crasher.boot` is never published. It checks that svcmgr routes the
death of a service that dies before its bootstrap request ([Restart Protocol § Death
detection](../svcmgr/docs/restart-protocol.md#death-detection)). The fixture's instance that finds
the token `/data/machine/state/crasher-boot/die-early` removes it and faults before its request, and
any other serves `PROBE_INSTANCE` and `PROBE_FAULT_WORKER` on `crasher.boot`. The root partition
ships the token, so the first launch dies so: the phase requires an instance's nonce, which only an
instance svcmgr started after routing that death answers, and the token gone. It then writes the
token, sends `PROBE_FAULT_WORKER`, and requires a different nonce and the token gone: the restart
after the worker's fault took the token and died before its request, and a later restart answered. A
death svcmgr missed would leave its bootstrap round open until the round's bound of 12 s, after
which svcmgr restarts the instance as one that hung, so the phase also requires, in logd's history,
svcmgr's `crasher-boot died in bootstrap` line stamped after the fault and no `crasher-boot hung in
bootstrap` line of this boot. It writes the token again at its end, so a later boot of the same
image repeats the first-launch case.

The `svcmgr_one_shot_death` phase, which runs right after it, skips when the staged fixture set does
not declare `crasher-once`; declared, it fails if `crasher.once` is never published. It
reads the instance's nonce with `PROBE_INSTANCE`, checks that the fixture's request gate refuses a
label it does not serve and a word too many, sends `PROBE_FAULT_WORKER` so a worker thread of the
fixture faults, and requires svcmgr's `service died: crasher-once` line and its `not restarted by
policy: crasher-once` line in logd's history, each stamped after the fault, in no required order
([restart protocol](../svcmgr/docs/restart-protocol.md)).

The `svcmgr_stop_service` phase checks the stop authority ([svcmgr IPC
Interface](../svcmgr/docs/ipc-interface.md) § Stop authority). Through `caps[38]`, the whole
`LIST_CANDIDATES` walk must list exactly the staged fixtures whose recipes set `oom_stop = yes`
(`crasher-worker` and `memhog`, each when the staged set declares it), each with a non-zero usage
and the service rank, and nothing when it declares neither; `STOP_CANDIDATE` must reply
`NO_CANDIDATE` for the first instance's key of every svcmgr table slot below 32 it does not list,
which covers svctest itself (`restart = never`), the services init started, logd (`critical = yes`),
pwrmgr, entropyd and `stopsrc` (core roles), timed (no `oom_stop`) and the slots past the table. The
whole `LIST_STOP_SOURCES` walk must list exactly [sessiond](../sessiond/README.md), and
[stopsrc](../fixtures/service-modes/README.md#stopsrc) when the staged set declares it, both with
the program class; through the SEND it carries, the fixture's `LIST_CANDIDATES` must reply
`SUCCESS`, `STOP_CANDIDATE` of a key it never gave `NO_CANDIDATE`, and the fixture's request gate
must refuse its own labels for the badge's kind. With `stopsrc` declared, the phase also checks that
svcmgr creates the source contained: through `caps[37]`, `LIST_PROCESSES` must list one new process
named `/system/tests/fixtures/service-modes`, the job's first argv word, after `START_JOB`; once the
fixture has exited (`EXIT`, which leaves the job running) and its next instance answers `PROBE` with
a new nonce, the job's badge must leave the list. With `crasher-worker` declared,
`STOP_CANDIDATE` of its listed key must reply `SUCCESS`, the fixture must then answer
`PROBE_INSTANCE` with a new instance's nonce, the restart its `on_failure` policy makes of the
`EXIT_KILLED` death, and the same key must then reply `NO_CANDIDATE`; without it, the phase logs the
skip line for that part after the checks above.

The `svcmgr_log_sink_stopped` phase (`phases/svcmgr_log.rs`, right after it) checks that svcmgr's
stop thread waits on its log sink for nothing ([svcmgr § Log
sender](../svcmgr/README.md#log-sender)). It attaches to logd through `caps[37]` and suspends every
thread of it, then makes four `STOP_CANDIDATE` calls through `caps[38]`, each of a table slot past
svcmgr's table, which svcmgr refuses with a line logged before the reply. Each must be answered
within 2 s, where a log call to a logd that does not answer waits 5 s. The phase keeps logd stopped
for 1 s after the last reply, and once logd runs again, its history, read through `caps[6]`, must
hold each line once, in order, and each but the first, which the log sender was sending while logd
was stopped, stamped before logd ran again.

The `svcmgr_log_sink_stopped_death` phase, right after it, checks the same of svcmgr's main thread,
and skips when the staged fixture set does not declare `crasher-worker`. With logd's threads
suspended, a `STOP_CANDIDATE` ends the fixture, and svcmgr's main thread logs the death, restarts
the fixture, and logs the restart. `LIST_CANDIDATES`, which the stop thread answers, must then list
the fixture's next instance, and svcmgr's service endpoint must answer, both within 4.5 s of the
stop's reply, where one log call to a logd that does not answer waits 5 s. Once logd runs again, its
history must hold both lines.

The `procmgr_log_sink_stopped` phase, right after it, checks the same of procmgr
([procmgr § Log sender](../procmgr/README.md#log-sender)) with four `CREATE_FROM_FILE` calls of an
object longer than `READ_VERIFIED_IMAGE_MAX`, each refused `INVALID_ARGUMENT` with a line logged
before the reply.

The `stopsrc_log_sink_stopped` phase, right after it, checks that
[stopsrc](../fixtures/service-modes/README.md#stopsrc) holds its gate while logd is stopped, and
skips when the staged fixture set does not declare it. It takes the fixture's stop SEND from
svcmgr's `LIST_STOP_SOURCES` through `caps[38]`, sets the gate, suspends logd's threads, and makes
the calls of two of oomd's acts: `LIST_CANDIDATES`, which must name the gate, and `STOP_CANDIDATE`
of it, which must be refused `UNAVAILABLE`. Each must be answered within 2 s, as long as oomd waits
for a source before it passes it over and goes on to the services. `logd_reserve`, whose window
spans a restart of logd, relies on it.

The `oom_policy` phase (`phases/oom.rs`, registered after the svcmgr phases) skips when the staged
fixture set does not declare `memhog`. It waits for the pressure level to read `NORMAL`, sends
`PROBE` to [memhog](../fixtures/service-modes/README.md#memhog) (a nonce, 0 pages), checks that its
request gate refuses a label it does not serve and a word too many, and then sends `HOG`,
which fills memory until the level reads `CRITICAL`. With oomd's `OOMD_STOP=yes`, it waits for the
level to fall to `NORMAL` and checks that oomd logged exactly one `stopped memhog: ` line after at
least its grace critical, and no advice line. The phase also opens, through `caps[15]`, an operator
session whose leader runs `/apps/test.seraph.crashme/bin/crashme oom-hold 512`, a job larger than
`stopsrc`'s; oomd must log one `stopped /apps/test.seraph.crashme/bin/crashme: ` line before its
stop of `stopsrc`'s job, then stop the session, whose relay gives the leader's end, and then memhog.
When the set declares `stopsrc`, the phase first sends the fixture `EXIT`, waits for its restarted
instance's new nonce, so the source oomd finds started after oomd, and has it start a job of 64
pages; oomd must then log one `stopped stopsrc-job: ` line before its stop of memhog, and the
fixture must report the job stopped. When crashd is staged with a stall and `stopsrc` is declared, a
child (`/system/tests/fixtures/programs/crashme oom-touch 1024`) writes the pages of a demand region
in turn during the fill, and crashd logs the write memmgr declines held, then resumed. After
starting stopsrc's job and before the fill, the phase sets stopsrc's gate, which oomd stops after
every job and session and before every service and fails to stop while it is set, so oomd stops
nothing past it and logs a failed stop of `stopsrc-gate` at each act. Once sessiond lists no
candidate and memmgr can promise a process outside the reserve nothing more, with the level
`CRITICAL` (`mem_fill::available`), the phase sends the child its `go`, then waits, allocating
nothing, for crashd's `held` line for an address of the child's region, failing at once if the child
exits first, and withdraws the gate: oomd's next act stops memhog, and crashd resumes the write. The
pages a stop frees lie above the reserve until memhog's next top-up takes them back, and a session's
stop frees more than the child writes, so the `go` waits for that top-up; the child's writes then
spend only what another process frees before the next one, and one write is always declined. The
phase first checks that crashd's stall outlasts what oomd takes from the gate's withdrawal to
memhog's stop: the longer of its grace and its cooldown, the grace when the level fell below
`CRITICAL` after the last stop. With crashd staged but `stopsrc` not, the phase skips the held write
and logs `phase=oom_policy skipped: <stopsrc's recipe> not staged`. With `OOMD_STOP=no`, it checks
that memhog stays running and the level stays `CRITICAL` past the grace, the cooldown and 2000 ms,
that oomd logged at least one `would stop ` line, which names the operator session while one is
open, and no stop, and then stops memhog itself through `caps[38]`, by the key svcmgr listed it
under before the fill. In every case memhog's next instance answers `PROBE` with a new nonce and 0
pages ([oomd](../oomd/README.md)). The phase also shows procmgr's release of the app bodies it
retains: before the fill it has procmgr retain the identity app's body, so a create of
`test.seraph.refuse.changed-shared` succeeds; after the level has fallen that create is refused
`FILE_MISMATCH`, since it reads the file, until a create of the identity app has the body retained
again.

The `oomd_stop_in_restart` phase (`phases/oom.rs`) checks that svcmgr answers its stop endpoint
while its main thread is inside a restart ([svcmgr IPC Interface](../svcmgr/docs/ipc-interface.md) §
Stop authority). It skips when the staged fixture set does not declare `memhog`, `stopsrc` and
`crasher-boot`, or with `OOMD_STOP=no`. It writes `/data/machine/state/crasher-boot/hold` and has a
worker of `crasher.boot` fault, so svcmgr's main thread waits on the next instance's bootstrap
round, then has memhog fill memory with `stopsrc`'s gate set. oomd first stops the sessions of the
boot servers, which it ranks below the gate, one per cooldown. Once logd's history holds oomd's line
for the gate, a query on svcmgr's service endpoint must go unanswered, and svctest's own
`STOP_CANDIDATE` of memhog must succeed and end its instance. The phase then removes the file. It
runs without the fixture's `die-early` token, and puts it back at its end. logd's history must hold,
from before that, oomd's line for the gate, which only svcmgr's list of sources leads it to, and no
line of oomd's for an unanswered request; and both fixtures must run again. The hold must end within
the 12 s svcmgr waits for a round (`bootstrap::ROUNDS_BOUND_MS`).

Each phase that fills memmgr's pool first waits for the boot servers `revoke-server` and
`owner-server`: `oom_policy`, `oomd_stop_in_restart`, `rtc_create_retry`, `logd_reserve`,
`memmgr_swap`, `memmgr_node_reclaim`, `memmgr_swap_client`, `memmgr_swap_raw`, `memmgr_superpage`,
`swapd`, `memmgr_swap_commit` and `memmgr_commit_lend` when crashd holds faults, `crashd_oom_hold`,
`crashd_hold_share`, `swap_sleep` and `system_sleep`. `swapd` waits again before each of its two
write-outs, `swap_sleep` before each round, `system_sleep` before its one, `crashd_oom_hold` before
its second and third fills, and `crashd_hold_share` before each attempt. oomd stops both in a phase
that holds memory critical for its grace, and sessiond starts each again 10 s later once the level
is below critical; a leader whose start met the next fill would find no page for its heap and log a
`FATAL:` line, which fails the boot. The wait lasts until sessiond lists a session of each through
its stop SEND (`caps[38]`) and no leader is still making its heap: each process listed without a
name, as the leaders and a few services are, refuses the attach through `caps[37]`, or has its main
thread in a wait other than an IPC call. It logs `<phase>: boot servers up again after <n> ms` when
it had to wait. The other boot profiles have no restart, or one, which `sessiond_operator` spends.
What fills the pool takes the wait's result (`session_servers::ServersUp`) and spends it: the
`memhog` fixture's fill and crashd's filler at each fill, the hog (`swap::Hog`) once, when it is
made. So a new phase cannot leave the first wait out, but no type checks a hog's later fills: a
phase that fills to the floor again after it held memory critical must wait again first, as `swapd`
does.

The `fair_load` phase fills nothing and waits for the same servers before its first call. A start of
one that an earlier phase left due runs in procmgr and the services its load reads through, all at
strict-priority levels, for over 100 ms at a time on a riscv64 debug boot at one CPU, and no fair
thread runs meanwhile. In the window of the CPU-bound load the phase would judge that as guest
stalls of calls the kernel served as it should.

svcmgr restarts `memhog` three times in one 60 s window and then leaves it down
([svcmgr restart protocol](../svcmgr/docs/restart-protocol.md) § Decision tree), and on a fast host
`oom_policy`, `oomd_stop_in_restart`, `rtc_create_retry` and `logd_reserve`, which each end with
its stop and need its next instance, run within one. Each therefore waits first until the oldest of
its last three restarts is 60 s old, and logs `<phase>: waiting <n> ms for memhog's restart budget`
when it has to.

The `sessiond_profiles` phase (`phases/sessiond.rs`, the first after the startup, fixture-check and
handover phases) reads sessiond's log through `caps[6]` twice. It reads sessiond's start once it
has logged its last line, `serving sessions of`, and fails unless sessiond logged the refusals of
profile validation, `bound-boot` (a boot profile image policy binds to an interface),
`restart-unbounded` (a restart limit with no backoff) and `memory-unbounded` (a `services_share`
with no finite `memory_max`, which would leave the view service bounded by nothing below the
session's own node), and the refusals of the `server` and `bound-boot` image grants files. It also
fails unless the owner registry at `/data/machine/state/sessiond/owners` is the one the image calls
for, and sessiond logged it so: in an image whose build wrote the test statement, the build's
registry (`svctest_fixtures::statements::REGISTRY_RECORDS`, four records and one damaged record),
logged `owner registry read, records=4 damaged=1`; in any other, none, logged absent. In both,
sessiond must have logged the owner of `operator` that svctest derives from the pin of the root that
verified `operator`'s profile and the profile's name ([sessiond](../sessiond/README.md)). It then
reads the log again, waiting for the boot sessions of the services layer's
`echo-server`, `required`, `dependent`, `server`, `app-server`, `revoke-server` and `owner-server`
profiles, for the three lines of `other-hidden`'s refused start, and for `required`'s and
`app-server`'s image grants taken, and fails unless sessiond started the boot session of `required`
before that of `dependent`, which requires it though its file is read after. logd retains a sender's
newest entries only, `logd_slot_table::PER_SLOT_HISTORY_MIN` (82) at the floor of its per-slot
bound, the bound of the 512 MiB CI cells ([logd](../logd/README.md)), and nothing orders the first
read before the boot profiles' lines, six for each started, of which five are the steps of its
session's making, and six for `other-hidden`, of which three are. The phase therefore reads the
history oldest first, and fails on every boot, with the count and the bound, when sessiond's start
and its boot profiles' lines together reach that count, and when the read holds that many of
sessiond's entries, where logd may have dropped the oldest of its start. It fails too when sessiond
logged another number of those lines than it counts. A line missing from fewer entries was never
logged.

The `sessiond_operator` phase (`phases/sessiond.rs`, right after the svcmgr phases) fails when
`caps[15]` or `caps[33]` is not set. sessiond's request gate must refuse, as `GateCheck`
(`ipc_util/gate.rs`) checks it, with `REQUEST_REFUSED`, its reason and no cap, and must delete the
request's capabilities: a label sessiond does not define (an unknown label); each label of the
service, the stop and the shutdown endpoint through the SENDs on the other two (the operator SEND,
the stop SEND svcmgr hands svctest for sessiond, and `sessiond.shutdown`), as a label the endpoint
does not serve (`Refusal::UnknownLabel`); operator labels through `sessiond.deny` (a missing right);
`REGISTER_INTERFACE` with a second data word, and `END_SESSIONS` and `RESUME_SESSIONS` with one (the
word count); and `REGISTER_INTERFACE` without its cap and `OPEN_SESSION` with a second one (the cap
count). `GateCheck` builds a refused request from the server's table, with the Receive right of a
fresh endpoint as each capability (none on a cap without `GRANT`, such as the stop SEND), and a call
on each endpoint once the refusal is seen must fail with `NoReceiver`. `OPEN_SESSION` under an
unregistered nonce replies `UNKNOWN_INTERFACE`, and a second `REGISTER_INTERFACE` under one nonce
`INVALID_ARGUMENT`. A cap of the wrong type or rights replies `INVALID_ARGUMENT`: a POST cap as
`REGISTER_INTERFACE`'s end queue, a RECV cap as `OPEN_SESSION`'s relay, and a notification as
`SESSION_STDIO`'s memory cap, which also ends the session, whose relay is then posted. A session
runs the [`leader`](../fixtures/leader/README.md) fixture (`echo`), lists with `RANK_SESSION` (2^32)
under its key and its job (`/apps/test.seraph.crashme/bin/crashme oom-hold 16`) with `RANK_JOB` (0)
under `/apps/test.seraph.crashme/bin/crashme` with at least 16 pages; `STOP_CANDIDATE` of the job
leaves the leader answering. The leader's exit gives status 0 on the relay and its key
`NO_CANDIDATE` once sessiond no longer lists it; a second session stopped whole gives `EXIT_KILLED`
([sessiond](../sessiond/README.md)). The phase shows the stop endpoint answering `LIST_CANDIDATES`
while a `REGISTER_INTERFACE` under `sessiond_labels::HOLD_NONCE` is held (the services-layer recipe
gives sessiond `argv[1]` `hold`, under which such a registration waits until svctest posts the end
queue it carries), and 20 sessions (`MANY_SESSIONS`, more than the 16 a fixed table held) run at
once, each ending on its leader's exit. A leader's `caps` finds by name, in its granted table, the
Notification and the `EventQueue` the services-layer sessiond gives every leader
(`HOLD_NOTIFICATION_NAME`, `HOLD_QUEUE_NAME`) and its view service's resolver
(`viewd_labels::RESOLVER_NAME`) endpoint, and reports its creator endpoint gone. A copy of a
session's vfsd root that sessiond's `HOLD_ROOTS` gives serves vfsd's root directory, and `system`
resolves on it; the copy of its owner root it gives beside it serves a directory on which `system`
does not resolve. The copy of the session's view root it gives third lists `apps`, `commands`,
`files`, `settings`, `containers`, `groups`, `temp`, `runtime`, `volumes`, `scratch` and `self`, the
operator profile's view with its leader app's storage; `files` on it is the owner's directory, and
`data`, which the session does not hold, is not found; a namespace request on the copy of the
resolver it gives fourth, and `RESOLVE_COMMAND` on the view's root, are each refused
`REQUEST_REFUSED` with `Refusal::WrongKind`. Once the leader's exit has ended the session, none of
the four copies nor the node reached through the first answers `NS_STAT`, the 600
capabilities svctest derived from the copy of the view root, more than one `SYS_CAP_REVOKE` covers,
end with it, and `HOLD_ROOTS` of the ended key replies `NO_SESSION`. A session of the
`composed` profile, whose sets are the image set and both of the services layer's test sets, has the
view service log the clash of the command name `identity`, which the fixtures set's identity app and
the composition set's twin both export, and the composition set's row of the identity app under
another root refused, read through `caps[6]`: as a second root when the test statement is
staged, since the row's pin is then the machine test root's, which the session's tree trusts, and as
of a root the session does not trust otherwise; its `/commands` lists
`test.seraph.identity:identity` and `test.seraph.composition.twin:identity` and not `identity`, and
a lookup of `/apps/test.seraph.identity` asking `READ` and `EXEC` alone, and of
`/settings/test.seraph.identity` asking `WRITE` alone, is answered. A session of the `app-leader`
profile is led by the hidden entry `leader` of the fixtures set's app `test.seraph.leader`, whose
executable is the `leader` fixture's: its `ls /` lists neither `system` nor `programs`, its `look`
of that directory answers `NotFound`, and its `caps` finds sessiond's two test capabilities and the
resolver in its granted table, and no creator endpoint; its `bundle share/changed 1` reads block 0
of the leader app's file whose block 1 the app's store changes and is refused block 1 `IO_ERROR`,
since its bundle is the view's `/apps/test.seraph.leader`, whose blocks the view service checks
against the seal; its entry declares `storage` and `settings`, so its `ls /self` lists `bundle cache
settings state`, its `ls /containers/test.seraph.leader` lists `cache state`, its `ls /groups` the
app's group `test.seraph.leader.shared`, and a file it writes through `/self/state` reads back
through the container; the session's resolver, which `HOLD_ROOTS` gives, answers `RESOLVE_APP` of
that entry `SUCCESS` with one cap, and of an identifier or an entry no set names `NOT_FOUND`. A
session of the `jobs-max` profile, whose jobs node holds 16 MiB, runs `crashme oom-hold 8192`, which
reaches the node's max and dies, and its leader still echoes and its view still serves. Two sessions
of `echo-client`, whose profile uses the endpoint `echo` that the boot server `echo-server` declares
and image policy admits it to, each call it and are answered with a badge of the client kind, right
0 alone and an identity of each its own; an operator session holds no SEND on it and no receive
side; a copy of a client's SEND that it gave the server is alive while the client runs and dead once
its session has ended; and a stop of `echo-server`, which has no restart, closes the endpoint: the
other client's SEND is gone, a client opened before and started after holds no SEND, and a client
opened after holds none ([sessiond](../sessiond/README.md) § Server endpoints;
`src/phases/session_endpoints.rs`). An operator session's leader writes a file in `/temp`, in
`/scratch` and in `/runtime` through its `write`, reads each back, and each tree lists its own file
alone; the `/temp` file removed reads as missing. On `/temp`, two opens and two `std::fs::File`s of
one file append in turn with no byte lost, and each sees the length the other's writes made; an open
of an app's file answers `NS_STAT` as the file does. A file in `/temp` and an app's executable are
each read page after page in a session on a node of procmgr's `READ_SESSION_MAX_PAGES`, as procmgr
reads an image, with no read refused, and a second page held at once is refused `LIMIT`. The roots
of the three trees, walked to from the view's root, serve a directory while the session runs and
none answers `NS_STAT` once it has ended. A socket and a FIFO made in `/runtime`, of each of
whose caps svctest derived more copies than one `SYS_CAP_REVOKE` covers, end with every copy once
their nodes are removed, and the names bind again; the same two end with the session. A session of
the `scratch` profile, `persist = none`, writes and reads back `/files/kept`, and a second session
of it reads it as missing: its owner storage is its view's, in memory
([viewd](../viewd/docs/tmpfs.md); `src/phases/session_scratch.rs`). A session of `keep-client`,
whose profile uses the endpoint `echo` of `app-server` (an app-led server, `leader = app
test.seraph.server server`, which admits it by its own `clients`, restarted once, its endpoint
originals kept), calls it; a stop of `app-server`'s session, found by its rank `rank_session(10)`,
is followed by a session under a new key, and the same client's call is answered with the same
identity; before it, the `app-server` leader, asked by the client, finds that its root lists no
`files` and that `/files` is not found, an ask its image grants leave out, and that `/temp`, one
they grant, is found, and resolves its own app on a job badge it mints, which its view service
answers from the server session's view at each of 17 requests, one over the jobs a view service
holds; the leader's request gate refuses the client a label it does not serve, a word too few and
too many, and a capability too few and too many, and deletes that capability; it keeps 16
capabilities the client gives and refuses the next; and the client's leader is left no slot of its
`CSpace` by replies that carry a capability it did not ask for, or by calls that fail with one of
its own in the message. An operator session whose leader serves an endpoint it cannot receive on
ends with `EXIT_RECV_WEDGE`. A session of `revoke-client` resolves a SEND on `revoke-server`'s
`echo` (`endpoint_restart = revoke`) and calls it; once a stop of `revoke-server`'s session, found
by `rank_session(11)`, is followed by a session under a new key, the SEND fails, and a SEND resolved
again is answered under a new identity (`src/phases/session_servers.rs`). sessiond logs the refusal
of `unadmitted`, a client no profile admits, at load, and, of `other-hidden`, whose leader names an
entry its app does not hold, that it is not started; `app-server`'s view service logs that it took
`app-server.grants`. In a session of `administrator`, whose profile sets `administration = machine`
and whose image grants name `crashd.read`, a job of the reader app (`test.seraph.reader`, the leader
fixture under an entry that asks `crashd.read` and `logd.read`) reads the ELF magic of a core
crashme left in `/data/machine/crash` through its `crashd.read`; in a session of
`administrator-ungranted`, whose grants name `logd.read` alone, and of `unadministered`, whose
profile sets no `administration` and whose grants name both, the job holds `logd.read` and no
`crashd.read`, and finds `/data/machine/crash` absent (`src/phases/session_crash.rs`).

The `sessiond_share` phase (`phases/session_share.rs`, right after `sessiond_operator`) shows what
the holder of one operator SEND can take of sessiond ([sessiond](../sessiond/README.md) § Service
threads). It registers 20 interfaces one after another (`REVOKED_ROUNDS`, more than sessiond's wait
set reserves room for), revokes each one's end queue and posts to it, and sessiond must end each;
an interface whose queue is revoked and never posted to must end once the revoked queue
of another is dropped. It registers interfaces until one is refused `TABLE_FULL`, at most 8
(`INTERFACES_PER_BADGE`), and, once they ended, as many again. Then 64 threads (`FLOOD_THREADS`)
send `OPEN_SESSION` without a pause while the phase opens and closes three sessions of its own: at
least one open of the flood must be refused `BUSY`, each such reply carrying back the one capability
its request sent, and a `REGISTER_INTERFACE` that needs no place, sent beside them, must be answered
in its turn: at the median of those requests, at most 192 opens of the flood (`OPENS_BESIDE_MAX`,
three a thread) are answered while it waits, and each is answered within 5 s (`REQUEST_WAIT`), a
liveness bound alone. The phase logs that median and the longest wait. It shows the order requests
are served in; the `sessiond_shutdown` phase shows that `END_SESSIONS`, on an endpoint of its own,
meets pwrmgr's deadline.

The `vfsd_unmount_busy_then_forced` and `vfsd_unmount_remount` phases show the restart of
`owner-server`, a boot server that keeps its owner's storage and restarts 10 s after an end, held
while `/data/owners` is unmounted and not charged: a stop of its session just before the forced
unmount is charged, sessiond logging the restarts left, its session ended by the unmount is held
with the same restarts left, and after the remount its session is listed (`rank_session(12)`),
after the backoff of a restart still due when the mount returns. The
`vfsd_owners_watch` phase before them, whose forced unmount ends that session first, waits the same
way after its remount, so `vfsd_unmount_busy_then_forced` finds the server started.

The `sessiond_restart` phase (`phases/session_restart.rs`, after the unmount and vfsd phases)
records the keys of the sessions sessiond lists, kills sessiond through `caps[37]`, and waits for
svcmgr's restart and for sessiond's `started at boot` lines of `app-server`, `revoke-server` and
`owner-server`, `app-server` among them though the first instance had closed it, for as long as the
restart makes progress ([Waits on the system](#waits-on-the-system)); no older key is
listed, and a new `keep-client` session's call is answered with another identity than the one the
`sessiond_operator` phase recorded.

The `sessiond_shutdown` phase (`phases/session_shutdown.rs`, right after `sessiond_restart`) shows
that no number of requests on sessiond's service endpoint keeps the shutdown from its sessions
([sessiond](../sessiond/README.md) § Service threads). With a session of its own running, it holds
every service thread: one with a `READ_STATEMENT` in the mode `READ_HANG`, whose thread waits on
another process with the reader's locks held, once sessiond lists that reader (a boot whose data
partition holds no test statement logs the skip of this one), and the others with 8 (`HOLDERS`, past
the service threads) registrations under `HOLD_NONCE`, the rest of which wait on the endpoint. A
further registration, which any free thread refuses at once, is sent behind them. `END_SESSIONS`
through `caps[33]` must reply `SUCCESS` within `SHUTDOWN_GRACE_CEILING_MS` (2000 ms), at least one
session ended, and `RESUME_SESSIONS` likewise, each logged with its time, while the hanging read is
in hand; and the further registration must still be unanswered once it has waited those 2000 ms, so
a request on that endpoint would have missed the deadline. The phase then posts the held queues,
stops the reader through sessiond's stop SEND, and requires each held request answered (one
registration `SUCCESS`, the others `INVALID_ARGUMENT`, the read `STATEMENT_REFUSED`), and a new
session of its own opened, which shows the resume. The boot servers' sessions it ended stay ended,
so it follows every phase that needs them.

The phase's sessions are of the services layer's profiles, which svctest's interface opens by name
as the interface `remote` of its image policy, its sessions of the `operator` profile unless a step
names another. An open of `unbound` (bound to no interface), `server` (started at boot),
`bound-boot` (refused at load) and `absent` (no such file) replies `PROFILE_REFUSED`, and sessiond
logs the refused open of `unbound`; an open with no profile name is refused by the gate
(`Refusal::WordCount`). A stop of the `server` profile's boot session, found among the candidates by
its rank `rank_session(7)`, is followed by a session of it under a new key, and a stop of
that one, its one restart spent, by none a second later. A stop of the `required` profile's boot
session (`rank_session(6)`, a 2 s backoff), then of the `dependent` one's (`rank_session(8)`, a 100
ms backoff), which requires it, is followed by sessiond's log of the wait of
`dependent`'s restart, then of `required`'s start and of `dependent`'s, after which each has a
session. A job of a `no-opt-out` session, the crashme fixture's `declare` mode, is refused
`DECLARE_NO_DEBUG` and `DECLARE_NO_CORE` `UNAUTHORIZED`, and one of an operator session is answered
`SUCCESS`. Through `caps[37]`, a write to a page of its text that the leader of a `private` session
(`private_image = yes`), and a leader it starts as a job, have run succeeds, since each runs a
private copy of its image, while the same write on an operator session's leader and its job, which
share the image object's text, is refused `InvalidState`; the private session lists at
`rank_session(5)` and its job at `rank_job(5)`.

The `session_trust` phase (`phases/session_trust.rs`, right after the sessiond phases) shows the
machine scope of a session's tree ([docs/session-supervision.md](../../docs/session-supervision.md)
§ The machine scope) under the admit line the staged image policy carries. A session of the
`machine-leader` profile, led by the hidden `leader` entry of the machine app
(`test.seraph.machine`, sealed by the machine test root alone), lists the machine app in `/apps` and
its `machine` entry in `/commands`, answers `identity` with the machine scope and the trust file's
label (`machine test root`), its view's `RESOLVE_APP` of both entries succeeds, and the session's
view service logs `machine set of sequence 2 composed`. With the older statement
(`/system/tests/statements/older/`, `sequence` 1) written in place of the test statement, an
`app-leader` session's `/apps` lacks the machine app, and an open of the `machine-unadmitted`
profile is refused as with the unsigned statement, sessiond logging `the machine's statement of
sequence 1 is below one applied` for each: no statement is applied yet, so what bounds them is the
statement the first session was started on. With the unsigned statement in its place, an open of the
`machine-unadmitted` profile, whose one set is the machine set signed as an image set
(`/data/machine/apps.set`), replies `CREATE_FAILED` with the view service's `NOT_FOUND`, since the
session's tree holds no machine root, so its view service refuses the app's row and logs
`/data/machine/apps.set: test.seraph.machine refused: this session does not trust its root`, and
sessiond logs `the machine's statement was refused`. With the bad-usage statement in its place,
whose signed index names one trust file, the machine test root for the app and data roles, which no
trust file may hold, procmgr refuses sessiond's `TRUST_EXTEND` `TRUST_REFUSED`, sessiond logs `the
machine's trust was not extended to a session, code 0x22`, and the same open is refused as with the
unsigned statement, with the same view service log line. With the test statement admitted, an open
of the `machine-excluded` profile, the same leader and set under `trust = system`, is refused the
same way, with the same log line: its rule excludes the machine scope, so sessiond gives its tree
none. A session of the `system-trust` profile (`trust = system`), led by the leader fixture's app
and whose sets are the fixtures set and that machine set, lists the leader's app and not the machine
app in `/apps`, lists no `machine` in `/commands`, answers a `look` of `/apps/test.seraph.machine`
`NotFound` and `identity` with the system scope and the build root's label (`local build root`), and
its view's `RESOLVE_APP` of the machine app is `NOT_FOUND`. Each log line a step names is one logged
since the step began. The test statement's files are written back when each step ends, by the step
when it passes and by svctest's panic hook when it fails. An image without the test statement skips
it.

The `vfsd_block_layer_death` phase (`phases/block_layer.rs`, right after `sessiond_shutdown`) shows
what the death of blockd costs ([docs/storage.md](../../docs/storage.md#block-layer) § Block Layer).
Each blockd it kills, the boot module's and those vfsd started from the installed file, must report
`ATTACH_FLAG_RESERVE`.
It unmounts `/data/owners`, stops vfsd's threads that create a process and kills blockd, which must
have declared itself on the core path: a `MOUNT` must be refused `NO_BLOCK_LAYER` within 5 s, and
the root filesystem must serve: a file reads, and one the phase writes reads back. With those
threads running again the `MOUNT` must succeed through the next blockd, and the data partition serve
the same way. It then kills each blockd, once vfsd logs that it serves, until vfsd logs that the
restart budget is spent, after at least `RESTART_BURST` kills, and requires a `MOUNT` refused the
same way and both filesystems serving. No blockd runs after it, so it follows every phase that
mounts a partition or has swapd take its own.

---

## Child Modes

Several phases respawn `/system/tests/svctest` with a role token as `argv[1]`. `main` hands the
token to `reentry::dispatch`, which tries each owning module's `reentry_main`; a matching role runs
its child body and exits (`park-child`, `reclaim-child`, `open-reclaim-child`, `node-reclaim-child`,
and `no-receiver-child`, and `blk-region-child` park until their spawner tears them down), and an
unmatched token falls through to the normal run.

| Role                        | Owning module  | Spawned by                                  |
|-----------------------------|----------------|---------------------------------------------|
| `sandbox-child`             | `namespace`    | `ns_sandbox` (namespace attenuation)        |
| `fixtures-child`            | `namespace`    | `ns_fixtures_subtree` (fixtures subtree)    |
| `cwd-child`                 | `procmgr`      | `command_cwd_inherit` (cwd-cap delivery)    |
| `blobs-large-child`         | `procmgr`      | `command_blobs_large` (multi-page argv/env) |
| `park-child`                | `procmgr`      | `command_from_spawned_thread` (kill, drop)  |
| `undeliverable-reply-child` | `procmgr`      | `procmgr_refusals` (failed create reply)    |
| `logd-reclaim-child`        | `procmgr`      | `logd_death_forward` (named logd slot)      |
| `end-queue-child`           | `process_tree` | `process_tree_end_queue` (end queue)       |
| `exit-fault-child`          | `process_tree` | `process_tree_end_posted_once` (one post)  |
| `cap-hoard`                 | `destroy_share` | `procmgr_destroy_share` (long teardown)    |
| `logd-name-probe-child`     | `logd_restart` | `logd_restart` (named-sender refusals)      |
| `crash-block-fault`         | `crash_block`  | `logd_crash_block` (a child that faults)    |
| `crash-block-decoy`         | `crash_block`  | `logd_restart` (a child named `logd`)       |
| `session-files-child`       | `fs_std`       | `std_files_in_one_session` (fake fs)        |
| `silent-close-child`        | `fs_std`       | `std_exit_past_silent_driver` (fake fs)     |
| `one-file-child`            | `fs_std`       | `sessiond_operator` (`/temp` of a session)  |
| `write-child`               | `fs_std`       | `std_frame_write_interrupted` (fake fs)     |
| `held-write-child`          | `fs_std`       | `std_frame_write_held` (fake fs)            |
| `open-reclaim-child`        | `fs_opens`     | `fs_reclaims_dead_opens` (killed client)    |
| `session-undeliverable-child` | `fs_opens` | `fs_reclaims_dead_opens` (failed session reply) |
| `read-undeliverable-child` | `fs_opens` | `fs_reclaims_dead_opens` (failed memory-cap read replies) |
| `fs-session-client`         | `fs_sessions`  | `fs_sessions` (exits holding a session)     |
| `fs-create-open-full`       | `fs_create_open` | `fs_create_open` (session full at its max) |
| `fs-create-open-cwd`        | `fs_create_open` | `fs_create_open` (create in the cwd at its max) |
| `fs-create-open-send-only`  | `fs_create_open` | `fs_create_open` (grant-less root)       |
| `reclaim-child`             | `memmgr`       | `frame_reclaim_live_object` (held endpoint) |
| `scrub-child`               | `memmgr`       | `memmgr_frame_scrub` (frames of a death)    |
| `exit-code-zero`            | `exit_code`    | `exit_code`                                 |
| `exit-code-nonzero`         | `exit_code`    | `exit_code`                                 |
| `exit-code-thread`          | `exit_code`    | `exit_code_thread` (exit off main)          |
| `exit-code-thread-race`     | `exit_code`    | `exit_code_thread_race` (main exits after)  |
| `recv-wedge-thread`         | `recv_guard`   | `recv_wedge_thread` (wedge off main)        |
| `setup-failure-thread`      | `setup_failure` | `setup_failure` (setup exit off main)     |
| `no-receiver-child`         | `no_receiver`  | `call_no_receiver` (killed, call queued)    |
| `random-diverge-child`      | `random`       | `random` (per-process hash seed)            |
| `aslr-layout-diverge-child` | `random`       | `aslr-layout` (per-process layout tuple)    |
| `stale-map-child`           | `unmount`      | `vfsd_unmount_stale_mapping` (mapped page)  |
| `pager-refused-access`      | `pager_declines` | `pager_refused_access_declined` (fetches from a read-write page) |
| `pager-exception`           | `pager_declines` | `pager_exception_declined` (its illegal instruction sent to memmgr) |
| `budget-child`              | `budget`       | `procmgr_memory_max` (4096-page max)        |
| `node-handle-child`         | `node_handle`  | `memmgr_node_handles` (max set by handle)   |
| `node-reclaim-child`        | `node_reclaim` | `memmgr_node_reclaim` (fills a region, parks) |
| `numa-fixture`              | `numa_refill`  | `memmgr_numa_refill` (touches a region pinned to each node's CPU, and one moving between them) |
| `heap-commit-limited`       | `heap_commit`  | `memmgr_heap_commit` (4096-page max)        |
| `heap-commit-spanned`       | `heap_commit`  | `memmgr_heap_commit` (commits 132 chunks)   |
| `heap-commit-hog`           | `heap_commit`  | `memmgr_heap_commit` (commits to the bound) |
| `discard-hog`               | `discard`      | `memmgr_discard_range` (refault at the bound) |
| `discard-spanned`           | `discard`      | `memmgr_discard_range` (refault, 132 chunks) |
| `heap-release`              | `discard`      | `memmgr_discard_range` (heap discard, trim) |
| `memory-object-child`       | `memory_objects` | `memmgr_memory_objects` (attaches, writes) |
| `memory-object-limited`     | `memory_objects` | `memmgr_memory_objects` (4096-page max)   |
| `memory-object-text`        | `memory_object_text` | `memmgr_memory_object_text` (calls an executable attachment) |
| `image-sharing`             | `image_sharing` | `procmgr_image_sharing` (reports its image base, waits) |
| `snapshot-child`            | `snapshot`     | `procmgr_snapshot` (an unregistered writer thread, an object, a zero and a demand fixture, reports their addresses) |
| `snapshot-delegator`        | `snapshot`     | `procmgr_snapshot` (passes a copy of its own address-space cap on its creator endpoint, waits for the answer) |
| `crash-foreign-registrar`   | `crash`        | `crash_endpoint` (registers the thread of a `crash-foreign` it starts as one of its own) |
| `crash-foreign`             | `crash`        | `crash-foreign-registrar` (its one thread faults on an unmapped page) |
| `snapshot-registrar`        | `snapshot`     | `procmgr_snapshot` (starts `snapshot-spinner` and registers its thread as one of its own) |
| `snapshot-spinner`          | `snapshot`     | `snapshot-registrar` (one thread that spins until it is destroyed) |
| `checkpoint-child`          | `checkpoint`   | `procmgr_checkpoint`, `procmgr_job_control`, `procmgr_capture_bound` (quiesces on command, reports each outcome) |
| `checkpoint-pinned`         | `checkpoint`   | `procmgr_checkpoint` (pinned; sends `QUIESCE`, reports the reply) |
| `thread-bound-child`        | `thread_bound` | `procmgr_thread_bound` (registers threads to the bound) |
| `lent-threads`              | `lent_threads` | `procmgr_lent_threads` (spawns and ends threads on command, declares itself undebuggable, reports the bindings left) |
| `job-caller`                | `job_control`  | `procmgr_job_control` (passes a copy of its own address-space cap on its creator endpoint, exits with the answer's word) |
| `job-self-stopper`          | `job_control`  | `procmgr_job_control` (`STOP_SELF`, then exits 9) |
| `restore-child`             | `restore`      | `procmgr_restore` (holds each value on command, or replaces a page of its text; quiesces, reports its restore) |
| `swap-fixture`              | `swap`         | `memmgr_swap`, `memmgr_swap_client`, `memmgr_swap_raw`, `memmgr_superpage`, `swapd`, `swap_sleep`, `system_sleep` (evicted regions, threads) |
| `swap-commit-writer`        | `swap_commit`  | `memmgr_swap_commit`, `memmgr_commit_lend` (writes past the draw room) |
| `blk-region-child`          | `blk_regions`  | `blk_regions` (registers a region, killed)  |
| `device-sleep`              | `devmgr_sleep` | the `device-sleep` recipe, which the `tpm` case stages (device phase of a sleep, aborted) |
| `fair-load-flood`           | `fair_load`    | `fair_load` (seven threads calling logd)    |
| `fair-load-mixed`           | `fair_load`    | `fair_load` (seven threads calling logd, beside svctest's own spinners) |
| `pipestress-spawner`        | `pipestress`   | `pipestress` (spawn-drain loop, doorbell trial) |
| `std-output-child`          | `std_runtime`  | `std_output` (writes both streams past their rings) |
| `std-stdin-child`           | `std_runtime`  | `std_output` (reads its stdin to the end)     |
| `std-shared-child`          | `std_runtime`  | `std_shared_stdout` (two threads write its stdout) |
| `std-closed-child`          | `std_runtime`  | `std_closed_stdout` (writes a stdout nobody reads) |
| `std-sender-child`          | `std_runtime`  | `std_log_sender_quiesce` (quiesces with a log sender, reports its restore) |
| `reboot`                    | `pwrmgr`       | the `reboot.svc` test recipe (`shutdown` case) |
| `suspend`                   | `pwrmgr`       | the `suspend-press.svc` and `suspend-alarm.svc` test recipes (`shutdown` case; sends one `SUSPEND` per argument) |

---

## Fixtures

Phases spawn these fixtures from `/system/tests/fixtures/programs/`
([services/fixtures/README.md](../fixtures/README.md)): `spawn-target` (procmgr, pipes and the other
spawning phases: whatever its arguments it prints `spawn-target ran` and exits 0), the release
fixtures `release-absent`, `release-malformed`, `release-newer` and `release-older` (copies of
`spawn-target` whose release note the build breaks, `svctest_fixtures::RELEASE_FIXTURES`, which the
`procmgr_release_refusals` phase creates from a file and from a grant and procmgr must refuse with
`RELEASE_NOT_SERVED`), `stdiotest` (pipes, procmgr), `program-modes`
([services/fixtures/program-modes/README.md](../fixtures/program-modes/README.md)), one image run in
a mode per phase: `narrow` (procmgr: it tries to start `/system/tests/fixtures/service-modes` and
exits 0 only when refused `PermissionDenied`), `pipefault` (pipes), `stackoverflow` and `relrofault`
(process faults and console whole lines), `capexhaust` (recv guard and console whole lines),
`demandpaged` and `faultstorm` (pager), `threadchurn`, `threadstack`, `deadline` and `pipestress`
(their own phases), `fsbench` (FS IPC), and `crashme` (`oom-hold <pages>`, run by its job path
`/apps/test.seraph.crashme/bin/crashme` through a session's leader by the `sessiond_operator` and
`oom_policy` phases: it touches that many heap pages, prints `holding <pages>` and waits to be
destroyed; `declare`, run so by the `sessiond_operator` phase: it sends `DECLARE_NO_DEBUG` and
`DECLARE_NO_CORE` and prints procmgr's two answers; and the crash endpoint: svctest, its recipe
granting `debug_authority`, registers a child of its own as the crash service, by a copy of that
child's procmgr cap, is refused with a Thread cap and with the cap of a child that has ended, and
takes a `crashme` child's forwarded page fault, declining it with the child held for a dump
(`HOLD_FAULTED`), and the faults of two `registry-*` children, whose attach lists their live
registered threads and none that exited or was joined, and whose spawned thread's crash badge names
it; on the first of those it acts as a dumper, whose hold refuses a second dump and a debugger until
its thread is gone, and as a debugger, finding the child with `LIST_PROCESSES` and having procmgr
restore a registered thread it rebound, by `DETACH_PROCESS` and then by an attach's watch thread
exiting; takes the fault of a thread that a `crash-foreign-registrar` child of svctest registered
and that runs in another process, declines it with the registrar held for the dump, and sees the
registrar run on; acts as the debugger of a `debugger-tag` child, whose thread registering with a
gone debugger's binding is bound back to the crash endpoint and whose declaration, with svctest
attached and watched, unbinds svctest's bindings and leaves no watch to bind it back; has procmgr
unbind a debugger's binding from a thread of its own whose registration it refuses, svctest having
declared itself undebuggable; then gives the endpoint back and sees a second child declined by
procmgr; and, for the `oom_policy` phase, an `oom-touch` child whose write crashd holds while memory
is critical). The devmgr on-demand-bind phase registers a `WATCH_CLASS` watch on `caps[10]`, then
sends `BIND_DRIVERS` on `caps[3]` over `/system/tests/drivers/`, which no drivers-directory pass at
boot reads, so devmgr binds the [`test-fault`](../drivers/test-fault/README.md) driver to the QEMU
`pci-testdev` functions that `--test-devices` attaches, one instance each. The phase asks `caps[10]`
for the fixtures: the two serving instances hold instance ordinals 0 and 1, and ordinal 2 answers
`NO_DEVICE`; the request gate of the fixture at ordinal 1 refuses an unknown label, a fault message,
and a word or a cap its labels do not take; `QUERY_DEVICE_LOCATION` locates ordinals 0 and 1 at the
`pci-testdev` functions `0000:00:15.0` and `0000:00:16.0` and answers `NO_DEVICE` at ordinal 2; and
logd's history (`caps[6]`) holds devmgr's line for the death of the instance devmgr binds between
them, which exits before its next bootstrap request, so devmgr abandoned that bind and went on
binding, and the line of the instance that never reports ready for a call devmgr was woken by and
could no longer receive, after which the settle still ended at its bound; `FAULT_EXIT` on ordinal 0
makes the next `QUERY_DEVICE` and the next `QUERY_DEVICE_LOCATION` on it answer `WITHDRAWN`;
`FAULT_WORKER` on ordinal 1, whose worker thread then faults, returns a call queued on it and makes
the next query on it answer `WITHDRAWN`; the free pool then returns to its size before the bind, so
the instance that never reports ready and the instance that fails its bootstrap's terminal round
were destroyed; a second `BIND_DRIVERS` over the directory binds nothing; and a third, over an
endpoint on which the phase passes the directory's requests on but refuses devmgr's first walk to
the fixture's file `IoError`, walks to the file again. The watch, registered at ordinal count 0, is
signalled when the bind serves the fixtures and again at each withdrawal. With that watch held, the
phase takes its holder's share, `MAX_HOLDER_WATCHES` (2): the next registration is refused
`WATCHERS_FULL`, and once it deletes one watch a new registration is admitted. It does the same on
`caps[7]`, and with that share full a watch on `caps[11]`, a class SEND of the `serial` class seeded
apart, is admitted. The DMA confinement phase waits on a `WATCH_CLASS` watch on `caps[9]`, for as
long as the system makes progress, until devmgr serves the
[`test-dma`](../drivers/test-dma/README.md) fixture, which devmgr binds to QEMU's `edu` device
(attached by `--test-devices` on both architectures) by its declaration at `SET_DRIVERS_DIR`, and
asserts it is served; it then asks the driver to probe: a copy through a mapped page must arrive,
and where an IOMMU confines the device a copy to the page's device address after its unmap must not
reach the page, and devmgr must have taken an IOMMU fault for the device at that address. The
probe's reply carries, from devmgr's `DMA_FAULTS`, the confinement flag, the count of faults devmgr
took for the device, which must be above the reply's count from before that last copy, itself no
lower than the count of the probe before, and the latest faulting address, which must be the page of
the unmapped address. Without an IOMMU it checks the mapped copies only and requires no fault. The
DMA gate phase (`devmgr_dma_gate`) asks the fixture for a copy of its SEND on devmgr's DMA endpoint
(`DMA_SEND_COPY`), and requires devmgr to refuse through it an unknown label and requests with a
word or a cap too few or too many, their caps deleted; it requires the same of the fixture's own
gate, through its SEND. The registry gate phase (`devmgr_registry_gate`) requires the same of
devmgr's registry endpoint, through `caps[3]` and through the `serial` class SEND `caps[7]`, and the
IOMMU gate phase (`iommu_gate`) of the receive loop both IOMMU drivers run
(`iommu_core::service::serve`), on an endpoint of svctest's own, since devmgr alone holds a SEND on
a driver's. The MSI delivery phase queries the same fixture the same way and asks it to have the
`edu` device raise its interrupt (`INTERRUPT_PROBE`): the fixture must hold the device's MSI vector,
which devmgr gives a declaration that asks for MSI and DMA, not its wired line, and the message must
reach the fixture's notification within `INTERRUPT_WAIT_MS`, with or without an IOMMU. The MSI forge
phase (`devmgr_msi_forge`) asks the fixture for `MSI_FORGE`: where an IOMMU confines the device and
the fixture holds an MSI vector, the device's DMA engine writes the fixture's own message (read with
`SYS_CAP_INFO`) to its own address, which must reach the fixture's notification, then to a forged
address, which must not. On riscv64 the forged address is the interrupt file page beside the
target's, which the device's domain does not map, and devmgr must count one more IOMMU fault for the
device, at that page. On x86_64 the own message is remappable and the forged address is a remappable
message naming handle `0xFFFF`, which no remapping table entry holds; QEMU records no requester id
for a fault the DMA engine's write raises, so devmgr cannot attribute it and the check is
non-delivery, not an attributed fault. An unconfined device makes no forged write. The MSI churn
phase asks the fixture for `INTERRUPT_CHURN`: while a thread of the fixture has the device raise its
MSI in a loop, the fixture deletes the `Interrupt` cap bound to it, and then the bound
notification's last cap and the binding's cap; after each case a spare copy it binds to a new
notification must receive the device's interrupt, the fixture must hold MSI, and the loop must have
raised. The IOMMU driver restart phase (`devmgr_iommu_restart`) has the fixture start a DMA stream
(`DMA_STREAM_START`): a page of its memory stays mapped for the device while a thread of the fixture
copies through it in a loop. Where an IOMMU confines the device, the phase waits for at least eight
rounds, kills the IOMMU driver through the debug authority, and waits for a new instance of it and
for the line devmgr logs when it restarted the driver, read from logd's history, which must report
at least two mappings installed again and one hold released. Before the kill svctest maps a page of
its own for the same device through a copy of the fixture's DMA endpoint (`DMA_SEND_COPY`) and
revokes the page's cap; the page must refuse to back a kernel object until its `DMA_UNMAP` on the
new instance, since devmgr holds it, and back one after. The stream must then make further rounds
with none failed, at the same device address, and with the device's fault count unchanged; the
fixture's DMA probe and interrupt probe must pass as in the phases above, and a read of the
bootstrap bundle's header from the root filesystem must succeed. Without an IOMMU confining the
device the phase is skipped. The DMA mapping bound phase (`devmgr_dma_mapping_bound`), before it,
sends `DMA_MAP` of one page through the copy of the fixture's DMA endpoint the DMA gate phase uses
until devmgr refuses `TOO_MANY_MAPPINGS`, at the bound for one device (`MAX_MAPPINGS_PER_DEVICE`) on
top of the fixture's own, and withdraws each mapping. The no-answer phase
(`devmgr_iommu_no_answer`), after it, attaches to the IOMMU driver, whose threads must be its
receive loop, its log sender and its fault poll, and suspends them, so it answers nothing and does
not die, and asks for the DMA probe: devmgr must destroy the driver at its answer bound
(`iommu_labels::IOMMU_ANSWER_TIMEOUT_MS`, 30 s), restart it, and serve the probe's mapping on the
new instance, under another badge, with the MSI still delivered. Without an IOMMU confining the
device both are skipped. The MSI release phase takes a copy of the fixture's `Interrupt` cap
(`INTERRUPT_COPY`) and of its registers' `Mmio` cap (`REGISTERS_COPY`), derives over 600 more from
each, more than two calls of `SYS_CAP_REVOKE` end, and sends `FIXTURE_EXIT`, after which the fixture
leaves its interrupt raised and exits; the phase polls `caps[9]` until devmgr answers `WITHDRAWN`,
then waits until no copy is left, and for a new line of devmgr's in logd's history that says what
became of the fixture's memory, and asserts `system_ram == kernel_reserved + pool_total`. devmgr
releases the device, which frees the message-signaled target it minted for it, on its control thread
after the last copy's end, and no request svctest makes observes the release end, so the
`ram_accounted_identity` phase that ends the run asserts the identity again after it. The release
phase runs last of the phases that use the fixture, since no fixture serves the class again in that
boot. The `fs_block_faults` phase spawns a fatfs of its own from `/system/services/fs/fatfs` through
procmgr, delivers it a block endpoint a thread of its own serves from a RAM FAT16 volume, and tears
it down with `DESTROY_PROCESS`. Its first case checks from the block server's log of writes that a 4
KiB `FS_WRITE_MEMORY` over consecutive clusters is one `BLK_WRITE_REGION` of its sectors, and that a
run write the server drops fails the write and leaves the run's cached sectors as they were. Later
cases drop the data write, the FAT link or the directory-entry write of an `FS_WRITE` that takes a
cluster and read the volume's FAT: the cluster must be free again, unless the entry reached the
device (the write then succeeds) or cannot be read back (the cluster stays claimed). An `FS_WRITE`
far past a file's end must be answered `EXTENDED` until one request can fill the gap, and a block
reply that carries a capability must fail the write that got it. A later case mounts a second driver
on a volume the first one wrote and fails the read of a directory's sector: `NS_LOOKUP` and
`NS_READDIR` must answer `IoError`, and `FS_REMOVE`, `FS_RENAME` and an `FS_CREATE` that opens an
existing file `IO_ERROR`, never an absent name, the end of the listing, or a new entry. Its last
cases end their driver themselves, each observed through an event queue bound to the driver's main
thread: the block server revokes every capability derived from its endpoint, two more drivers, each
on a volume of its own, take `FS_UNMOUNT`, and a fourth loses its service endpoint as vfsd ends a
driver it cannot use and must exit at its next receive; a fifth's mount, on a device that refuses
its region registrations at its region bound (`REGION_LIMIT`), in the reply or, for another driver,
by signal, fails with `LIMIT`, and one whose device dies before it has mapped the driver's region
ends that wait and fails with `IO_ERROR`, the driver exiting. Another, spawned with a node handle to
its budget node (`CREATE_NODE_HANDLE`), as every driver of the phase is, has its max set below its
usage, so memmgr refuses the driver's own memory: its first `FS_SESSION`, whose session index cannot
have its first page, must be refused `TOO_MANY_OPEN` (a bound of the driver, however the index would
be funded) with the driver still serving, and the same request must succeed once the max is lifted.
A last case, on a partition whose length is no multiple of a cache page's sectors, reads a file on
the volume's last clusters through `FS_READ_MEMORY` and inline and writes its last sector: from the
block server's log of reads, each fill of the page holding those sectors reads up to the partition's
end, past which the server refuses a request. The RAM disk models a volatile write cache: every
request that changes the volume must leave it empty once answered, no write of the volume's
structure may pass an earlier write still in it, a write in place whose flush fails must be answered
`IO_ERROR`, and a disk that offers no flush must be asked for one once and served on. The
`fs_pressure_release` phase before it starts a fatfs the same way, reads a file twice, drives
memmgr's level to `Low` and back as `memmgr_pressure` does, and checks from the block server's log
of reads that the driver gave back every idle cache page but the few it keeps, with its children's
charge falling to match and memmgr's pool total unchanged, and from the usage of the session's node
that it gave back the page the session kept for its next read. The `fs_run_fill` phase after it
starts fatfs the same way four times on one volume: from the block server's log of reads, a
sequential `FS_READ_MEMORY` scan of a file fills runs of more than a page and at most
`fat_parse::RUN_PAGES` pages, and a read off the sequence fills one page; a scan whose first run
read the device fails is served by its page's own fill (a run of one page through the run buffer's
region), and later misses of the scan fill runs again; then an open whose chain cursor stands deep
in the file reads the file's new bytes after a truncate and rewrite give the file the same first
cluster and different later links. The FS, namespace, and procmgr phases read
`/system/tests/data/test.txt` on the root volume; the FS phases also read the build-synthesised
`/data/owners/svctest/large.bin`, and write their scratch files under `/data/owners/svctest/`;
`fsbench`, spawned by the `fs_crossover_bench` phase, reads the build-synthesised
`/system/tests/data/bench.bin` and creates, rewrites and removes the scratch file
`/data/owners/svctest/fsbench-write.bin`. svctest's cwd is `/data/owners`. The vfsd unmount phases
hold `/data/owners/svctest/large.bin` open twice across an unforced and a forced unmount of
`/data/owners`, and a `stale-map-child` maps a page a read of it lends. While the data partition is
unmounted, `/data/owners` is vfsd's empty synthetic directory: `/data/owners/svctest` is not found,
though the root volume of the services image carries a decoy copy of it, no spelling of the file's
path that the root volume's FAT driver would match (another case, a trailing dot) resolves, and
`/data` lists `machine` beside `owners`. A `MOUNT` of the free data partition at `/data`,
`/data/machine` and `/data/machine/log`, and at paths that spell `data`, `owners` or `machine` in
another case or with a trailing dot, is refused `TABLE_FULL`. The phases then mount the data
partition over `/system/config/svcmgr/tests`, the root filesystem's directory of svctest's own
recipe, read `svctest/large.bin` there, find the root filesystem's directory under it by no other
spelling and `tests` listed once beside `services`, and after unmounting it read
`/system/config/svcmgr/tests/svctest.svc` through the fall-through again. Last, they mount it at
`/svctest-unbacked/dir/data`, below directories the root filesystem lacks, which list the mount
alone and are not found once it is unmounted. The `vfsd_driver_death` phase holds
`/data/owners/svctest/large.bin` open and kills the data mount's fs driver (found by its name
`fatfs:/data/owners`) through a debug attach `RESTART_BURST` times; the first time a worker thread
ends the driver with exit code 43 and its main thread then exits with 44 (`phases/thread_exits.rs`),
and vfsd's line about the death must carry the reason of code 43, the process's, which procmgr's
relay gives. Each time vfsd restarts the driver, a new `fatfs:/data/owners` is listed, the file
reads again by its path and is never not found, and the open file is stale. A session of the
`operator` profile, opened before the first kill, finds `files` through its view's root after the
first restart, a directory on which `system` does not resolve, so its view service walked to the
owner's storage again through the session's vfsd root. One more kill finds the restart budget spent:
vfsd tears the mount down, `/data/owners` is its empty synthetic directory again, with
`/data/owners/svctest` not found and no decoy spelling resolving, and a fresh `MOUNT` at
`/data/owners` succeeds on the same disk. They mount `/data/owners` again and set svctest's cwd to
it before they end. The `vfsd_namespace_stray_caps` phase after them mounts the data partition over
`/system/config/svcmgr/tests` in place of `/data/owners`, sends requests carrying caps through
vfsd's synthetic `/system/config`, and mounts `/data/owners` again and sets the cwd to it before it
ends. The `vfsd_undelivered_lookup_caps` phase spawns a child whose `CSpace` cannot take a cap,
which makes more fall-through lookups on the system root than vfsd's `CSpace` has free slots, each
reply failing its transfer, and then requires vfsd to answer svctest's own fall-through lookup with
a node cap. When a storage statement is staged (`mkdisk --split-data`, which names the data
partition on the disk at the second disk's slot for `/data/owners`), the data role at any other path
resolves on the boot disk, which carries none: the unmount phases make neither the refused mounts
nor the mount over `/system/config/svcmgr/tests`, the `vfsd_namespace_stray_caps` phase is skipped,
and the mounted-partition phase expects `NO_MOUNT` where it otherwise expects `TABLE_FULL`. The
procmgr app phases, `procmgr_app_read` (`READ_APP_FILE`) and `procmgr_app_create` (`CREATE_FROM_APP`
and `QUERY_IDENTITY`), take the apps of the fixtures test set from `/system/tests/apps`
(`svctest_fixtures::apps`; [xtask/README.md](../../xtask/README.md) § Apps and sets), each named by
its row in the set, whose program is `program-modes` in its `app` mode
([services/fixtures/program-modes/README.md](../fixtures/program-modes/README.md) § app): the
identity, interpreter, script, hidden, second, agents and prefixed apps, and the refusal fixtures
(`svctest_fixtures::apps::APP_FIXTURES`). Each phase creates or reads every refusal fixture and
checks procmgr's answer: `test.seraph.refuse.below-floor`, a seal below the system floor, loads and
reports its identity; `test.seraph.refuse.changed`, `.missing` and `.length`, a changed, missing or
longer file, and `test.seraph.refuse.sub-listing`, a sub-listing that differs from its reference,
are refused `FILE_MISMATCH`; `test.seraph.refuse.changed-shared`, a changed file whose line names
the body the identity app's executable has, is refused `FILE_MISMATCH` when its file is read, by
`READ_APP_FILE` and by a create with `CREATE_PRIVATE_IMAGE`, and, once a create of the identity app
has procmgr retain that body, is created and runs it, twice over
([services/procmgr/README.md](../procmgr/README.md#image-sharing) § Image Sharing, Retained bodies);
`test.seraph.refuse.wrong-seal-hash` `SEAL_MISMATCH`; `test.seraph.refuse.wrong-pin`,
`.wrong-identifier` and `.line-role`, a seal under another root, of another identifier or with a
line of another role, and `test.seraph.outside`, `test.seraph.prefixed.group` and
`test.seraph.elsewhere.key`, an identifier, a group or a signing key's prefix outside the prefix of
the intermediate that signed the seal, `SIGNATURE_REFUSED`; and `test.seraph.refuse.interp-unnamed`
and `.interp-unmarked`, an interpreter triple the set does not name and one naming an entry its seal
does not mark `interpreter`, are refused `INTERPRETER_REFUSED` at the create, which reads the
interpreter, and read back by `READ_APP_FILE`, which does not. A build identity without the fixture
chain's keys packs none of the apps that chain signs, and the phases log each one skipped by name.
Each record `QUERY_IDENTITY` answers in `procmgr_app_create` carries the system scope and a nonempty
label, the boot store holding the fixtures set's root. `procmgr_app_create` also checks procmgr's
session creator (§ Session creator of [procmgr's IPC interface](../procmgr/docs/ipc-interface.md)):
`CREATE_FROM_APP` with the session-creator flag, and `CREATE_FROM_FILE` and `CREATE_PROCESS` with it
from svctest, a badged creator, are refused `INVALID_ARGUMENT`; a `CREATE_PROCESS` of the
`spawn-target` program from a memory grant, sent through the relay of a `job-leader` session, is
refused `SIGNATURE_REFUSED` and makes no child (`phases/job_leader.rs`); the leader of a
`job-leader` session, the hidden app's hidden entry, which procmgr refuses from svctest and sessiond
starts on its session creator, reports that identity. A process an app's entry made starts only once
its view is committed (§ Label 50 of procmgr's IPC interface), which only the session creator's
holder reaches, so the app phases start every app child in a session, as an app starts
(`src/phases/job_leader.rs`). Each opens a session of the services layer's `job-leader` profile
(`rootfs/system/config/sessiond/tests/job-leader.profile`), whose leader, the fixtures set's hidden
entry running program-modes with no argument
([services/fixtures/program-modes/README.md](../fixtures/program-modes/README.md) § job leader),
binds the socket `job-leader` in its view's `/runtime`. svctest takes the session's view root
through sessiond's `HOLD_ROOTS`, connects to the socket, and sends its procmgr requests through it:
the leader makes each as its own and has the session's view service launch the child of a create
before it answers (`JOB_BADGE`, `LAUNCH_VIEW`;
[services/viewd/docs/launch.md](../viewd/docs/launch.md)), so svctest starts the child through its
launcher handle. Each create of the leader starts a job, sessiond marking the leader a job root; a
child that is to be one process alone is created through a host, a job's first process the leader
launched running the `app` mode's `host` operation, which relays in the same way and launches each
child into its job. A child runs in its launch view: its app's tree as its bundle and its job badge
as the granted entry `viewd.job`, through which a child that creates apps launches its own children;
it calls svctest, its creator, for the store directories it creates from, and creates a program of
its own app from its bundle, once svctest has had procmgr verify other apps' seals until its seal
cache holds no root of the app's seal (`app_read::evict_seal_cache`). The second app's entry, whose
seal lists its files in sub-listings, and the interpreted entry are created too from the apps' trees
in the session's view (`/apps/<identifier>`), with the cache cycled the same way, so that procmgr
reads each seal from the view service's tree; the interpreted entry's create is made while svctest's
own create holds the other of procmgr's places for the senders other than the fatal services (a file
server of svctest's holding procmgr's `FS_SESSION` for 2 s), so the view service's verification of
each seal at its tree's first reach is refused `BUSY` until the hold ends, and the create must
succeed after it. `procmgr_app_create` then checks that a start before the commit is refused
`VIEW_PENDING`. The view service refuses the host's launch of svctest's own child, of a child
launched already and of a started child `NOT_ADMITTED`. Last, a child run with `granted viewd.job`
finds its job badge in its own granted table, which svctest never held, has the view service answer
it, and reads its app's manifest through its bundle. The `job-leader` profile sets `unsealed = yes`,
so sessiond marks the session's tree unsealed (`TREE_UNSEALED`). `procmgr_app_create` starts a
second host from the agents app, whose entry carries `runs-unsealed`, and relays through it a
`CREATE_UNSEALED` of the `program-modes` file, which no seal lists (§ Label 62 of procmgr's IPC
interface; `src/phases/app_agents.rs`): procmgr answers the agent's identity on its launcher as the
agents app's, flagged `IDENTITY_AGENT`, the view service refuses the host's launch of it
`NOT_ADMITTED` and the identity app's host's install of its own view on it `NOT_INHERITABLE`, the
host installs its own launch view on it through the relay's `RELAY_INHERIT` order (`INHERIT_VIEW` on
its `viewd.job`), which the view service answers `SUCCESS`, svctest starts it, and the agent,
running `identity ... agent`, finds that identity and the path its creator walked in its
`ProcessInfo`. The create is refused `UNAUTHORIZED` from svctest, from the identity app's host,
whose entry does not carry the attribute, from the leader, a job root whose entry carries it, and
from a host of the agents app in a session of the `job-leader-sealed` profile, the same session with
its tree left unmarked; on the agent's launcher handle by the request gate; for a size of no bytes
or past `READ_VERIFIED_IMAGE_MAX`, `INVALID_ARGUMENT`; and, before the create procmgr serves, of a
copy of the file whose last segment states more pages in memory than `IMAGE_PAGES_MAX`,
`INVALID_ELF`. `procmgr_interrupt` (`INTERRUPT`, `TAKE_EVENTS` and `EXIT_AS`) creates the identity
app with the `spin` and `job` operations of the same mode through a `job-leader` session's host,
with `procmgr_app_create`'s launcher and job-control handles, and checks each default on a process
with no handler, a handler's upcall and its queued events, an interrupt across a stop, the queue's
overrun, a stated end, and the gate's refusals. `procmgr_jobs` has a `job-leader` session's leader
create two jobs, each a `first` operation that creates a program of its own app and the identity
app's entry, and checks that sessiond's stop endpoint lists the two jobs of the session under two
keys (`LIST_CANDIDATES`), that a `STOP` or a `CONTINUE` on one job reaches its processes and its
observer and nothing of the other job, the leader still answering, also once the job's first process
has exited, that `STOP_CANDIDATE` ends a job, its observer posted the job's end, and its observer
bound without `OBSERVE_TRANSITIONS` on a queue of one entry posted that end alone past the verbs
before it, and answers the ended job's key and a key of an earlier listing `NO_CANDIDATE`, that
`DESTROY_PROCESS` on a handle naming the other job ends it, and that the request gate refuses
`LIST_JOBS` on the launcher of each job's first process. `procmgr_destroy_share` starts three
children of svctest that each hold 800,000 capabilities and, in a job of a `job-leader` session, 16
processes that compute without a syscall, destroys the children one after another and then the job,
and checks that every destroy was answered before the first child's end was posted, and that every
process of the job was stopped before the last child's end was, on a machine of one CPU too, since a
teardown's release runs in the fair class, below the measuring thread; it logs when each came.
`procmgr_trust` (`OPEN_INDEX`, `READ_MEMBER` and `CLOSE_INDEX`; § Label 54 to § Label 56 of
procmgr's IPC interface) opens the test statement under `/data/machine/config/`
(`svctest_fixtures::statements`; [xtask/README.md](../../xtask/README.md) § Apps and sets) under the
build root's pin among another, checks the `sequence` and the pin the reply carries, reads the
machine set back through the handle, and checks the refusals of a name the index does not hold
(`NOT_IN_INDEX`), of a name that is not a relative path (`INVALID_ARGUMENT`), of the statement under
another pin alone (`NOT_ADMITTED`), of the unsigned statement under `/system/tests/statements/`
(`SIGNATURE_REFUSED`), and of a third handle (`LIMIT`). Under `local` (`INDEX_ADMIT_LOCAL`) with no
pin it opens the statement the machine local test root signs, which the image's trust request enrols
marked `MACHINE_LOCAL`, and checks that the verifier procmgr names is the pin its one file states,
not the build root's, and that the file reads back under it; the same statement signed by the
build's key is refused under `local` alone (`NOT_ADMITTED`) and opens under `local` and the build
root's pin. The statement's machine app, sealed by the machine root alone, is refused
`SIGNATURE_REFUSED` on svctest's own procmgr cap. A closed handle is refused `INVALID_BADGE`. An
image without the test statement, whose identity holds no machine test root, skips the phase. The
sysroot placement of all of these is listed in [docs/testing.md § Sysroot
layout](../../docs/testing.md#sysroot-layout).

The sleep phase (`devmgr_sleep`), which runs once the `test-dma` fixture and each one `BIND_DRIVERS`
bound are gone, takes the whole device phase of a system sleep, with no sleep in it
([docs/power-management.md](../../docs/power-management.md#devices) § Devices). It checks that
devmgr takes the steps on the `devmgr.sleep` seed alone and none out of order. It then sends
`SLEEP_STEP`, with a delay after which the machine is to wake, to the last one, and ends the phase
with `WAKE_STEP`, which devmgr takes on a machine that did not sleep, once more than a restart
budget admits in its window, so a start that was charged fails it, and one time more with
`ABORT_STEP`. Each time devmgr must have withdrawn the serial, input and hwrng drivers, and the
framebuffer one where one runs (a headless boot logs a skip), and serve each again at a later
ordinal of its class, and the block and RTC capabilities from before must still reach drivers that
serve. The RTC driver's lines, read from logd's history, must say each time that it set its alarm,
and when it was resumed what the clock holds of it: no match for a delay of an hour, and for one of
a second, which the phase waits out, a match with its line signalled, which only the interrupt does
while no CPU stops. A thread asks the serial driver to see writes of no bytes leave its UART until
the driver is withdrawn, so the driver is at its registers then, and logd's history must hold no
crash report that begins in the phase and names a driver that ended in it.

Another thread writes a file on `/data`, syncs it, reads it back and reads a part of a file of the
root filesystem, round after round, so the block driver suspends with requests under way. Each round
must succeed with the bytes it wrote, no more than the one under way may end while the disk is held,
and a whole one must end after each phase. Between the last step before the sleep and the next, the
driver's answers on the whole-disk capability are read: the geometry, a partition's registration and
its retirement succeed, and a read through a region, with the region's state, is answered
`REGION_PENDING` and changes no memory. After the phase the region reads the pattern that was
written to the disk before it. The serial driver is away meanwhile, so the phase asserts nothing
before its end, and what it logs reaches the console once that driver is back.

The `vfsd_held_disk` phase opens one more device phase after it, keeps it at its last step before
the sleep for 65 s, longer than each bound a client puts on its files, and aborts it. Meanwhile it
sends devmgr a step out of order every 30 s or sooner, which devmgr refuses and counts as the owner
heard. A thread for the root filesystem and one for the data partition each write and sync a file
without end, so both drivers wait for the disk. Two lookups through vfsd's root, one through a
session's root and a `PATH_ROOT` of that session are sent then, and an unforced `UNMOUNT` of the
data partition and another `PATH_ROOT` 30 s later, since the `UNMOUNT` hides the partition from the
other clients while it waits. Each must be answered after its bound has passed as it would be with
no phase: the lookups find the directory, the roots are minted, and the `UNMOUNT` is refused `BUSY`
with the open file counted, the driver the same process and both files whole. With sessiond's
request they are one more than vfsd lets into a phase, so at least one must be refused `BUSY` first;
it is sent again until it is served. A lookup of `/esp`, which asks no driver, must be answered
within 5 s one second after the others were sent and again when their bound has passed. devmgr must
answer `QUERY_DEVICE_PHASE` with an open phase in it and an ended one after it
([namespace-composition.md](../vfsd/docs/namespace-composition.md#a-held-disk) § A held disk).

Each other client of a filesystem driver has an operation to do in the same phase, which must
succeed and must have waited past its bound
([docs/power-management.md](../../docs/power-management.md#what-a-client-sees) § What a client
sees): procmgr creates `spawn-target` from a file node looked up before the phase; a `Command` spawn
runs it by its path; sessiond opens a session, whose leader then echoes; a running session's view
reads a block of an app's file; another session's view resolves a file of an app it had not reached,
which walks to the app's store, has the seal verified and reads it; svcmgr, when the staged set
declares `crasher-worker`, restarts it after a fault taken in the phase; and crashd writes the core
of a `crashme` that faults in the phase, checked as `crashd_cores` checks one. A lookup vfsd answers
`Held`, to keep its last namespace thread free, is made again. The disks are held longer than
crashd's 60 s on a core, the longest bound of all.

On a machine whose `hwrng` driver is the TPM's, the `device-sleep` role takes the same phase and
abort, and then reads the driver ([docs/testing.md](../../docs/testing.md#tpm-tpm-case) § TPM). It
waits for that driver to start as a phase does ([Waits on the system](#waits-on-the-system)),
through a `logd.query` seed of its own recipe.

The swap sleep phase (`swap_sleep`) takes the same phase over a system short of memory
([memmgr Memory Pool](../memmgr/docs/memory-pool.md#disk-tier) § Disk tier, **A system sleep**). It
first requires each process a wake runs through, memmgr and procmgr apart, to be a node of the
system reserve, by its attach flags. It has swapd write chunks of the `swap-fixture` child's region
to disk, restores every other process's chunks, and takes every step before the sleep. The hog then
holds the level at `CRITICAL` at the growth floor, with oomd suspended so that it stops nothing. The
phase requires that swapd takes one slot and that the free slots and the bytes on disk then stay as
they are, that the child's read of a chunk on disk stays unanswered, and that procmgr, svcmgr,
devmgr, vfsd, pwrmgr and acpid answer a request meanwhile. It takes the steps after the wake with
the level still at the floor, so the IOMMU driver starts from the reserve. The child's read must
then be answered, its whole region read its pattern, and every process that ran at the start run
still but the drivers devmgr withdrew. A round in which devmgr ended the phase, because no step came
within its bound, shows nothing and is made again, three times at most.

The refused sleep's phase (`system_sleep_abort`), which runs after those, asks pwrmgr for a sleep
that the kernel refuses, by the same cause on both architectures
([docs/testing.md](../../docs/testing.md#refused-sleep-svctest-cells) § Refused sleep). It suspends
acpid's threads through the debug authority and sends a `SUSPEND` with a delay of 1 s. pwrmgr takes
the devices down and then waits for acpid. 4 s after the RTC driver's line in logd's history says
that the alarm is set, the phase lets acpid go on: the alarm has passed by then, its line owes an
acknowledgement, and the kernel refuses the call. pwrmgr must answer `INTERRUPTED`, with no more
time gone by the clock than by the monotonic clock. acpid's line must say that it had prepared the
sleep, and the RTC driver's that it found the alarm passed and its line signalled. The drivers, the
capabilities from before and the files are checked as in `system_sleep`, and the IOMMU driver must
be the one from before and have set no unit up anew.

The machine's sleep phase (`system_sleep`), which runs last of these, puts the machine to sleep
through pwrmgr's `SUSPEND` and has the clock's alarm wake it 20 s later
([docs/power-management.md](../../docs/power-management.md)). The launch must offer a sleep (`cargo
xtask run --suspend`); without one the phase fails, naming the flag. A second `SUSPEND`, sent once
the device phase is open, must be answered `BUSY`. That the machine slept is read from its clocks:
the time of day the RTC driver reads must have moved on by at least 3 s more than the monotonic
clock, which stands in a sleep. logd's history must hold the RTC driver's lines, the alarm set and
then the driver back, and acpid's, the events held and then handled again, each in that order; the
order between the two is not checked, since the driver's log sender does not keep it. No line of a
power button press may be among them. Every driver devmgr withdrew must be served again and none may
have crashed, the block and RTC capabilities from before must still reach drivers that serve, and a
thread that writes, syncs and reads files as in `devmgr_sleep` must lose no byte. The wall clock
must be read again ([`wall_clock.rs`](src/phases/wall_clock.rs)): `SystemTime::now()` must lie
within 2 s of two reads of the RTC around it, and logd's history must hold a notice of the wall
clock since the sleep. The next IOMMU driver must log that it set its units up anew, and on x86_64
their interrupt remapping table too, and no interrupt may be refused for want of a remapping entry.
A machine without an IOMMU skips that check in both phases. Before the sleep the phase has swapd
write chunks of the `swap-fixture` child's region to disk, as `swap_sleep` does: the bytes on disk
and the free slots must be the same after the wake, and the child then reads each page back with its
pattern, after which none is on disk. On a machine without a power button, QEMU's riscv64 `virt`,
the phase first asks for a sleep without a delay, which nothing would end: it must be refused
`NO_WAKE_SOURCE` with the devices brought back. A machine with a button would sleep then, which the
`shutdown` case tests ([docs/testing.md](../../docs/testing.md#power-button-shutdown-case) § Power
button).

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/testing.md](../../docs/testing.md) | Harness model, reporting marker, sysroot layout, gating, cross-harness conventions |
| [docs/process-lifecycle.md](../../docs/process-lifecycle.md) | Process startup, `ProcessInfo` handover, process death |
| [Service Definitions](../svcmgr/docs/service-definitions.md) | `.svc` recipe keys, including `seed` resolution |
| [svcmgr IPC Interface](../svcmgr/docs/ipc-interface.md) | `HANDOVER_COMPLETE` and `PUBLISH_ENDPOINT` and their authority badges; `QUERY_ENDPOINT` and its seed-only refusal |
| [services/pwrmgr/README.md](../pwrmgr/README.md) | pwrmgr `SHUTDOWN` and its authority badge |
| [services/drivers/test-dma/README.md](../drivers/test-dma/README.md) | `edu` DMA and MSI test driver behind the DMA confinement and MSI delivery, forge, churn, and release phases |
| [services/drivers/test-fault/README.md](../drivers/test-fault/README.md) | Fault-injection driver behind the on-demand-bind phase |

---

## Summarized By

[Testing](../../docs/testing.md),
[services/drivers/test-dma/README.md](../drivers/test-dma/README.md),
[services/drivers/test-fault/README.md](../drivers/test-fault/README.md),
[services/fixtures/fsbench/README.md](../fixtures/fsbench/README.md),
[services/fixtures/program-modes/README.md](../fixtures/program-modes/README.md),
[services/fixtures/stdiotest/README.md](../fixtures/stdiotest/README.md),
[services/logdisk/README.md](../logdisk/README.md),
[services/pwrmgr/README.md](../pwrmgr/README.md),
[`.svc` Service Definitions](../svcmgr/docs/service-definitions.md)
