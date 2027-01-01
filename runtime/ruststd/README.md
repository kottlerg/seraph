# ruststd

Rust standard library platform layer for Seraph (`std::sys::seraph`).

This is the OS-specific backend that allows Rust's `std` to work on Seraph.
It implements the platform interface that `std` requires — threads, I/O,
filesystem, process management, time — using Seraph's native IPC and
syscall interfaces.

ruststd is shipped as an overlay over the upstream Rust source tree;
Seraph-specific files live under `src/sys/<area>/seraph.rs` and `src/os/seraph.rs` in the
overlay. The build pipeline applies the overlay onto a vendored
`library/std` checkout per
[`docs/build-system.md`](../../docs/build-system.md).

One overlay lists `seraph` among std's recognised target OSes (in
`library/std/build.rs`), so this `std` is built as a normal stable crate
rather than `restricted_std`-gated. Downstream seraph bins therefore consume
`std` with no `#![feature(restricted_std)]` opt-in (see
[`docs/build-system.md`](../../docs/build-system.md)).

---

## Source Layout

```
ruststd/
├── README.md
├── argv-env/                   # `ruststd-argv-env` crate: pure, host-tested argv/env
│   └── src/                    #   blob parsers and the spawner's window fill (lib.rs), and
│                               #   an app's spawn routes, working-directory names and
│                               #   compatibility variables (app.rs); also a
│                               #   rustc-dep-of-std dep of overlaid std
├── death-queues/               # `ruststd-death-queues` crate: pure, host-tested death-queue
│   └── src/                    #   growth policy and thread-reaper slot registry; a
│                               #   rustc-dep-of-std dep of overlaid std (not re-exported),
│                               #   and the policy shared/death-set follows for services
├── fs-sessions/                # `ruststd-fs-sessions` crate: pure, host-tested lookup of
│   └── src/lib.rs              #   the filesystem session table (which session serves a node
│                               #   cap, which entries are dead); a rustc-dep-of-std dep of
│                               #   overlaid std
├── heap-fit/                   # `ruststd-heap-fit` crate: pure, host-tested placement and
│   └── src/lib.rs              #   release rules of the byte heap (where a request lands in a
│                               #   free block, what stays free, which chunks of the committed
│                               #   growth a free trims or discards); a rustc-dep-of-std dep
│                               #   of overlaid std
├── pool-funding/               # `ruststd-pool-funding` crate: pure, host-tested funding
│   └── src/lib.rs              #   policy of the page-table and `CSpace` growth pools (a
│                               #   top-up's donations and outcome, the map retry after an
│                               #   exhausted pool); a rustc-dep-of-std dep of overlaid std
├── spin-wait/                  # `ruststd-spin-wait` crate: pure, host-tested contended-wait
│   └── src/lib.rs              #   policy of the overlay's spin mutex and of a parking wait
│                               #   with no Notification (spin, then sleep); a
│                               #   rustc-dep-of-std dep of overlaid std
├── patches/                    # upstream library/std patches applied during overlay assembly
└── src/                        # std PAL overlay, copied into vendored library/std at build time
    ├── os/
    │   └── seraph.rs           # std::os::seraph surface (startup info, caps, cwd)
    └── sys/                    # std::sys::seraph backends, one directory per area
        ├── alloc/              # byte heap (the platform allocator behind std's allocators)
        ├── args/               # std::env::args — consumes argv_env field walks
        ├── env/                # std::env::{var,vars,…} —
        │                         consumes argv_env::{next_field,split_key_value}
        ├── fs/                 # filesystem over the namespace protocol
        ├── pipe/               # stdio pipe backing
        ├── process/            # process spawn
        ├── random/             # std::random and HashMap seeds over SYS_GETRANDOM
        ├── reserve/            # page-reservation surface
        ├── stdio/              # stdout/stderr
        ├── sync/               # mutex / rwlock / once / condvar / thread parking
        ├── thread/             # thread spawn, join, and spawn-time priority
        └── time/               # monotonic and system clocks
```

---

## Process Entry and `StartupInfo`

A std-built binary's ELF entry is `std::os::seraph::_start` (`src/os/seraph.rs`). It takes the
address of the read-only `ProcessInfo` page from the entry register and exits with a voluntary
startup-failure code (`STARTUP_FAIL_BAD_ABI`) when the page's version is not `PROCESS_ABI_VERSION`.
It then reads the top of its user half once (`SystemInfoType::UserVaTop`, exposed as
`std::os::seraph::user_va_top()`), which sizes the heap and reservation-arena zones
(`process_layout::growth_zones`), registers the IPC buffer, builds `std::os::seraph::StartupInfo`
from the page, wires stdio, the log and service-registry caps, and the namespace caps, sets the
level `seraph::log!` filters at from the env blob's `SERAPH_LOG` entry
([logd IPC interface](../../services/logd/docs/ipc-interface.md) § Levels), and, when the
page carries a memmgr endpoint, bootstraps the heap against memmgr (exiting with `STARTUP_FAIL_HEAP`
if that fails), registers the process for memmgr's memory-pressure signal, and takes the `CSpace`
slot reserve ([§ CSpace slot headroom](#cspace-slot-headroom)), and, when the page carries a
pager and the image is `ET_DYN`, registers the main-thread stack's demand-growth range
([§ Bootstrap-cross-boundary VAs](#bootstrap-cross-boundary-vas)). Last it runs the
rustc-synthesised `main`, which drives `std::rt::lang_start` and the binary's idiomatic `fn main()`;
when `main` returns, `_start` sends `FS_CLOSE` for every open of a `File` dropped past its thread's
call deadline (§ Call deadline), then for every `std::fs::File` still open, each group within
`KEPT_CLOSE_DRAIN` (50 ms) as a whole, so an exit does not wait on a driver that does not answer,
and leaves an open whose close did not fit to its session's end; it then closes the stdio pipes, and
exits the process with its return code. `std::process::exit` runs the same two steps before its exit
syscall, so the fs driver drops the opens of `File`s the process never drops
([services/fs/docs/fs-driver-protocol.md](../../services/fs/docs/fs-driver-protocol.md) § Label 18).
A crash or a kill runs neither, and sends no `FS_CLOSE`. Each open is made in the process's session
with its driver, whose liveness cap the process's `CSpace` takes with it, so the driver releases
such an open when it ends the session at the sweep memmgr's signal of the process's death starts (§
Filesystem sessions).

`std::os::seraph::StartupInfo` is std's own type, not a re-export of `process_abi::StartupInfo`
(which only memmgr's bespoke runtime constructs); a binary reads it through
`std::os::seraph::startup_info()`, or `try_startup_info()` where `_start` may not have run. It
carries the fields of the process-abi type plus three that `ProcessInfo` delivers and that type
omits: `sched_control_cap`, `initial_priority`, and `log_send_cap`. The `ProcessInfo` layout and
its version gating are defined in [abi/process-abi/README.md](../../abi/process-abi/README.md).

`std::os::seraph::process_info_va()` gives the address of the `ProcessInfo` page itself, zero before
`_start` ran, which a binary reads through `process_abi::process_info_ref` for a field
`StartupInfo` does not carry: the bundle cap and the granted table a view installer committed for a
process an app's entry made ([procmgr IPC interface](../../services/procmgr/docs/ipc-interface.md)
§ Label 50). The function is stable: the address, and the page's layout at the version `_start`
checked. It gives no authority the page's capabilities do not. The runtime reads the granted table
by name through `bootstrap_cap` (§ Bootstrap caps): it calls through the `viewd.job` entry for an
app spawn (§ Spawning), and sets the compatibility variables only where the table names `viewd.job`
(§ Compatibility variables). The name stays in the read-only table, so a program that moves or
deletes the entry leaves its app spawns without the job badge and its variables as they are.

---

## VA Management Surfaces

`std::sys::seraph` is the per-process owner of virtual-address policy. It
exposes two distinct surfaces; the third (bootstrap-cross-boundary VAs) is
chosen by the process creator and consumed by std at `_start`, which in a
demand-paged `ET_DYN` process extends the main-thread stack below its committed pages
([§ Bootstrap-cross-boundary VAs](#bootstrap-cross-boundary-vas)). See
[`docs/userspace-memory-model.md`](../../docs/userspace-memory-model.md) for
the full contract.

### Byte heap (`System`)

`std::sys::seraph::alloc` provides the platform allocator functions behind std's `System`
allocator and its default global allocator, so no `#[global_allocator]` override is needed.
Every `Box`, `Vec`, `String`, and `alloc`/`std` collection allocates here. In a demand-paged
process the grow path registers one committed growth region directly above the heap floor
(`REGISTER_REGION` with `REGION_COMMIT`) on its first grow and extends it (`EXTEND_REGION`) on
every later one, in 16-page multiples; memmgr charges each in full when it accepts it, so a
refused grow is an allocation error, never a fault, and the heap holds no Memory caps
([services/memmgr/docs/memory-pool.md](../../services/memmgr/docs/memory-pool.md) § Commit).
`dealloc` gives the region's unused pages back as the `ruststd-heap-fit` crate's `Growth` plans
it: a free that leaves the heap's top free cuts the region (`SHRINK_REGION`), and a large free
inside it discards its whole free chunks (`DISCARD_RANGE`), whose later touch memmgr backs
zero-filled under the region's commitment; the floor is never given back. A
process with no pager requests Memory caps from memmgr via
`memmgr_labels::REQUEST_MEMORY_CAPS` on `ProcessInfo.memmgr_endpoint_cap`, mapping them at a
contiguous VA above the heap's high-water mark with a single multi-page `mem_map` per returned
cap. A grow covers the whole request, and an allocation grows again while each
grow maps pages. The heap floor is installed by `std::os::seraph::_start`
before `fn main()` runs: a demand region registered with memmgr in a
demand-paged process, whose pages the pager backs on their first touch, and
an eager mapping otherwise. A spawned thread's IPC buffer is not a heap page
([§ Spawned-thread IPC buffers](#spawned-thread-ipc-buffers)). On OOM, the
platform `alloc` returns null and the `alloc` crate aborts through
`handle_alloc_error`; nothing unwinds. See
[§ Byte Heap](../../docs/userspace-memory-model.md#byte-heap).

One spin mutex (`SpinMutex`, `src/sys/alloc/seraph.rs`) guards the byte heap.
The same type guards the object slabs, the page-reservation arena, and the thread reaper's
tables. A thread that finds it held spins through a bounded number of failed attempts, then
sleeps between attempts (the `ruststd-spin-wait` crate's `SPIN_ATTEMPTS` and `SLEEP_MS`). The
sleep lets a holder below the waiter run on the waiter's CPU. A waiter in the strict-priority
class runs before every fair thread, and before every lower-level strict-priority thread, on its
CPU ([core/kernel/docs/scheduler.md](../../core/kernel/docs/scheduler.md) § Scheduling Classes).
Such a waiter that only spun would starve a holder below it there and, with no other CPU idle to
pull the holder, or, for a strict-priority holder, running a lower level to push it to (that
document's § Load Balancing), wait forever.

### Page reservations

For foreign Memory caps (MMIO from devmgr, DMA buffers from drivers, shmem
backings, file pages lent by fs drivers, ELF-load scratch in
procmgr), `std::sys::seraph` exposes a page-granular reservation allocator. A
reservation of 16 pages or more starts 64 KiB-aligned wherever a free run holds
it so (`process_layout::reservation_align`), and a shorter one page-aligned; a
demand region std registers itself, `register_demand_paged` or a spawned
thread's stack, is placed at the 64 KiB alignment
`process_layout::demand_region_align` gives
([docs/userspace-memory-model.md](../../docs/userspace-memory-model.md) § Page Reservations):

```rust
let range = std::os::seraph::reserve_pages(n)?;     // unmapped VA range
// SAFETY: `range` is an owned reservation; no Rust object or IPC page lies in it.
unsafe {
    std::os::seraph::mem_map_funded(memory_cap, self_aspace, range.va, 0, n, prot)?
};
// ... use the mapping ...
// SAFETY: no Rust reference into the range is live any more.
unsafe { syscall::mem_unmap(self_aspace, range.va, n)? };
std::os::seraph::unreserve_pages(range);
```

`mem_map`, `mem_unmap`, and `mmio_map` are `unsafe fn`: on the caller's own address space they
change the memory behind a span, so the caller states why no live Rust object or registered IPC
page lies in it, and, for `mmio_map`, that only raw pointers reach the mapping (the `# Safety`
sections the [`shared/syscall` README](../../shared/syscall/README.md) summarizes). A fresh
reservation discharges the first by construction.

A map into a retype-backed `AddressSpace` draws its intermediate page tables
from that AS's page-table growth pool, and fails with `OutOfMemory` when the
pool is exhausted. `fund_aspace_pt_budget(self_aspace, n)` tops the pool up: it
asks memmgr for the pool's shortfall against the worst case for `n` pages and
donates each run memmgr grants to the pool with `pool_donate`. A pool
takes pages, not a run, so the request is best-effort, without
`REQUIRE_CONTIGUOUS`: a free pool cut into short runs, as eviction leaves it,
still funds it, and a grant short of the shortfall is followed by a request for
the rest (`pool_funding::donate_runs`). It returns `false` only when a donation
was refused (memmgr unreachable or refusing the grant, or the kernel refusing
the donation).

The pool is shared by every mapping of the process, the pager's included, so a
top-up cannot be reserved for the span it was made for: another thread's mapping
can draw it before that span's map runs, and the map then fails with
`OutOfMemory`. The map, not a read of the pool, decides whether the span is
covered. A map into the process's own address space therefore goes through a
funded map, `std::os::seraph::mem_map_funded` for a Memory cap and
`std::os::seraph::mmio_map_funded` for an Mmio cap: it maps first, and while the
map fails with `OutOfMemory` tops the pool up for the span and maps again, up to
`MAP_TOP_UPS` (4) top-ups, the bound memmgr sets on the same loop for a demand
chunk
([Client page-table funding](../../services/memmgr/docs/memory-pool.md#client-page-table-funding)).
Every other error is returned at once. Every map std makes into its own address
space (the heap's grow, an eager thread stack, a spawned thread's IPC buffer, a
pipe's ring page, the `File` read and write frames, the spawner's argv/env
window) goes through the same helper, and a service or driver maps into its own
address space through these two functions. A map that fails part-way
leaves the pages before the failing one mapped, and the next map maps them
again; a caller that gives up on the span unmaps it before releasing its
reservation. The policy is the host-tested `ruststd-pool-funding` crate; the
syscalls stay in the overlay. A demand-region registration
(`register_demand_paged`, the main thread's stack growth, the heap's demand
floor, a spawned thread's demand stack) maps nothing itself, so it tops the pool
up as best effort and does not fail on the outcome: memmgr funds the pool itself
when a fault finds it exhausted.

The arena is carved out of the process's address space on first use, in the
arena zone sized to the user half, at a base drawn per process from the
zone's window via `SYS_GETRANDOM` (ASLR,
[#39](https://github.com/kottlerg/seraph/issues/39); deterministic default
only if the draw fails). The caller owns `mem_map`/`mem_unmap`; the
allocator only manages VA space, and a release never loses freed VA. See
[§ Page Reservations](../../docs/userspace-memory-model.md#page-reservations).

#### Spawned-thread stacks

`std::thread::spawn` gives each spawned thread its own stack, allocated by `sys/thread` as a
consumer of the page-reservation surface above. In a demand-paged process
(`StartupInfo.pager_endpoint_cap` non-zero) the stack is a page reservation of a guard of
`GUARD_PAGES` (`process_abi::STACK_GUARD_PAGES`, 4) pages below the usable pages. Only the usable
pages are registered with memmgr through
[`REGISTER_REGION`](../../services/memmgr/docs/ipc-interface.md#label-7-register_region), so memmgr
backs each on first touch; the guard stays unregistered. An overflow whose first touch lands in
the guard faults on an address the pager declines, and the fault ends the whole process, per
[docs/fault-handling.md § Reply](../../docs/fault-handling.md#reply),
[docs/process-lifecycle.md § Process Death](../../docs/process-lifecycle.md#process-death), and
[Capability Model § "Kill process" pattern](../../docs/capability-model.md#kill-process-pattern).
The std userspace targets emit inline stack probes
([docs/build-system.md § Custom Targets](../../docs/build-system.md#custom-targets)), so a frame
larger than one page touches its pages in turn and faults on the guard rather than skipping it
into an adjacent registered region, such as another thread's stack, which memmgr would back
without a fault. On riscv64 a `call` writes nothing to the stack and a split prologue leaves up to
6120 bytes below its return-address save unwritten, so two consecutive stack stores can lie up to
14312 bytes apart
([docs/build-system.md § Custom Targets](../../docs/build-system.md#custom-targets)); the guard's
four pages are wider than that, so no overflow's first store passes it. The usable size is the
larger of the requested stack size (at least `DEFAULT_MIN_STACK_SIZE`, 64 KiB, rounded up to whole
pages) and 512 pages (`DEFAULT_DEMAND_STACK_PAGES`, 2 MiB), rounded up to whole demand chunks
(`DEMAND_CHUNK_PAGES`, 16 pages): memmgr backs a demand region in chunks aligned to its base, and
a first fault with no backed page beside it backs its whole chunk, so the stack's top chunk, which
the thread's first instruction faults in, is a whole one
(§ Backed thread stacks). The spawn tops up the address space's
page-table pool for the usable pages first, as best effort: another thread's mapping can draw the
top-up before the stack's first fault, and memmgr funds the pool itself when a fault finds it
exhausted (memmgr's
[Client page-table funding](../../services/memmgr/docs/memory-pool.md#client-page-table-funding)).
If the reservation or the registration fails, the spawn fails with the error; it never runs the
thread on a stack without a guard.

In a process with no pager (`pager_endpoint_cap` zero: procmgr, and every process created
`CREATE_PINNED`, such as the DMA-device and IOMMU drivers devmgr starts) the stack is an eager
stack: a page reservation of the same `GUARD_PAGES` guard pages below the usable pages, whose
usable pages are mapped read-write at spawn from one contiguous memmgr grant; the guard stays
unmapped. The spawn maps the usable pages through `mem_map_funded` (§ Page reservations), which
tops up the page-table pool and maps again while the map fails with `OutOfMemory`, up to
`MAP_TOP_UPS` (4) top-ups, since another thread's mapping can draw a top-up first. The usable size
is the
requested stack size alone (at least `DEFAULT_MIN_STACK_SIZE`, rounded up to whole pages), since
each page costs a frame at spawn. Such a process has no virtual-memory handler, so an overflow
whose first touch lands in the guard faults with no handler to take it, and the fault ends the
whole process
([docs/fault-handling.md § Crash Reports](../../docs/fault-handling.md#crash-reports)).
The stack probes and the guard's width hold for it as for a demand stack. If the reservation, the
grant, or the map fails, the spawn releases what it took and fails with the error.

The kernel gives the new thread the spawning thread's fault-handler bindings when it creates it
([docs/fault-handling.md](../../docs/fault-handling.md) § Inheritance at thread creation), the pager
of a demand-paged process among them, which serves the thread's demand faults (its stack's, when the
stack is demand-backed) from its first instruction. `join` frees the stack once the
thread has left user mode: a demand stack through
[`UNREGISTER_REGION`](../../services/memmgr/docs/ipc-interface.md#label-9-unregister_region) and,
once memmgr has answered, release of its reservation (kept when no answer comes, since memmgr may
still hold the region); an eager stack by unmapping its usable pages, then releasing its
reservation, deleting the grant's cap, and returning the grant's run to memmgr's pool (all kept for
the process's lifetime when the unmap fails, since pages may still be mapped). A spawn that fails
after taking its stack frees it the same way. A detached thread's stack, or that
of a joined thread whose join wait failed with an error other than `Interrupted` (its private
completion notification gone), is freed the same way by the next spawn, join, or detach in the
process after the kernel posts that thread's death (or at once by that detach or join, when the
death post has already landed), or leaks until process exit when the reaper could not register
the thread at spawn (its slot table could not grow, or no death queue could take the observer
bind). The slot table and the death queues grow on demand, each further queue with twice the last
one's observer nodes (the `ruststd-death-queues` crate), and each queue with one entry more than its
nodes. Every queue is drained before each bind, in the same lock hold, so a queue's pending posts
never exceed its nodes plus the one thread bound in that same hold, which is its entries, and no
death post is dropped.

#### Spawned-thread IPC buffers

Each spawned thread's IPC buffer is a page of its own that `sys/thread` maps at spawn, in any
process: a one-page page reservation with no guard, mapped read-write through `mem_map_funded`
(§ Page reservations) from a one-page contiguous memmgr grant, the same mapping an eager stack
makes. It is never a heap page and never a pager page: the kernel's IPC-buffer copies are not
restartable, so a fault on the page fails the IPC instead of reaching the pager
([docs/fault-handling.md § Kernel Copies](../../docs/fault-handling.md#kernel-copies)), and a
page the process maps from its own grant stays mapped until the process unmaps it. The page is
an argument of the thread's creation. If the reservation, the grant, or the map
fails, the spawn releases what it took and fails with the error. The thread's reclaim, at join or
by the reaper as for its stack, unmaps the page, releases its reservation, deletes the grant's
cap, and returns the grant's run to memmgr's pool, keeping all of them for the process's lifetime
when the unmap fails. The grant's cap occupies one `CSpace` slot while the thread lives.

### CSpace slot headroom

A `CSpace` keeps its last `CSPACE_IPC_RECV_RESERVE` free slots for IPC capability transfer, so
its general allocations (`cap_create_*`, `cap_copy`, `cap_derive`, memory splits) fail with
`OutOfMemory` before its receives do
([docs/capability-model.md](../../docs/capability-model.md) § Address-space and CSpace growth
budgets). Two functions of `std::os::seraph` keep that headroom funded, mirroring the page-table
budget's `fund_aspace_pt_budget`:

```rust
let free = std::os::seraph::cspace_slot_headroom(self_cspace);   // slots above the reserve
std::os::seraph::fund_cspace_slot_budget(self_cspace, n);       // ensure >= n of them
```

- **`cspace_slot_headroom`** returns `CAP_INFO_CSPACE_CAPACITY` less `CAP_INFO_CSPACE_USED`
  and the reserve.
- **`fund_cspace_slot_budget`** asks memmgr for pages when the headroom falls short of `n` plus a
  page's slots, or the growth budget (`CAP_INFO_CSPACE_BUDGET`) below a page, and donates each run
  memmgr grants with `pool_donate`, sized by `syscall_abi::cspace_topup_pages`. The request is
  best-effort, as for the page-table pool above, so a fragmented free pool funds it. The page beyond
  `n` is for the `CSpace`'s body arena, which a memory split or a derivation of a range capability
  draws on. It donates the shortfall it reads, in at most `FUND_ROUNDS` (2) rounds of one donation
  or more, one for each run memmgr grants (the `ruststd-pool-funding` crate), and returns `false`
  only when a donation was refused. The headroom is shared by every capability allocation of the
  process, so another thread's allocations can take the donated slots first; a headroom that reads
  short after donations that were made is no failure, and the caller's own allocation decides,
  failing with the refillable `OutOfMemory`.

A process calls it before a known burst of capability acquisitions; fatfs funds its page cache
this way.

A grant's reply carries its caps into the process's `CSpace`, so a `CSpace` with no free slot
cannot take the grant that would grow it: the kernel replaces the reply with
`IPC_REPLY_TRANSFER_FAILED`, and memmgr undoes the grant. Every process whose `ProcessInfo`
carries a memmgr endpoint therefore holds a slot reserve, one contiguous grant of
`CSPACE_RESERVE_PAGES` (3) pages: the donation `syscall_abi::cspace_topup_pages` sizes for a
`CSpace` with no free slot to regain its IPC receive reserve and a page of general slots past it,
with the page it counts for a donation record or a directory page. `_start` takes it after the
heap bootstrap, and the process holds its pages and one slot for its lifetime. Every grant the
runtime requests (the top-ups, the heap's growth, the object slabs, pipe rings, thread stacks and
IPC buffers, file pages) goes through one call, `request_memory_caps`: a reply that arrives as
`IPC_REPLY_TRANSFER_FAILED` while the `CSpace` has fewer free slots than a reply carries caps
(`MSG_CAP_SLOTS_MAX`) makes it donate the reserve to the `CSpace` with
`pool_donate`, which carves a cap the caller holds and takes no slot, make the request again
once, and take a new reserve with an ordinary grant. A `fund_cspace_slot_budget` that leaves the
`CSpace` funded takes one too when the process holds none. So a `CSpace` with no free slot is
topped up while memmgr can grant, with no cap deleted first; the reserve covers one exhaustion at a
time, and after a refill memmgr refused, the next exhaustion waits for a top-up that succeeds while
a slot is still free. memmgr, init, and the processes before them hold none; memmgr funds its own
`CSpace` from its pool.

A long-lived service whose capabilities grow with its load (a few per client, device, or child it
serves) holds its headroom above a low-water mark instead, through a `static`
`std::os::seraph::CSpaceHeadroom`:

```rust
static HEADROOM: CSpaceHeadroom = CSpaceHeadroom::new(LOW_WATER, TOPUP_SLOTS);

if !HEADROOM.hold(self_cspace) {      // before each operation that allocates slots
    // refused: take no more caps than cspace_slot_headroom covers
}
if HEADROOM.failure_to_report() {     // once per run of refused top-ups
    log!(warn: "...");
}
```

- **`hold`** tops the pool up, through `fund_cspace_slot_budget` for `TOPUP_SLOTS`, when the
  headroom is below `LOW_WATER` plus a page's slots or the growth budget below a page, or below the
  pages `with_bodies` states (`syscall_abi::cspace_topup_pages_for`). One thread at a time reads and
  funds the pool; a thread that finds another doing so goes on at once, so the mark is sized to
  cover every allocation the process's threads make while one tops up. A refused top-up is retried
  at the next hold. `hold` returns `false` when the headroom was short and its top-up was refused,
  and the result must be used: a capability received by IPC takes a general slot while one is free
  and then a slot of the IPC receive reserve, which the next top-up's own reply needs past the one
  exhaustion the slot reserve above recovers, so after `false` an operation that receives
  capabilities goes on only while `cspace_slot_headroom` covers what it receives, and otherwise
  fails as if refused for memory. A caller whose intake it does not yet bound discards the result
  explicitly and says so where it does. The body arena takes its pages from the same growth budget
  and lowers the capacity by a page's slots for each, so the page beyond the mark covers the first
  arena page an operation takes. No greater mark covers a second, since the headroom counts the free
  slots of pages the `CSpace` already has, which hold no body.
- **`with_bodies(n)`**, on the constructor, states the bodies the process's threads make between two
  holds, for a service that makes more than 31 (`CSPACE_BODIES_PER_PAGE`; many memory splits or
  derivations of range capabilities): `hold` then keeps the arena pages of `n` bodies as growth
  budget, and their slots beyond `LOW_WATER`, in place of the one page.
- **`failure_to_report`** answers `true` once per run of refused top-ups, to the first caller
  that asks, whichever thread's top-up was refused; a hold that finds the pool covered or tops it
  up ends the run. `hold` logs nothing, since a thread serving logd, or a driver logd writes
  through, must not log while logd waits on its reply, so the service reports from a thread that
  may log.

The one-at-a-time and failure-run state is the `ruststd-pool-funding` crate's `LowWaterHold`,
host-tested there. procmgr ([services/procmgr/README.md](../../services/procmgr/README.md)
§ CSpace headroom), svcmgr ([services/svcmgr/README.md](../../services/svcmgr/README.md)
§ CSpace headroom), devmgr
([services/devmgr/docs/responsibilities.md](../../services/devmgr/docs/responsibilities.md)
§ CSpace headroom), vfsd
([services/vfsd/docs/namespace-composition.md](../../services/vfsd/docs/namespace-composition.md)
§ `CSpace` headroom) and virtio-blk
([services/drivers/virtio/blk/README.md](../../services/drivers/virtio/blk/README.md)
§ CSpace headroom) hold their `CSpace`s this way, each with its own marks. memmgr holds its own
with the same test but funds it from its own pool, since a top-up through
`fund_cspace_slot_budget` would ask memmgr itself
([services/memmgr/docs/memory-pool.md](../../services/memmgr/docs/memory-pool.md) § CSpace
headroom).

`std::thread::spawn` holds the headroom for the threads it creates itself. Before each spawn,
when the headroom is below `SPAWN_CSPACE_LOW_WATER` (32 slots, about a spawn's worth of caps
with margin) plus a page's slots, or the growth budget below a page
(`syscall_abi::cspace_topup_pages`), it calls `fund_cspace_slot_budget` for
`SPAWN_CSPACE_TOPUP_SLOTS` (128). Each spawn makes the test itself, not one thread at a time as
`CSpaceHeadroom` does, since the mark covers one spawn, not a burst of them. So a process's live
thread count is bound by the RAM memmgr grants rather than by the `CSpace` its creator seeded,
and a process that spawns no thread funds nothing. A failed top-up does not fail the spawn, which
then fails only if a capability allocation it makes finds the headroom spent.

### Bootstrap-cross-boundary VAs

`_start` reads `ProcessInfo` to learn the IPC-buffer VA, the memmgr/procmgr
endpoint slots, and other parent-chosen state. It does not allocate these
VAs — the process creator chose them (init for procmgr, procmgr for every
other std-built process; see the owner column of
[§ VA Management Surfaces](../../docs/userspace-memory-model.md#va-management-surfaces)).
Subsequent foreign mappings go through the page-reservation allocator above. See
[§ Bootstrap Cross-Boundary VAs](../../docs/userspace-memory-model.md#bootstrap-cross-boundary-vas).

The main-thread stack is the one bootstrap surface std extends. The loader maps the stack's
committed pages (`ProcessInfo.stack_pages`) ending at `ProcessInfo.stack_top_vaddr`, inside the
reservation of `STACK_GUARD_PAGES + MAX_PROCESS_STACK_PAGES` pages the creator's layout leaves
below every stack top, for every `ET_DYN` image. In a demand-paged process
(`ProcessInfo.pager_endpoint_cap` non-zero) whose image is `ET_DYN` (read from its own ELF header,
`__ehdr_start`) `_start` funds the address space's page-table budget for, and registers with
memmgr through
[`REGISTER_REGION`](../../services/memmgr/docs/ipc-interface.md#label-7-register_region), the
pages below the committed ones down to a 512-page (`DEFAULT_DEMAND_STACK_PAGES`, 2 MiB) stack,
the range `process_layout::main_stack_growth` computes, so the main thread's stack grows on first
touch to the size a spawned thread's has. The reservation's pages below the range, at least
`STACK_GUARD_PAGES`, stay unregistered as the guard: an overflow past the range faults on an
address the pager declines and ends the whole process, as an overflow of a spawned thread's stack
does. A binary whose `stack_pages!` note declares 512 pages or more, a pinned process, an
`ET_EXEC` image (which the loaders place at its link addresses unchecked against the reservation),
and a process whose registration fails keep the committed pages alone, the pages below
which fault the same way. The range is never unregistered; memmgr reclaims its frames at process
death.

---

## Namespace capabilities

`std::os::seraph` exposes two process-global namespace caps that anchor
`std::fs` path resolution:

- **System root cap** (`root_dir_cap()`) — badged SEND on vfsd's
  namespace endpoint addressing the synthetic system root. Absolute
  paths (leading `/`) start every `NS_LOOKUP` walk
  here.
- **Current directory cap** (`current_dir_cap()`) — badged SEND on
  some namespace endpoint addressing a directory node. Relative paths
  resolve from this cap.

```rust
let root: u64 = std::os::seraph::root_dir_cap();    // 0 if no root attached
let cwd:  u64 = std::os::seraph::current_dir_cap(); // 0 if no cwd attached

// Walk the root cap to a path and install the resolved directory cap
// as the process's cwd. The walk fails iff the path is unreachable
// through the root.
std::os::seraph::set_current_dir("/data")?;
```

`_start` reads `ProcessInfo.system_root_cap` and
`ProcessInfo.current_dir_cap` and installs both before `fn main()`
runs. Caps are zero unless the spawner delivered them via
`procmgr_labels::CONFIGURE_NAMESPACE` (`caps[0]` = root, `caps[1]`
= cwd). A process given zero root has no filesystem access — `std::fs`
returns `Unsupported`. A process with a non-zero root but zero cwd
can open absolute paths only; relative paths return `Unsupported`
until `set_current_dir` installs a cwd cap.

The setter is the seraph-native cwd primitive. The paths overlay (a seraph arm in
`library/std/src/sys/paths/mod.rs`) bridges the upstream API to it:
`std::env::set_current_dir` delegates to `std::os::seraph::set_current_dir`,
which walks the root cap and installs the cwd cap and its path string
together. `std::env::current_dir` returns the recorded path, or
`Unsupported` until one is recorded, because the startup cwd cap carries
no path string.

`Command::spawn` passes the child the path of the cwd it delivers, as the
child's `PWD` environment entry: the `Command::cwd` path when it is
absolute, or, for an inherited cwd, the spawner's recorded path. When the
path is unknown (a `cwd_dir_cap` or `namespace_cap` override, a relative
`Command::cwd` path, or a spawner with no recorded path or no cwd cap), the
entry is removed, so an inherited `PWD` never names another directory. A
`PWD` the caller sets or removes with `Command::env` or
`Command::env_remove` is left as it is. The child's `_start` records an
absolute UTF-8 `PWD` as its cwd path when its cwd cap is non-zero, so
`std::env::current_dir` answers from `main`'s first line; the path is the
spawner's word and is not walked again. A process svcmgr starts gets no
`PWD` from it.

`Command::spawn` defaults the child's root cap to a `cap_copy` of the
spawner's `root_dir_cap()`, and its cwd cap to one of the spawner's
`current_dir_cap()` (parent-inherit); explicit override via
`std::os::seraph::process::CommandExt::namespace_cap` or
`cwd_dir_cap`. `Command::cwd("/data")` walks the spawner's root to the
path and delivers the resulting cap as the child's initial
`current_dir_cap`. A copy keeps the source's `RIGHTS_EP_GRANT`, which a
create in the anchor directory needs (§ Filesystem sessions), as
procmgr's copy at `START_PROCESS` does.

`Command::spawn` names the binary to procmgr by its path from the spawner's root, with `/` before
each component, as the caller spells it: a path in another letter case than the install path
reaches the file but is refused, since the name is compared case-exactly
([docs/signing.md](../../docs/signing.md) § Signed Attributes). It maps `SIGNATURE_REFUSED` to
`io::ErrorKind::PermissionDenied`, and `RELEASE_NOT_SERVED`, a binary of a release the image does
not serve, to `io::ErrorKind::Unsupported`; a process whose own object is signed as a program
starts programs only
([procmgr's IPC interface](../../services/procmgr/docs/ipc-interface.md#image-verification)
§ Image Verification).

A process of a job walks its job's launch view, whose view service forwards at most two calls of a
job, and three of all jobs, to other servers at once, and answers a walk past them `NsError::Busy`
([services/viewd/docs/view.md](../../services/viewd/docs/view.md) § Threads). Every `std::fs` path
walk and directory listing sends such a request again, pausing as a spawn refused `CWD_BUSY` does
(§ Working directory): for `viewd_labels::BUSY_WAIT_MS` (20 s) at most from the walk's first such
answer, and not once the next pause would reach the thread's call deadline (§ Call deadline). A
server that answers `NsError::Held` does not admit the request because a system sleep holds the
disks ([docs/power-management.md](../../docs/power-management.md#what-a-client-sees) § What a
client sees): the request is sent again too, and the wait counts from that answer, so it ends by
the thread's call deadline alone while the sleep lasts, `ErrorKind::TimedOut`. A walk still
answered `Busy` at the wait's end fails `ErrorKind::ResourceBusy`, so threads that open files at
once wait for each other, and an open fails this way only when other walks take each freed place,
or a server holds the places, past the wait.

A cap on an unmounted filesystem is dead: vfsd's `UNMOUNT` revokes the
driver's endpoint, which frees every cap derived from it in every
`CSpace`
([`services/vfsd/docs/vfs-ipc-interface.md`](../../services/vfsd/docs/vfs-ipc-interface.md)
§ Label 11). A `std::fs` call whose IPC fails on a cap that `cap_info`
then finds empty (an open `File`, a `ReadDir`, or a relative path
through the cwd cap), or whose session lookup (§ Filesystem sessions)
finds the walked node cap's slot empty, returns
`ErrorKind::StaleNetworkFileHandle`; the caller resolves the path again,
and a cwd under the mount is replaced with `set_current_dir`. A call on a
cap still live returns `StaleNetworkFileHandle` too when no thread can
receive on the server's endpoint again (`NoReceiver`: the server is gone),
`ErrorKind::TimedOut` when the thread's call deadline passed first
(§ Call deadline), and `ErrorKind::Other` for any other failure of the
call.

The cap-as-namespace model that defines this surface lives in
[`docs/namespace-model.md`](../../docs/namespace-model.md); the wire
protocol is in
[`shared/namespace-protocol/README.md`](../../shared/namespace-protocol/README.md).

## Verified data files

`std::os::seraph::read_verified(file_cap, len, name, role)` reads a file a process takes as trusted
input through procmgr (`procmgr_labels::READ_VERIFIED`): procmgr copies the file once into frames
on the caller's memmgr account, verifies the copy in `role`, a `std::os::seraph::VerifiedRole`
(`Data`, `Configuration`, `Driver`, `MachineConfiguration`, `OwnerTrust` or
`BootConfiguration`), under the install path `name`, and hands the run back through a capability
that maps it read-only. The returned `VerifiedData` maps it and gives the verified body (`bytes`),
its SHA-512, the digest procmgr's verification checked (`body_digest()`), and the pin of the root
the copy verified under (`root_pin()`), which a reader that admits roots by pin compares with its
own; `cap()` is the slot of the run's map-only Memory cap, which
holds the whole file with its trailer and from which a caller derives a copy to hand on. Dropping it
unmaps the run, deletes the cap and returns the frames to memmgr. `len` is the size hint of the
lookup that resolved the file cap (`namespace_lookup_file`), and the file cap moves to procmgr. A
refusal maps to an `io::ErrorKind`: `InvalidData` for a file that does not verify,
`PermissionDenied` for the driver role from a process whose signature policy loads no driver,
`InvalidInput` for a length of zero or past the role's bound (`READ_VERIFIED_MAX`, or
`READ_VERIFIED_IMAGE_MAX` for a driver image) or a name procmgr does not take ([procmgr's IPC
interface](../../services/procmgr/docs/ipc-interface.md) § Label 31: `READ_VERIFIED`;
[docs/signing.md](../../docs/signing.md) § Verifier Discipline).

`std::os::seraph::read_member(handle, name)` reads the member `name` of a provisioning statement
through a verified-index handle an `OPEN_INDEX` reply carried (`procmgr_labels::READ_MEMBER`):
procmgr looks the file up under the statement's directory, verifies it in the
machine-configuration role under a root among the handle's pins, checks its body against the
index's line for `name`, and hands it back as `read_verified` does, in a `VerifiedData`. The call
sends a copy of `handle`, which the caller keeps. A refusal maps as `read_verified`'s does, and
`NotFound` for a name the index does not hold, `InvalidData` for a file that does not verify,
verifies under a root no pin names or is not the body the index names, and `PermissionDenied` for
a closed handle ([procmgr's IPC interface](../../services/procmgr/docs/ipc-interface.md) § Label
55: `READ_MEMBER`).

procmgr serves one request of a process at a time among those that wait on a server the process
chose: its verified reads, its spawns (`CREATE_FROM_FILE`, `CREATE_FROM_APP`) and the checkpoints it
takes (`CHECKPOINT`, counted under the process the handle names), so one process's concurrent reads
and spawns are served one after another. procmgr refuses such a request `BUSY` while another of the
process's, or of its process tree's, is in flight, or while as many as procmgr serves at once are
(one fewer for a process that is not a fatal service: the last place is kept for the fatal services,
and the free places go to the trees refused earlier, oldest first), and hands back its capabilities
with the refusal. `read_verified`, `read_member`, `spawn` and `checkpoint::take` send the request
again with them after a pause, `ipc::procmgr_busy`'s, until procmgr answers otherwise or the call
deadline passes (`TimedOut`, § Call deadline) ([procmgr's IPC
interface](../../services/procmgr/docs/ipc-interface.md) § Requests that wait on a sender's server).

---

## Directory entries

`std::os::seraph::fs::DirEntryExt::file_name_ref` borrows a directory
entry's name from the entry. `DirEntry::file_name` and `DirEntry::path`
allocate a copy, so a caller that must handle out-of-memory reads a
listing's names through the extension (svcmgr's recipe scan does).

---

## Filesystem sessions

A filesystem driver records each open in pages charged to a node of its client, and makes an open
only in a session, which names that node
([services/fs/docs/fs-driver-protocol.md](../../services/fs/docs/fs-driver-protocol.md) § Label 18,
§ Label 23). std keeps one session per driver it opens files on, in a table
(`src/sys/fs/session.rs`) that `File::open` consults before each `FS_OPEN` and each create:

- **Lookup.** The driver mints each session cap with `RIGHTS_EP_IDENTIFY`, and the table asks the
  kernel, with each session cap as the key, whether the node cap the walk returned names that
  driver's endpoint (`SYS_ENDPOINT_IDENTIFY`). The first match is the node's session. A key whose
  own inquiry fails is dead (vfsd's `UNMOUNT` revokes the driver's endpoint, and every session cap
  with it), and its entry is ended and removed. A failure with a live key is the node cap's, and
  the open fails with it: `StaleNetworkFileHandle` when the node cap's slot is empty, as the
  `FS_SESSION` on it would fail with no live key (§ Namespace capabilities), `Other` otherwise.
  The `ruststd-fs-sessions` crate holds this decision.
- **Start.** No match starts a session: a sub-node of the process's node (`CREATE_SUB_NODE`), a
  charge-only handle to it (`NODE_CHARGE_HANDLE`) moved to the driver in `FS_SESSION` on the node
  cap, and the reply's session cap and liveness cap, kept with the sub-node's handle. It runs with
  the table unlocked; a thread that finds another's session for the same driver in the table once
  its own has started ends its own and takes the other.
- **Charge.** The sub-node has no max of its own, by design: the process's node and its
  ancestors bound it, as they bound everything else the process spends, and a fixed max
  would cap the files a process can hold open whatever budget its creator gave it. A session or an
  open that the max of the process's node, or of an ancestor's, refuses fails with
  `ErrorKind::QuotaExceeded` (the driver's `LIMIT`), and the other clients of the driver go on.
- **The open.** `FS_OPEN` carries a SEND-only copy of the session cap, without the Identify right,
  in `caps[0]`, its one cap; the reply carries the open cap alone.
- **The create.** `create` and `create_new` send one `FS_CREATE` with `CREATE_OPEN` on the parent
  directory's cap, carrying the same cap, with the session taken first; `create` adds
  `CREATE_OPEN_EXISTING`, so the driver opens a file of that name that already exists. The driver
  records the open before it writes the entry, so a session start or an open the process's node
  refuses fails the call with no file created. The kernel moves a cap only through a cap that
  carries `RIGHTS_EP_GRANT`, so a create through a parent cap without it (an anchor its creator
  installed `SEND`-only) fails `PermissionDenied` before any request. Every cap a lookup returns
  carries `SEND_GRANT`, and the anchors std and procmgr install keep the right their source
  carries.
- **End.** A session lives for the process's life, which the session's liveness cap keeps: the
  process's death ends it, with every open made in it, and the charge returns to the process's
  node. An entry the table removes (a dead key, or the loser of a start race, which never served
  an open) has its liveness cap deleted first, then its sub-node released (`NODE_RELEASE`) and the
  handle deleted, so the driver ends the session at its next sweep.
- **Restore.** The table is a `rebound` static (§ Restore classes): the restore entry forgets its
  entries, whose caps name slots of the captured process, and the next open starts a session.

`std::os::seraph::fs::session_for(node_cap)` returns a SEND-only copy of the process's session cap
with the driver of `node_cap`, starting the session as `File::open` would, for a client that sends
`FS_OPEN` itself.

---

## Files

A `std::fs::File` holds the open cap of one open and no other cap of its file, and shares the file
with every other open of it, in this process and others. What the file holds is the driver's to say,
so nothing here depends on what a `File` saw earlier:

- **Length.** `File::metadata`, a seek from the end and `stream_len` ask the driver, with `NS_STAT`
  on the open cap, each time. The open needs `STAT` for them: without it they fail
  `PermissionDenied`, and no older length stands in. Reads and writes need no length. The one a
  `File` keeps only chooses the request of a read below it, inline for a short rest and a lent page
  otherwise; a read at or past it asks the driver all the same, whose answer of no bytes is the end
  of the file.
- **Append.** Each write of a `File` opened with `append` is an append of the protocol ([Filesystem
  Driver Protocol](../../services/fs/docs/fs-driver-protocol.md) § Label 4), which the driver places
  at the file's end, and the position moves to the end the reply gives. A write longer than a page
  is several appends, between which another writer's bytes can lie.
- **Position.** `set_len(0)` leaves it where it was. A seek to a position before byte 0 or past
  `u64::MAX` fails `InvalidInput` and moves nothing. `set_len` of any other length is unsupported.
- **Truncating open.** An open with `truncate` sends `FS_TRUNCATE` whatever length the walk read,
  since the file can have grown after it; only a file the open itself created or opened in the one
  request, whose reply gives no bytes, needs none.
- **Rename.** `rename` stays within one directory: it refuses `InvalidInput` a source and a
  destination whose parents are not one path from one starting directory, the root or the working
  directory.
- **Replies.** A reply is taken whole or not at all, and every capability of a reply not taken is
  deleted. A success with other words or capabilities than its request's carries is `InvalidData`
  for an `FS_*` request and `Other`, as a storage failure is, for an `NS_*` one.

---

## File write frames

A `std::fs::File` write larger than the inline `FS_WRITE` threshold (504 bytes) goes through
`FS_WRITE_MEMORY` ([Filesystem Driver Protocol](../../services/fs/docs/fs-driver-protocol.md)
§ Label 12) from a write frame: a page from memmgr, charged to the process's node, mapped writable
in the process's own address space. A `File` takes its frame at its first such write and keeps it
across later writes, so a write after the first makes no memmgr call. Each chunk of a write is
copied into the frame and lent to the driver through a fresh `MAP`-only derivation, whose handle is
deleted once the driver's reply settles the chunk. When the `File` drops, the frame is unmapped, one
`SYS_CAP_REVOKE` ends what the driver kept of it, its cap is deleted and its run returned to memmgr.

One write holds the frame at a time. A write of the same `File` on another thread that finds it
held takes a frame of its own, and returns it when it ends if the first is back by then. A chunk
whose call ends after the driver received it without a reply (interrupted, or past the thread's
call deadline, [Call deadline](#call-deadline)) leaves the driver free to go on copying from the
frame, so that frame is abandoned: it stays mapped and charged to the process until it exits, and
the next write takes a fresh one. Only the process's budget node bounds the frames so abandoned: a
driver that receives each call and never replies costs the writer one page per write until memmgr
refuses the next frame's charge, and that write fails.

A driver that replies but keeps capabilities to the frame, or a mapping of it, which § Label 12
forbids, does not choose how long the writer spends on their end. A write makes no revoke, and the
`File` goes on with the frame: what the driver kept can read the frame and not write it, and the
frame holds nothing but the bytes of this `File`'s writes, which go to that driver anyway. A revoke
between two chunks would withdraw no mapping, and one that had not ended would let any derive in the
system take the page the next chunk lends
([capability-internals.md](../../core/kernel/docs/capability-internals.md#unfinished-revokes) §
Unfinished Revokes). The drop's one revoke ends at most 256 capabilities. When the driver kept more,
or a mapping, memmgr grants the page to nobody and leaves it charged to the process's node until its
holders have dropped it ([memory-pool.md](../../services/memmgr/docs/memory-pool.md#reclamation) §
Reclamation). So such a driver costs the writer one page for each `File` it writes through, and one
more for each write of the `File` that is under way on another thread meanwhile.

A write that fails otherwise leaves the frame idle and the `File`'s. The cost is one page for each
open `File` that has written through the frame path.

`std::os::seraph::fs::write_frame_memmgr_calls` counts the memmgr calls the calling thread has
made for write frames, one for each frame taken and one for each returned; svctest's `std::fs`
frame-write phases assert on it.

---

## Spawning

`Command::spawn` creates its child by where the program's path lies
(`argv_env::app::classify`), for a spawner whose own app is the one procmgr recorded for it
(`QUERY_IDENTITY`, `IDENTITY_OF_APP`, asked once and kept): the app whose entry made the process, an
agent's creator's, and none in a process that holds no bundle. A spawner that cannot learn it fails
the spawn with the query's error, since what a path creates depends on it:

| Path | Created by | The child's view |
|---|---|---|
| `/apps/<own id>/<p>`, or its alias `/self/bundle/<p>` | `CREATE_FROM_APP` with `CREATE_APP_OWN_PROGRAM`, from a copy of the spawner's bundle | The spawner's own, by `INHERIT_VIEW` on its job badge |
| `/apps/<identifier>/<exec>` of another app | `CREATE_FROM_APP` of the entry whose executable `<exec>` is, which the job badge resolves within its view (`RESOLVE_APP` by executable path) | A launch into the job, `LAUNCH_VIEW` naming no path and granting the entry's own path asks (`LAUNCH_ASKS`) from what the spawner's view holds |
| `/commands/<name>` | `CREATE_FROM_APP` of the entry `RESOLVE_COMMAND` names on the job badge | As for another app's entry |
| Any other path, from a spawner with a recorded identity (an app's process, or an agent) | `CREATE_UNSEALED` of the file walked from the spawner's root, naming the path walked: the child is the spawner's agent | The spawner's own, by `INHERIT_VIEW` on its `viewd.job` |
| Any other path, from any other spawner | `CREATE_FROM_FILE` of the file walked from the spawner's root (§ Namespace capabilities) | The spawner's namespace (`CONFIGURE_NAMESPACE`) |

The job badge is the `viewd.job` capability of the process's granted table (§ Bootstrap caps), which
the view service gives each process it installs a view for
([services/viewd/docs/launch.md](../../services/viewd/docs/launch.md)), or the badge the `Command`
names (`CommandExt::job_badge`). A session's leader holds no `viewd.job`: it chooses each job's
ceiling, so it starts a job itself (`JOB_BADGE` on its `viewd.resolver`, launch.md § Jobs and
badges) and names the job's badge, which stays the caller's, to the spawn. On a named badge a
program of the spawner's own app is launched as that app's entry (`argv_env::app::on_job_badge`),
since a leader runs its own app as a job and its badge installs no same-app child, and a path
outside the apps and `/commands` launches the runner, the entry `run` of `seraph.run`
(`argv_env::app::RUNNER_PATH`), since a leader creates no agent: the runner's argv is its own path,
the file's path as the `Command` names it, and the `Command`'s arguments, and the runner walks the
file and creates it as its own agent ([apps/run/README.md](../../apps/run/README.md)), so std does
not walk it. A spawner that holds no `viewd.job` and names no badge (a leader, a service) is refused
`Unsupported` for an `/apps` or a `/commands` path, and so is one with a recorded identity (a
leader) for a file, and nothing is created. procmgr admits `CREATE_UNSEALED` only from an entry
whose seal carries `runs-unsealed`, in a tree its profile flags, or from an agent of one, and never
from a session's leader ([docs/signing.md](../../docs/signing.md) § Code with no signer); its
refusal fails the spawn `PermissionDenied`. The leader's badge launches its job's first
process once; a launch the view service refuses or refers leaves the job unlaunched, so the next
spawn on the same badge may launch it. A bare name with no `/` is looked up in each absolute
directory of `PATH`, the `Command`'s when it sets one, otherwise the process's, in order, passing
over a directory outside the apps and `/commands` on a named badge; the first that does not answer
`NotFound` is the one spawned.
A path under `/apps` or `/commands` with an empty, `.` or `..` component takes the file route.

A launch the view service refers to the job's leader, a path or an ask beyond the job's ceiling or
one the rules leave to consent, installs nothing; std hands the view service a signal with `TICKET`,
waits for the ticket's end for twice `REFERRAL_TIMEOUT_MS` at most, reads it, and fails the spawn
with `PermissionDenied`, since a referral ends refused or timed out
([services/viewd/docs/launch.md](../../services/viewd/docs/launch.md) § Referrals). On a badge the
`Command` names, the referral goes to the spawner itself, the job's leader, whose `REFERRALS` alone
ends it before the deadline: a leader that spawns on a badge serves `REFERRALS` on a thread other
than the spawning one, or the spawn waits out the deadline.

An app's child takes no capability the spawner did not grant: `CommandExt::namespace_cap`,
`cwd_dir_cap`, `bootstrap_caps`, a restore and a pinned child are refused `InvalidInput` on an
app's route before anything is created, since the view service builds the child's namespace and its
creator rounds are its own; descriptors are refused the same way for another app's entry and a
command, and a program of the spawner's own app takes them (§ Descriptors) unless the `Command`
names a job badge, on which it is launched as its app's entry and refused as one. The view
service's refusals map to `io::ErrorKind`: `NOT_FOUND` and `CWD_ABSENT` to `NotFound`; `NOT_ASKED`,
`NOT_IN_VIEW`, `NOT_DECLARED`, `NOT_ADMITTED`, `LEADER_ONLY`, `NOT_INHERITABLE` and a referral's
end to `PermissionDenied`; `LIMIT` and `REFERRALS_FULL` to `QuotaExceeded`; `CWD_BUSY`, once std
has sent the request again for as long as it may (§ Working directory), to `ResourceBusy`, and
`CWD_HELD` to `TimedOut`; `INVALID_ARGUMENT`, `CWD_REFUSED` and `EXEC_AMBIGUOUS` to `InvalidInput`;
`MANIFEST_REFUSED` to `InvalidData`; `OUT_OF_MEMORY` to `OutOfMemory`; `STALE_JOB` and
`JOB_LAUNCHED`, a job badge that launches nothing more, to `StaleNetworkFileHandle`, as is a call
on a job badge whose slot holds no capability, a job that ended, whose badges the view service
revoked. A refusal after the create destroys the created child, which never starts.

### Working directory

Every spawn of an app's child names its working directory to the view service by its path in the
session namespace: the `Command::cwd` path, else the spawner's recorded one
(`std::env::current_dir`) when it is absolute. One under `/self` is named by its session name first
(`argv_env::app::write_canonical_cwd`), since the view service refuses a path under `/self`, with
`<own id>` the spawner's own app's identifier, or in an agent its creator's, which procmgr records
on the agent: `/self/bundle` is `/apps/<own id>`, `/self/settings` `/settings/<own id>`,
`/self/state` and `/self/cache` `/containers/<own id>/state` and `/containers/<own id>/cache`. The
view service walks the path in the child's view: a path the view holds is the child's working
directory, and one it does not is refused `CWD_ABSENT`, `NotFound` here, with nothing started. std
never substitutes another directory. A path outside the tmpfs trees is walked only while the view
service's jobs threads have a walk to spare, one a job and two a session at once, and is refused
`CWD_BUSY` otherwise (services/viewd/docs/view.md § Threads), as is one its view's namespace
threads answer `Busy` (§ Namespace capabilities): std sends the request again, pausing 2 ms and
then twice as long each time, at most 64 ms, for `viewd_labels::BUSY_WAIT_MS` (20 s) at most, and
stops early when the next pause would reach the thread's call deadline (§ Call deadline); either
way the spawn then fails `ResourceBusy`. Refused `CWD_HELD`, a system sleep holding the disks the
walks wait for, the request is sent again the same way with the wait counted from that answer, and
only the thread's call deadline ends it, `TimedOut`. A request sent again that the deadline ends
fails `TimedOut`, as any call does. A walk a stalled server holds ends within the wait, but a freed
place goes to whichever spawn asks first, so a spawn can wait the whole bound and still fail. The
child's `PWD` is the path named, so its `std::env::current_dir` answers it. A spawner with no
recorded path names none, and the child has no working directory.

### The own app's files

An app's process reads its own app's files at `/apps/<own id>`, the one name of its tree in the
session, and at the alias `/self/bundle`, where the view service places procmgr's `bundle` slot.
`std::env::current_exe` is `/apps/<identifier>/<path>`, the app and seal path procmgr records in
`ProcessInfo` for the executable it loaded (`exec_name`), the interpreter's for an interpreted
entry; for an agent, the path it was created from (`agent_exec`); and it is `Unsupported` in a
process neither an app's entry nor `CREATE_UNSEALED` made. An agent has no app of its own: its
bundle, its other `/self` names and its `<own id>` are its creator's, from the view it shares.

---

## Child process handles

`std::os::seraph::process::ChildExt::process_handle` returns a spawned child's procmgr handle as the
full `u64` capability handle, for the procmgr labels that take one: the process handle for a child
created from its file by a process with no identity (`CREATE_FROM_FILE`), and for an app's entry or
program and for an agent (§ Spawning) the launcher handle, which starts, queries, pipes and destroys
the child and nothing else ([procmgr IPC
interface](../../services/procmgr/docs/ipc-interface.md) § Label 39). `Child::id` returns the
child's number (§ Process numbers), never the handle. `ChildExt::main_thread_cap` returns the
child's main-thread capability, which the spawner keeps from procmgr's create reply until the
`Child` drops; a debugger passes it to the thread syscalls that inspect and modify the child
([docs/fault-handling.md](../../docs/fault-handling.md) § Debugging). It is zero for an app's entry
or program and for an agent, whose creator procmgr gives no thread cap.

---

## Process numbers

A process numbers the children it spawns, from 1, in the order of their spawns: `Command::spawn`
takes the next number before it creates the child, never takes one twice in the spawner's life, and
sends it with the spawner's own number in `START_PROCESS`
([procmgr IPC interface](../../services/procmgr/docs/ipc-interface.md) § Label 2), which writes
both into the child's `ProcessInfo` (`number`, `parent_number`;
[abi/process-abi](../../abi/process-abi/README.md)). A spawn that fails after taking its number
leaves the number unused. `Child::id` returns the child's number, `std::process::id` the process's
own, and `std::os::seraph::process::parent_id` its spawner's, each read from the `ProcessInfo` page
at the call.

A number is the spawner's word about its child, for programs that expect one, and grants nothing:
procmgr checks only its form, no service reads it, and holding a process's number reaches nothing of
that process. Two spawners' children can hold the same number. A process whose creator sent no
numbers reads 0 for both. The numbers are `u32`, upstream's width: a spawner's `u32::MAX`th spawn
takes the last, and a spawn after it is refused `QuotaExceeded` with nothing created
([docs/limits.md](../../docs/limits.md)).

---

## Bootstrap caps

`std::os::seraph::process::CommandExt::bootstrap_caps` hands a spawned child capabilities over the
bootstrap protocol (`ipc::bootstrap`), as svcmgr hands a service its recipe's seeds: a list of
positional caps, `0` for an absent slot, whose ownership moves to the `Command`. The child takes
them with `ipc::bootstrap::request_slots` on its `creator_endpoint`.

`spawn` then creates an endpoint of its own and sends a badged SEND on it at cap[1] of
`CREATE_FROM_FILE`, which procmgr installs as the child's `creator_endpoint_cap`
([procmgr's IPC interface](../../services/procmgr/docs/ipc-interface.md) § Label 1). Once the child
has started, the spawning thread serves its rounds, one per `MSG_CAP_SLOTS_MAX` slots, with
`ipc::bootstrap::serve_round_watched`, deletes the endpoint, and returns; no thread of its own is
started. Each round waits until the child asks, dies, or the calling thread's call deadline
(§ Call deadline) passes, one `WATCH_POLL_MS` receive late at most. A death, a failed round or
the deadline fails the spawn (`TimedOut` for the deadline) and tears the child down, and the caps
no round moved are deleted, as they are when the `Command` is dropped unspawned. With no deadline
set, a live child that never asks holds the spawner as `Child::wait` would, so a child takes its
caps before it writes enough to fill a piped stdio stream. A `Command` given no caps, the
default, sends no cap[1], and the child's `creator_endpoint` is `0`.

### Named rounds

A creator may serve named rounds instead (`ipc::bootstrap`, named rounds): capabilities the child
finds by name rather than by position, as sessiond serves a session's view service. procmgr writes
`ProcessInfo.creator_rounds` `CREATOR_ROUNDS_NAMED` when the creator installs its endpoint with
`CONFIGURE_CREATOR` naming that protocol
([procmgr's IPC interface](../../services/procmgr/docs/ipc-interface.md) § Label 37), or a create
sets `CREATE_CREATOR_NAMED` beside its cap[1] (§ Label 1), as std's spawn with descriptors does
(§ Descriptors); otherwise a create's cap[1] serves `CREATOR_ROUNDS_OWN`, the program's own rounds,
which std leaves to the program.
`_start` drains the named rounds before `main`, with `ipc::bootstrap::request_named`, into a table
of `BOOTSTRAP_NAMES_MAX` entries in std's data, so they are found from `main`'s first line with
`std::os::seraph::bootstrap_cap(name)`. A name no round gave is looked up in the granted table
the view service's `INSTALL_VIEW` wrote to `ProcessInfo` (`ProcessInfo::granted_cap`), where an
app's process finds `viewd.job` (§ Spawning); no capability is inherited from a leader by default.
`std::time::SystemTime::now` finds timed's endpoint with `bootstrap_cap`, under the floor's name
`timed` (`process_abi::TIMED_NAME`), which a session's leader and every process its view service
installs hold, an agent among them, and through the service registry only when no name holds it,
which is only outside a session's tree, whose processes hold no registry. A child created with
`CREATE_FROM_FILE` (§ Spawning) is given no view, so one without a registry finds no `timed` unless
its spawner serves it one in a named round.
An entry past the table's room, or under a name it holds already, is deleted on arrival. A failed
round deletes every cap the rounds gave, and is logged; `main` runs without them. The capabilities
stay the table's: a caller that deletes or moves one leaves its name naming an empty slot. The
restore entry clears the table, since its slots are the captured process's and a restore takes no
rounds.

### Serving from a spawn

The serve is a receive on the calling thread, which releases any reply that thread still owes
([docs/ipc-design.md](../../docs/ipc-design.md) § The Call/Reply Model), so a server thread replies
to its caller before it spawns a child with bootstrap caps or descriptors; a spawn without them
only calls. A receive an upcall or a thread stop cancels took no request, and is received again.

---

## Descriptors

`std::os::seraph::process::CommandExt::descriptor(n, cap)` passes the child `cap`, a file's node
cap, as its descriptor `n`; the cap's ownership moves to the `Command`, and a later call for the
same `n` deletes the earlier cap. The child finds it among its named caps (§ Named rounds) under
`fd.<n>`, `n` in decimal, and `std::fs` opens it at `/dev/fd/<n>`. `spawn` refuses with
`InvalidInput`, before anything is created, a number below 3, the stdio streams' (§ Pipes); more
than `BOOTSTRAP_NAMES_MAX` descriptors, what the child's table holds; and descriptors beside
`bootstrap_caps` or a restore, since one creator endpoint serves one protocol. It carries its
creator endpoint in the create with `CREATE_CREATOR_NAMED`
([procmgr IPC interface](../../services/procmgr/docs/ipc-interface.md) § Label 1), so procmgr writes
the child's `creator_rounds` `CREATOR_ROUNDS_NAMED`, and once the child has started serves the
descriptors in named rounds (`ipc::bootstrap::pack_named`) as § Bootstrap caps serves positional
ones, under the same call deadline and death watch; the caps no round moved are deleted.

A file's child and a program of the spawner's own app take descriptors: the own program and an agent
run in their spawner's view (§ Spawning), so a descriptor stays in the sandbox it came from. On a
job badge the `Command` names (`CommandExt::job_badge`), the own program is launched as its app's
entry and a file by the runner entry, and each is refused as an entry. Another app's entry
and a command are refused `InvalidInput` with nothing created. Their view is built from what the
job holds and never from their spawner's
([docs/application-model.md](../../docs/application-model.md) § Principles), and every capability
such a child holds is one the view service chose; a descriptor would carry the spawner's capability
across the app boundary past that choice.

`std::fs` answers four forms of absolute path from the runtime, never the namespace
(`argv_env::dev::dev_path`): `/dev/stdin`, `/dev/stdout`, `/dev/stderr` and `/dev/fd/<c>`.
`/dev/fd/0` to `/dev/fd/2` and the three names open the stdio stream itself, a `File` that reads
standard input or writes standard output or error as `std::io` does: it opens in its stream's
direction only (`PermissionDenied` otherwise), never with `create_new` (`AlreadyExists`), and is
not seekable (`NotSeekable`); `create` and `truncate` change nothing, and its metadata is a FIFO of
size 0. Any other `<c>` opens the node cap named `fd.<c>`, the component's bytes as written, with no
number parsed: a session open as of a walked file (§ Filesystem sessions), `NS_STAT` giving its
size, and the cap staying in the table for the next open. A name the table does not hold is
`NotFound`. Any other path under `/dev` goes to the namespace.

---

## Pipes

A pipe, behind `Stdio::piped()`, a child's piped standard streams, or a session stream, is one page
both ends map, holding the single-producer, single-consumer byte ring of
[shared/shmem](../../shared/shmem/README.md), and two notifications: the data notification, which
a reader that finds the ring empty waits on and the writer rings, and the space notification, which
a writer that finds the ring full waits on and the reader rings. An end announces its wait in the
ring header's waiter word before it blocks, and a write or a read that moves bytes rings the peer's
notification only when the peer announced a wait
([shared/shmem/README.md](../../shared/shmem/README.md) § Doorbell protocol), so a stream that
never empties or fills the ring makes no notification syscall. A close sets the
ring's `closed` flag and rings the peer, and the spawner's death bridge (§ Runtime threads) marks
the peer dead and rings both notifications, so a reader drains the ring to EOF and a writer fails
with `BrokenPipe`.

Any number of threads may share an end: each read or write takes the end's turn, a lock it holds
until it returns, its wait included, so the ring keeps its one reader and one writer whether the
threads use `std::io::stdout`, a `File` opened at `/dev/stdout` (§ Descriptors) or one
`&ChildStdin`. A close takes no turn, so it never waits for a blocked read or write of the same
end. A failed write to a standard stream is the program's to see, and `println!` and `eprintln!`
panic on it, as upstream's do: a program whose reader has gone ends rather than run on with its
output lost. A standard stream the spawner gave no pipe swallows what is written and reads as empty,
with no error.

`std::process::Command::output` reads the child's stdout and stderr as each has bytes, on the
calling thread, which waits on both data notifications through a wait set of its own
(`Pipe::read_both`), so a child may write either in any order and at any length. The child's stdin
is empty: a stdin the `Command` leaves unset takes no pipe, and a piped one is closed before the
read.

`std::os::seraph::pipe::notification_sends` counts the notifications the calling thread's pipe
ends have sent, and `std::os::seraph::pipe::waits` the times they found their ring empty or full
and announced a wait, whether or not they then blocked; the svctest `pipestress` phase's doorbell
trial reports both
([program-modes § pipestress](../../services/fixtures/program-modes/README.md#pipestress)).

---

## Session streams

`std::os::seraph::process::SessionStdio` makes the standard streams of a session's leader for an
interface that opens the session through sessiond
([services/sessiond/docs/ipc-interface.md](../../services/sessiond/docs/ipc-interface.md)): three
pipes, the leader's stdin, stdout and stderr, and an event queue procmgr posts the leader's end
to, its death relay. `relay` gives the POST cap `OPEN_SESSION` carries, `handoff` each stream's
ring memory cap and notifications, which `SESSION_STDIO` carries, and `ring_capacity` the size
it states. The interface keeps its ends, a `ChildStdin`, a `ChildStdout` and a `ChildStderr`,
through `take_stdin`, `take_stdout` and `take_stderr`.

Each ring page is a grant of the interface's, which no process it created maps, so it is returned
to memmgr once both the interface's end is dropped and no leader can map it: after `wait` has
returned, since procmgr posts the relay only once it has torn the leader down, or after
`refused`, which an interface calls on a refusal after which no leader exists. `wait` returns
the leader's `ExitStatus` from the relay's entry, its exit reason, fault or `EXIT_KILLED`, then
marks each end's peer gone, so a read drains to EOF and a write fails with `BrokenPipe`. Dropped
with neither, the grants stay charged to the interface until it exits.

---

## argv and env

`Command::spawn` packs the child's argv and env into a Memory cap the spawner funds and
`CREATE_FROM_FILE` or `CREATE_FROM_APP` (§ Spawning) transfers with `CREATE_ARGV_ENV`
([procmgr's IPC interface](../../services/procmgr/docs/ipc-interface.md#label-1-create_process)
§ Label 1, **argv and env**). `std::os::seraph::process::ArgvEnvCap` builds that cap and its
header for any sender of a raw create request (svcmgr's launch and restart, sessiond's leaders,
svctest, and devmgr's and vfsd's driver spawns, which pass the child the spawner's own level as
its one env entry, `std::os::seraph::log::inherited_level_entry`, `None` at info). After the
call the sender passes the reply label to `ArgvEnvCap::settle`, which withholds the run (it stays
charged to the sender) on `ARGV_ENV_STILL_MAPPED`, when procmgr may still map its pages, and
otherwise returns it to memmgr. `spawn` refuses with `ArgumentListTooLong` only when argv
and env together exceed `process_abi::ARGV_ENV_MAX_BYTES` or memmgr refuses the spawner the run
they fill. In the child, `_start` reads both blobs from the argv/env region after the
`ProcessInfo` page ([abi/process-abi/README.md](../../abi/process-abi/README.md) § argv / env
region), confined to that region by `argv_env::blob_span`.

---

## Compatibility variables

In a process that runs in a job's view (one whose granted table names `viewd.job`: an app's entry or
program a job's launch or spawn made), std sets the compatibility variables of
[docs/filesystem-layout.md](../../docs/filesystem-layout.md) § Compatibility mapping at the first
access to the environment that can learn them, each only when the environment the spawner passed
does not hold it and the program has not set or removed it, from what the process's view holds
(`argv_env::app::fixed_value`). An agent runs in its creator's view, so its values are its
creator's.

| Variable | Value |
|---|---|
| `PATH` | `/commands` |
| `TMPDIR` | `/scratch` |
| `HOME` | `/files` when the view holds `/files` (granted by `files` or `namespace`); else `/self/state`, or `/scratch` for an entry with no container |
| `XDG_RUNTIME_DIR` | `/runtime` when the view holds it (`runtime` or `namespace`); unset otherwise |
| `XDG_CONFIG_HOME` | `/settings/common` when the view holds it (`home` or `namespace`); else `/self/settings` when the manifest declares `settings`; else `/self/state/config`, or `/scratch/config` with no container |
| `XDG_DATA_HOME` | `/self/state`, or `/scratch` with no container |
| `XDG_CACHE_HOME` | `/self/cache`, or `/scratch` with no container |
| `PKG_CONFIG_PATH`, `CMAKE_PREFIX_PATH`, `CPATH`, `LIBRARY_PATH` | For each `/apps/<identifier>` tree the view holds other than its own, in the order `/apps` lists them, `/apps/<identifier>` and the subpath the mapping states, joined by `:`; unset when it holds none |

A node is held when a walk from the process's root reaches it, and not held when the walk answers
not found. A process whose granted table names no `viewd.job` (a service, a session's leader, or a
program created from its file by a process with no identity) is given none; a program that moves or
deletes the entry leaves its variables as they are. An access that cannot learn the
values (the thread's call deadline passed, a walk or the identity query failed) sets none, and a
later access asks again.

A spawn across an app boundary (another app's entry, a command) drops from the child's environment
each variable that still holds the value the spawner's view gives and that the `Command` did not
set, whether std set it or a same-app parent passed it, so the child computes its own from its own
view (`argv_env::app::dropped_across_apps`); a value the program changed is the program's and
passes. Such a spawn fails with the error that leaves the spawner's values unknown. A same-app child
or an agent shares the spawner's view and inherits the values as they are.

---

## Spawned-thread priority

`std::thread::spawn` places each new thread at the process's `initial_priority`, the level its
spawner gave its initial thread. `std::os::seraph::thread::BuilderExt::spawn_at_priority`
places the thread at another level within the band of the process's `SchedControl` cap
(`StartupInfo::sched_control_cap`) instead, so a server thread that a higher-level client blocks
on runs at that client's level
([core/kernel/docs/scheduler.md](../../core/kernel/docs/scheduler.md) § Priority Inversion
Mitigation); devmgr's DMA thread runs at the boot drivers' level this way. A level of 0, a
process with no `SchedControl` cap, or a level outside the band fails the spawn.

`std::thread::available_parallelism` returns the number of CPUs the kernel brought up
(`SYS_SYSTEM_INFO` `CpuCount`), and `Unsupported` when the call fails.

---

## Backed thread stacks

A thread that has to run when memory is short, one that waits on memory pressure or acts at
`Critical`, holds the stack pages it runs on before it is needed. A demand-paged stack takes its
pages from memmgr when it first touches them (§ Spawned-thread stacks), and a thread that first
runs at `Low`, or first goes deeper then, would take them at the point memory is short.
`std::os::seraph::thread` gives the rule in one place:

- `BuilderExt::spawn_backed::<BYTES, _, _>(f)` spawns `f` on a thread whose first action is a touch
  of `BYTES` of its stack, and returns only once the touch is done; `spawn_backed_at_priority` does
  the same at a scheduling level, as `spawn_at_priority` places a thread (§ Spawned-thread
  priority). The spawner waits as `runtime_spawn` does (§ Runtime threads): the new thread signals
  once its touch is done, the wait covers its registration with procmgr (§ Thread registration)
  and has no bound of its own, and a fault that kills the thread first, a stack fault the pager
  refuses among them, ends the process. The thread's frames down to that depth are therefore
  charged to the process when the spawn returns.
- `touch_stack::<BYTES>()` touches `BYTES` of the calling thread's stack below the caller's frame,
  for a main thread at its start, and for a thread whose touch comes after other work.

`BYTES` is at most `MAX_STACK_TOUCH_BYTES`, half a demand chunk (32 KiB of the 64 KiB
`memmgr_labels::DEMAND_CHUNK_BYTES`), and a larger value fails to compile. A spawned thread's touch,
below the frames that start the thread, lies in its stack's top chunk, which its first instruction
backs in any case, so the touch costs no page past that chunk; the other half of the chunk is left
for those frames. A main thread's stack is the loader's committed pages with the demand range below
them (§ Process Entry and `StartupInfo`), whose chunks are counted from the range's base, so its
touch can reach into the range's top chunk and the one below it, and backs each whole. The touch is
a `BYTES` array, zeroed and kept by `black_box`, in a frame of its own; the inline stack probes
write each of its pages in turn as the frame is made.

---

## Thread capability

`std::os::seraph::thread::current_thread_cap` returns the calling thread's own Thread capability:
the cap the spawn created a spawned thread with, carrying `RIGHTS_THREAD`, or the initial thread's
`StartupInfo::self_thread`. A thread hands it to another thread of the process to have that thread
bind its fault or upcall handlers, read its registers, or post it an upcall
([fault-handling.md § Asynchronous Upcalls](../../docs/fault-handling.md#asynchronous-upcalls));
the `deadline` fixture's supervisor bounds a spinning worker this way
([program-modes § deadline](../../services/fixtures/program-modes/README.md#deadline)).

The reclaim of a spawned thread, by its `join` or by the reaper after a detach, revokes every cap
derived from the spawned thread's cap before it deletes that cap: the copy the thread registered
with procmgr (§ Thread registration), the copies `ATTACH_PROCESS` derived from it for a debugger or
the crash service, and any a process derived itself. A derived cap is therefore gone once the
thread is reclaimed, and the Thread object and its slab run are freed then, as without one.

## Thread registration

Each thread `std::thread::spawn` creates registers itself with procmgr before it runs its code: its
trampoline, once its IPC buffer is set, derives a copy of its own cap with `RIGHTS_THREAD` and sends
it with `REGISTER_THREAD` on the process's procmgr cap ([procmgr IPC
Interface](../../services/procmgr/docs/ipc-interface.md) § Label 22: `REGISTER_THREAD`). procmgr
keeps it, so `ATTACH_PROCESS` lists the thread to a debugger and to the crash service, and binds the
thread's exception class under a crash badge of its own, so a fault of the thread names it
(`register_with_procmgr` in `src/sys/thread/seraph.rs`). The registration costs one IPC per spawn
and nothing on any path that does not spawn, and past the process's first 16 threads a page of its
memory for every 32 more, which procmgr holds until the process ends. A process procmgr did not
create, whose `ProcessInfo` names no procmgr endpoint (procmgr and memmgr), sends none. A refusal or
a failed call leaves the thread unregistered, its faults reported without registers, apart from a
call that failed after procmgr received it: one the kernel cancels with `Interrupted`, or a runtime
thread's that times out at its spawner's call deadline (§ Runtime threads). procmgr has carried such
a call out, so the thread is registered, or refused, though the runtime cannot tell which. The
runtime does not repeat a failed call, since a repeat of one procmgr carried out registers the
thread twice: two entries, each with its crash badge. At a refusal for the bound, the heap or such a
page procmgr binds back a debugger's binding the thread copied, and at a `NOT_ATTACHABLE` refusal it
unbinds the thread as the declaration unbinds the process's threads, so its faults go unreported. A
`NOT_ATTACHABLE` refusal, from a process declared undebuggable (`DECLARE_NO_DEBUG`), stops every
later registration of the process, since the declaration is one-way, so a declared process registers
nothing.

The new thread makes the call, not its spawner, so a spawner never waits on procmgr, apart from
the spawner of one of the runtime's own threads, which waits for the thread to reach its wait,
and whose call deadline the thread's registration takes (§ Runtime threads), and the spawner of a
backed thread, which waits for the thread's stack touch with no deadline (§ Backed thread
stacks). Any of
procmgr's request workers serves a registration
([services/procmgr/README.md](../../services/procmgr/README.md) § Concurrency), so a request of
procmgr's blocked on the same process holds one worker and the registration goes to another. Only
while every worker is blocked does a new thread wait in its registration until one returns, before
running any of its code. Two processes that procmgr's requests can wait on spawn threads of their
own, and neither spawn can deadlock with such a request:

- **fatfs's helper threads.** procmgr reads a binary through fatfs (`CREATE_FROM_FILE`), and fatfs's
  main thread spawns its pressure and donation-end threads backed, waiting for each one's stack
  touch, and so for its registration, before it answers `FS_MOUNT` (`services/fs/fat/src/main.rs`
  module docs, Helper start). No namespace path reaches a filesystem whose mount is not answered, so
  no request of procmgr's waits on fatfs while those registrations wait on procmgr.
- **logd's resync helper.** procmgr writes its log through logd, and logd's main thread spawns the
  helper that walks `QUERY_LIVE_PROCESSES` after its death queue may have dropped a post
  ([services/logd/docs/ipc-interface.md](../../services/logd/docs/ipc-interface.md) § Death-queue
  resync). The helper registers as every spawned thread does. It exists to call procmgr: its
  registration waits on procmgr exactly as its query would, while logd's owner thread, which
  serves procmgr's write, goes on without it. That thread, logd's first spawned thread, registers
  before logd opens its gate, and logd waits for it to start (§ Owner thread there).
  procmgr writes lines serving a registration as it does serving any request: those of the checks
  a worker makes before each request (a crash service gone, a debugger gone, a crash binding not
  restored, and a refused `CSpace` top-up, once per streak of refusals;
  [services/procmgr/README.md](../../services/procmgr/README.md) § Concurrency and § CSpace
  headroom), and the line of a refused registration whose debugger binding it cannot bind back to
  the crash endpoint. procmgr's log sender sends them: a worker queues its line and calls nothing
  ([services/procmgr/README.md](../../services/procmgr/README.md) § Log sender), so a registration
  waits on no logd, whichever worker writes a line meanwhile and whether or not it holds the table
  lock. Only when procmgr could not start that sender does each worker send its own lines. While no
  logd receives (on a restart; on the first launch init-logd still serves the endpoint), each such
  line then waits out its bound (`LOG_CALL_TIMEOUT_MS`, or `LOG_CALL_UNANSWERED_TIMEOUT_MS` once
  procmgr's calls have waited that long unanswered).

Two patterns would deadlock once they hold every one of procmgr's request workers, and no in-tree
process follows either: a spawner that waits on its new thread without bound while procmgr waits on
that spawner, as a runtime thread's spawner would be in a process a request of procmgr's waits on
without bound (procmgr's unbounded calls go to memmgr, its endpoint and the nodes it serves, and to
procmgr's own crash decliner; its calls on a file server are bounded by `FILE_CAP_CALL_TIMEOUT_MS`);
and a process that hands procmgr a cap
which a newly spawned thread serves (a file or node for `CREATE_FROM_FILE`, say) before that
thread's registration has been served, so procmgr's call on the cap waits on a thread that waits
for a free worker. The second holds only until procmgr's bound on each call on a caller-supplied
file cap passes (`FILE_CAP_CALL_TIMEOUT_MS`, 10 s), which fails the create, or the read's deadline
does (`FILE_REQUEST_DEADLINE_MS`, 30 s, and for a fatal service's read up to 194 s).

## Runtime threads

The runtime starts two threads of its own. `std::os::seraph::log::send_from_thread` starts the
process's log sender (§ Held log lines), which waits for messages to send. `Command::spawn` starts a
child's death bridge for a child with any piped standard stream (`bridge_main` in
`src/sys/process/seraph.rs`): it waits on the child's end, then marks the pipes' peer dead, rings
their notifications, and completes `Child::wait` (§ Pipes). Both are spawned through
`thread::runtime_spawn` (`src/os/seraph.rs`), which leaves them out of the application's thread
count (§ Checkpoint) and returns only once the new thread is at its wait: the thread's main signals
its spawner right before its first blocking wait, and runs nothing between the signal and the wait
but the signal's own store and wake. What the wait itself needs it makes before the signal: the log
sender, which waits on a condition variable, makes its park notification (§ Synchronization
primitives) by a park of no time, so the wait takes no memory from the heap.

Every page a runtime thread touches on its way to its wait is therefore charged to the process
before `Command::spawn` or `send_from_thread` returns: its demand stack's top chunk above all, the
`DEMAND_CHUNK_PAGES` (16) pages its first instruction faults in (§ Spawned-thread stacks; [memmgr's
Memory Pool](../../services/memmgr/docs/memory-pool.md) § Demand faults). At its wait it touches
nothing; it runs again only when it wakes, the death bridge on the child's end and the log sender on
a queued message. A process that reads its own account (`QUERY_MEMORY_USAGE`) after a spawn
returns thus finds the spawn's whole charge, which svctest's `crashd_live_core` phase checks with
the death bridge kept off every CPU until the spawner blocks
([services/fixtures/crashme/README.md](../../services/fixtures/crashme/README.md)).

The wait covers the thread's registration with procmgr (§ Thread registration), which the thread
makes under its spawner's call deadline, if any (§ Call deadline), so a deadline that bounds the
spawner's calls bounds the wait too; the wait has no bound of its own. It ends on every path of the
thread that does not end the process: the thread signals at its wait, or drops its
signal when its main returns or unwinds first, which fails the spawn with an error. A fault that
kills the thread, a stack fault the pager refuses for the process's budget among them, ends the
whole process, the waiting spawner with it
([docs/process-lifecycle.md](../../docs/process-lifecycle.md) § Exit reason); a refused fault the
crash service holds for memory holds the spawner until the service resumes or declines it
([crashd Operation](../../services/crashd/docs/operation.md) § Hold).

---

## Call deadline

`std::os::seraph::with_call_deadline(deadline, f)` runs `f` with `deadline` as the calling thread's
call deadline, and `std::os::seraph::call_time_left` returns the time left to it (`None` outside
every deadline, zero once it has passed). A process bounds a step that waits on servers it does not
trust to answer, as crashd bounds a fault's report and a core dump
([services/crashd/docs/operation.md](../../services/crashd/docs/operation.md) § Bounds), and the
`deadline` fixture tests it
([program-modes § deadline](../../services/fixtures/program-modes/README.md#deadline)).

- **Bounded.** Every IPC call the runtime makes on the thread inside `f` carries the time left as
  its `SYS_IPC_CALL` timeout, which bounds its wait for a receiver and for the reply
  ([docs/ipc-design.md](../../docs/ipc-design.md)), and none is made once the deadline has passed:
  the calls of `std::fs` and of the `std::os::seraph` file and namespace functions,
  `std::process`'s spawn, `std::time::SystemTime::now`, `std::os::seraph::registry::lookup`,
  `std::os::seraph::read_verified`, `std::os::seraph::read_member`,
  `std::os::seraph::checkpoint::take`, and the system log
  (`log!`, stderr, a panic's message), whose own bound (`LOG_CALL_TIMEOUT_MS`) the time left
  shortens. A spawn, a verified read or a checkpoint that procmgr refuses `BUSY` is sent again
  after a pause (§ Verified data files), and not once the deadline has passed. A call that reaches
  the deadline fails as its API reports a failed call: `io::ErrorKind::TimedOut` where it returns
  `io::Result`, `UNIX_EPOCH` from `SystemTime::now`, `None` from the registry lookup, and a
  dropped line from the log. Such a call may have reached its server, which may have acted on it,
  and whose reply then finds no caller. A spawn's wait for its child's bootstrap requests
  (§ Bootstrap caps), which is a receive, ends at the deadline too, and fails the spawn `TimedOut`.
  The runtime thread that a piped `Command::spawn` starts (§ Runtime threads) makes its registration
  with procmgr under the caller's deadline, so the call's wait for that thread to reach its wait
  ends by the deadline too. A registration the deadline cuts before procmgr received it leaves the
  thread unregistered, and one cut after has been carried out (§ Thread registration). A `File`
  dropped past the deadline sends no `FS_CLOSE`: the session table keeps its open cap, and the
  process's next `File::open`, or its exit hook, sends the close within a bound of its own for the
  whole drain (`KEPT_CLOSE_DRAIN`) and that thread's deadline, whichever ends first, so a thread
  with no deadline does not wait without limit on a driver that did not answer; a close the bound
  stops stays kept. Until then the open stays in the process's session with its driver, its records
  charged to the process's node, and counts as an open `File` for a quiesce point (§ Checkpoint)
  ([Filesystem Driver Protocol](../../services/fs/docs/fs-driver-protocol.md) § Label 23:
  `FS_SESSION`).
- **Not bounded.** The calls to memmgr (the heap, the stacks, the registration of demand-paged
  regions, frames, the release of a `VerifiedData`): memmgr is the process's pager, so a stuck
  memmgr stops the process at its next page fault whatever a call's bound, and a heap call that
  failed would abort the process. The `DESTROY_PROCESS` with which a spawn that failed tears its
  child down, which nothing else releases: a call that only gives back what a failed operation
  took is not cut by that operation's deadline, so a spawn whose deadline passed may still wait
  for procmgr's answer to it, which stops the child and precedes its teardown. The same destroy of a
  child whose `Child` is dropped without a wait, which nothing else releases either; `Child::kill`
  is bounded and fails `TimedOut`. The `QUIESCE` calls with which `checkpoint::quiesce` enters and
  ends its point (§ Checkpoint): a call the deadline cut could leave procmgr recording a point the
  thread has left. The release of a `Checkpoint` on its drop, which nothing else releases. Every
  wait that is not an IPC call: a thread's join, a child's wait, a pipe, a sleep, a lock. A caller
  that needs a bound on calls of its own passes `call_time_left` to them, as `ipc::ipc_call_within`
  takes it.
- **Scope.** A deadline set inside `f` takes effect only when it is earlier than the one in force.
  The deadline in force before `with_call_deadline` is in force again once `f` returns, unwinds,
  or returns early, so nothing of it is left set. It is thread-local: a thread `f` spawns does not
  inherit it, so a new thread's registration with procmgr (§ Thread registration) waits for
  procmgr's answer, apart from one of the runtime's own threads, whose spawner waits for its
  registration, which it makes under the spawner's deadline (§ Runtime threads).

The runtime makes each bounded call through one helper that reads the deadline (`deadline_call`),
and the unbounded ones through three others, one for memmgr and the objects it serves
(`memmgr_call`), one for the teardown (`destroy_process_call`), and one for the quiesce point
(`checkpoint::quiesce_call`), all in `src/os/seraph.rs`.

---

## Held log lines

A log call waits on the log receiver for up to `LOG_CALL_TIMEOUT_MS` (5 s) when logd is not
receiving, as while svcmgr restarts it ([shared/log/README.md](../../shared/log/README.md)). The
rule: **a server makes no log call that can wait on the receiver while a request waits on it**,
under a lock its request path needs or on a request's path before its reply. Such a wait adds to
the request's time, and with every server on a chain of calls adding its own, a client's bounded
call times out: a create of logd's next instance whose binary is read through vfsd, fatfs and
virtio-blk while logd is down failed so. A hold keeps a lock's holders off the log; the log sender
(below) keeps a whole process off it. Who must use which:

- **A server that logs under a lock its request path needs** takes a hold with the lock: fatfs's
  driver lock and vfsd's `Locked`.
- **A server with a thread that must answer whatever logd does** opts in to the log sender at its
  start: sessiond, whose stop thread answers oomd, and oomd, which acts while memory is critical and
  logd may be down.
- **A server that a restart of logd waits on through a bounded call, and that logs before a
  reply,** opts in to the log sender at its start: virtio-blk, fatfs and vfsd, whose callers on
  the path bound their calls (procmgr's file reads, svcmgr's walk), and procmgr, whose stop,
  teardown and create the restart is made of
  ([procmgr § Log sender](../../services/procmgr/README.md#log-sender)); memmgr logs nothing
  ([svcmgr restart protocol](../../services/svcmgr/docs/restart-protocol.md)).
- **The server that restarts logd** opts in too: svcmgr, whose one thread for deaths, client
  requests and timers would otherwise wait on the logd it is about to restart. It starts its sender
  once its setup has succeeded ([svcmgr § Log sender](../../services/svcmgr/README.md#log-sender)).
- **A server that logs on a thread other processes' requests wait on, as many lines as one of its
  clients causes,** opts in too: devmgr, whose one DMA thread logs the IOMMU faults a driver's
  device raises ([devmgr § Log Sender](../../services/devmgr/docs/responsibilities.md#log-sender)).
- **A server that logs before a reply its caller bounds, under the lock that serves every device,**
  opts in too, since a hold sends its lines before the reply: the IOMMU drivers, whose one receive
  loop answers every mapping devmgr makes
  ([iommu/core](../../services/drivers/iommu/core/README.md)).
- **A driver kept through a system sleep, which logs on its control thread before a reply devmgr
  bounds, under the gate its requests pass,** opts in too: cmos-rtc, goldfish-rtc and tpm, through
  `driver_power::start` ([power](../../services/drivers/power/README.md)). virtio-blk, the fourth,
  has opted in at its start.
- **Any other process** sends its lines as it logs them.

`std::os::seraph::log::hold()` returns a `LogHold`. While it is alive, every log message the
calling thread sends on the process's log cap is queued on that thread, in order: `log!` and
`log!` with fields. `emit_line` is sent at once, past the hold and the log sender, since its caller
is told whether logd took the line, and so is `emit_line_on`, the same call on a log `SEND` the
caller names. When the hold is dropped, the queue is sent. A server takes the
hold with its lock and drops it after the lock, so the lines it logs under the lock, from its own
code or from a library it calls, are sent once the lock is free. fatfs's driver lock is taken this
way ([services/fs/fat/README.md](../../services/fs/fat/README.md)).

- **Nesting.** Holds nest on a thread, and only the drop of the outermost sends the queue.
- **Bound.** A thread's queue keeps `log::HELD_BYTES` (4 KiB) of messages. A message that does
  not fit is dropped, and its lines are counted with the lines logd refused past the process's
  window. The process's next log call reports them in its `log: <n> lines dropped` notice. A text
  message dropped this way cuts the line it would have continued. That line is ended before any
  more text is queued, or else when the queue is sent.
- **Allocation.** The queue is allocated, zeroed, at the thread's first hold and kept for the
  thread's life. A hold whose allocation fails holds nothing, and its lines are sent as they are
  logged.
- **Panic.** A panic's message is never queued. The thread's queue is sent first, then the
  message, so the panic's lines follow the lines that came before them. An abort
  (`std::process::abort`) sends no message of its own, and the lines queued when it is called are
  lost with the process.
- **Thread end.** A thread that ends with lines still queued drops them, and they are counted as
  dropped. That can happen only when the thread ends inside a hold, through a raw `thread_exit` or
  the process's exit. A thread about to end so calls `std::os::seraph::log::send_held()` first,
  which sends its queue without ending its holds.
- **Cost.** The thread counts its holds, and marks a queued line, in a thread-local without a
  destructor (`log::HoldState`). A hold whose thread queues nothing costs a few reads and writes of
  it, and its end reads and sends no queue, so a server that takes a hold on every turn pays little
  for it.
- **No heap.** Only `hold` reads the thread's queue slot, whose first use allocates; a log call on
  a thread that holds nothing reads a flag, so a log call before the heap exists, or after it has
  failed, is sent as it always was.
- **Not held.** A name registration (`register_name`) is sent at once.

A hold keeps the lock's holders off the log, but not the thread itself. The thread still waits on a
dead logd when it sends its queue, outside the lock, unless its process sends its lines from its log
sender, which then takes the queue.

### Log sender

`std::os::seraph::log::send_from_thread()` starts the process's log sender, a runtime thread
(§ Runtime threads) that sends every log message the process's threads log, so no thread of the
process waits on the log receiver. It is called once, at the start; there is no way back.

- **Queue.** Each message is queued, with the time it was emitted, on one process-wide queue of
  `log::SENDER_BYTES` (16 KiB), in the order the threads log them, and the sender sends them in
  that order, one at a time. A held thread's lines join it, in order, when its outermost hold ends.
- **Time.** A message goes out with its age, the time from its emit to its send, in its label, and
  logd stamps its line with the time it receives it less that age, so a line the sender sent late
  keeps the time it was logged ([logd IPC interface](../../services/logd/docs/ipc-interface.md)
  § `stream_labels::STREAM_BYTES`). The age is set at each call, so only the time that call waits
  for logd to receive the message, at most the call's bound, is left out of it.
- **Bound and loss.** A message that does not fit the queue is dropped, and its lines are counted
  with the lines logd refused; the process's next notice reports them. A log call never waits for
  room. A message whose call logd leaves unanswered is kept, and the sender calls again every
  40 ms (`SENDER_RETRY_MS`) until a call is answered, so the lines logged while logd is down wait in
  the queue for the next logd. A call that ended unanswered after logd took its message sends that
  line twice. A process killed without its exit or a panic, while logd is not receiving, loses
  what the queue holds, at most `log::SENDER_BYTES`.
- **Room.** `std::os::seraph::log::queue_takes(n)` says whether the queue has room now for `n` more
  messages of the largest size, so a process that logs on one thread, or whose threads log in turns,
  can keep lines of its own until none of them would be dropped. svcmgr asks, in its main thread's
  turn, before it logs its lines about logd's death ([svcmgr restart
  protocol](../../services/svcmgr/docs/restart-protocol.md#log-sink-start-and-emergency-print) § Log
  sink start and emergency print). It is `true` without a sender.
- **Flush.** `std::os::seraph::log::flush()` moves the calling thread's held lines to the queue and
  gives the sender the same time an exit does (below), then returns; without a sender it only sends
  the thread's held lines. A server about to answer a request after which the machine goes down
  calls it, under a call deadline of its own (`with_call_deadline`).
- **Panic and exit.** A panic, and the process's exit (`main`'s return or `std::process::exit`),
  move the thread's held lines to the queue, give the sender up to `LOG_CALL_TIMEOUT_MS` to send
  what it holds, less when the calling thread's call deadline is nearer, and send the rest from the
  calling thread within as long again, the lines left then dropped and counted; then the panic's
  message follows. A drain that ran out makes the process's later
  ones wait `LOG_CALL_UNANSWERED_TIMEOUT_MS` (10 ms) until a log call is answered, so a panic, whose
  message is several log messages, waits out a silent receiver once. Only
  the message the sender is sending when that bound ends, which the receiver has left unanswered
  that long, can arrive after them.
- **Cost.** One runtime thread, with its IPC buffer page and a spawned thread's stack
  (§ Spawned-thread stacks), and the queue, allocated at the call; nothing in a process that does
  not call it. A process whose sender cannot be started sends its lines as it logs them, and logs
  that once.

---

## Synchronization primitives

`std::sync::{Mutex, Condvar, RwLock, Once}` and `std::thread::{park, park_timeout}` all block
through one mechanism, the per-thread `Parker`, on a kernel Notification
(`SYS_NOTIFICATION_WAIT`, woken by `SYS_NOTIFICATION_SEND`,
[core/kernel/docs/syscalls.md](../../core/kernel/docs/syscalls.md)); none spins without bound
under contention. The backends are under `src/sys/sync/`.

- **Fast path.** An uncontended `lock`, `unlock`, `read`, `write`, `try_*`, a `park` whose token
  is already set, an `unpark` of a thread that is not parked, a `notify_*` with no waiter, and a
  completed `Once` are atomic operations only, with no syscall.
- **Park and unpark.** Each thread's `Parker` holds one token (`EMPTY`, `NOTIFIED`, `PARKED`)
  and a Notification of its own, retyped from the object slab on the thread's first blocking park
  and deleted when the `Parker` drops with the thread's last `Thread` handle. `unpark` sets the
  token and, when the thread is parked, sends on that Notification. `park` returns once it
  consumes the token, and may return without one (a stale wake, an interrupted wait), so every
  caller rechecks its condition and parks again. `park_timeout` waits on the same Notification
  with a timeout of whole milliseconds, a non-zero duration below one millisecond rounded up to
  one.
- **Waiter queues.** Every blocking type queues a node on the waiting thread's stack and wakes
  the node's thread by `unpark`, so a wake reaches the thread it names and no type holds a kernel
  object of its own. `RwLock` is upstream's queue lock (`sys/sync/rwlock/queue.rs`): a waiter
  spins a bounded number of times while no thread is queued, then queues and parks; an unlock
  wakes the oldest waiter when it is a writer and every waiter otherwise. `Mutex` is that lock's
  write side. `Condvar` keeps a FIFO of waiters under an internal `Mutex`, and `notify_all` wakes
  every one of them. `Once` is upstream's queue (`sys/sync/once/queue.rs`), and completion wakes
  every waiter.
- **No Notification.** When the `Parker`'s retype fails, the parked thread has no cap to wait on,
  and the next park retries the retype. Until one succeeds, `park` polls its token, stepping a
  `ruststd-spin-wait` `Backoff` between polls as the byte heap's `SpinMutex` does
  ([§ Byte heap](#byte-heap-system)): a bounded spin, then a sleep of `SLEEP_MS` before each
  poll. A `park_timeout` without a cap sleeps that long, or less when its duration is shorter,
  and returns. The sleep lets a thread that would `unpark` it, a lock holder among them, run on
  the parked thread's CPU when it runs below a strict-priority parked thread there
  ([core/kernel/docs/scheduler.md](../../core/kernel/docs/scheduler.md) § Scheduling Classes).

---

## Memory pressure

`_start` registers each process that has a memmgr endpoint for memmgr's memory-pressure signal
(`src/sys/alloc/seraph.rs`, `register_pressure`): it retypes a Notification, and hands memmgr a
Notify-only derivation of it with `REGISTER_PRESSURE`, asking for one bit on a change of level and
another on an opening of the draw room
([services/memmgr/docs/ipc-interface.md](../../services/memmgr/docs/ipc-interface.md) § Label 11).
A call cancelled with `Interrupted` is made again with a fresh derivation, which replaces any that
reached memmgr. A failure leaves the process unregistered, and nothing else depends on it.

`std::os::seraph` exposes the level and the signal
([services/memmgr/docs/memory-pool.md](../../services/memmgr/docs/memory-pool.md) § Memory
pressure):

- `memory_pressure()` reads the level (`MemoryPressure::Normal`, `Low` or `Critical`) from
  `QUERY_PRESSURE`, which memmgr serves every process.
- `commit_draw_room()` reads whether memmgr's draw room is open, room for a demand chunk's bytes
  that a fault on a committed page may take, and whether memmgr evicts for a committed draw found
  short since the room last opened, from one `QUERY_PRESSURE` reply, which carries no size
  ([services/memmgr/docs/memory-pool.md](../../services/memmgr/docs/memory-pool.md#commit) § Commit,
  Overcommit).
- `memmgr_pool_free_bytes()` reads the free pool's bytes from `QUERY_POOL_STATUS`, which memmgr
  serves only a process outside every session's tree; in a session it returns `None`
  ([services/memmgr/docs/ipc-interface.md](../../services/memmgr/docs/ipc-interface.md) § Badge
  Discipline).
- `memory_pressure_notification()` is the registered Notification, with every right, which memmgr
  sends `MEMORY_PRESSURE_BIT` on at each change of level, and `COMMIT_DRAW_ROOM_BIT` at each
  opening of the draw room, not at its closing; a server adds it to its wait set. Sends coalesce,
  so a wake's `MEMORY_PRESSURE_BIT` says that the level changed at least once, perhaps back to
  where it was.
- `wait_memory_pressure(timeout)` waits for `MEMORY_PRESSURE_BIT` and returns the level then; a
  wake that carries only `COMMIT_DRAW_ROOM_BIT` is taken and waited past. Each signal wakes one
  waiter of the process. A wait cancelled with `Interrupted` (a stop of the
  thread, or an upcall to it) waits again for what is left of `timeout`.

A process that registers another Notification itself replaces the runtime's, which memmgr then
signals no more.

---

## Checkpoint

`std::os::seraph::checkpoint` is the process's side of the checkpoint protocol
([docs/checkpoint-restore.md](../../docs/checkpoint-restore.md) § Quiesce point, § Checkpoint,
§ Restore entry and handle rebinding):

- `quiesce(timeout)` quiesces the process at the call, for its controller to take a checkpoint of
  it. It is refused, capturing nothing, off the main thread (`InvalidInput`), in a process that is
  not demand-paged, whose heap grows by grants since its demand floor could not be registered, or
  that procmgr refuses as one no restore can reproduce (`Unsupported`), and while a value holding a
  capability of the process is alive or the log sender holds a line it could not send in time
  (`ResourceBusy`, below). Otherwise it saves the caller's callee-saved registers, stack pointer and
  return address in a resume record on its stack, creates a Notification, sends procmgr `QUIESCE`
  with a Notify-only derivation of it and a stack address below the resume record as the restore
  stack pointer, waits on the Notification for what is left of `timeout` (without bound for a
  `timeout` past `Instant`'s range), and then sends the `QUIESCE` that ends the point, made again
  while it is interrupted, so the thread returns only after procmgr has ended it. Both calls are
  made outside any call deadline (§ Call deadline), and a failed entry is followed by an end, since
  it may have reached procmgr. It returns `Quiesced::Captured` when the Notification was signalled,
  its controller then holding a complete checkpoint of the point, and `Quiesced::NotCaptured`
  otherwise. In a process a restore created, the restore entry resumes the record and `quiesce`
  returns `Quiesced::Restored` with a `RollbackNotice`, whose `quiesced_at` is the monotonic time of
  the point.
- `take(process_handle)` sends procmgr `CHECKPOINT` on a process handle
  ([Child process handles](#child-process-handles)), with a copy of the caller's own memmgr
  endpoint as the account the checkpoint is charged to, and returns a `Checkpoint`: the object's
  pages, whether the capture is complete, and its handle, which `handle` lends, `into_raw` hands
  over and a drop releases (`OBJECT_RELEASE`, made again while a stop interrupts it, since nothing
  else releases it). A process at no quiesce point is refused `ResourceBusy`, one whose space
  another capture holds (`SPACE_HELD`, which the caller may ask again on) `WouldBlock`, and one
  procmgr could not mark (`NOT_RESTORABLE`) `Unsupported`; a launcher handle, which is no process
  handle, is refused `PermissionDenied`. A request procmgr refuses `BUSY` is
  sent again after a pause (§ Verified data files).
- `CommandExt::restore(object)` makes the next spawn of a `Command` a restore of the checkpoint
  whose handle `object` is (`CREATE_RESTORE`): the spawn sends a copy of the handle, which procmgr
  deletes, and no argv or env, since the restored process has its checkpoint's. That spawn takes
  the setting whatever its outcome, so a later spawn of the `Command` creates the child from its
  binary unless `restore` is called again. procmgr refuses a pinned
  restore (`InvalidInput`), a handle memmgr does not take (`InvalidInput`), and an object that is
  no checkpoint of the binary (`Unsupported`).

`quiesce` is refused while any std value that holds a capability of the process is alive, the
process's own stdio pipes aside, which `_start` attaches for the life of the process and the restore
entry replaces. Such a value names a slot or a server's request that a restore does not reproduce. A
thread the application spawned, until its cleanup has run (`src/sys/thread/seraph.rs`), an open
`std::fs::File`, a held `std::process::Child` and an open pipe end are such values, and so are,
among others, the `JoinHandle` of a thread that has ended until it is joined or dropped, a
`std::fs::ReadDir`, a `VerifiedData` and a `Checkpoint`. A thread detached by dropping its
`JoinHandle` holds nothing once it has ended. Each value counts itself through a field of the
runtime's `checkpoint::Held` type: the count is taken when the value is made and released when it is
dropped, so it cannot drift from the values alive. A value the application forgets (`mem::forget`)
keeps its count, and every later `quiesce` of the process is refused; that is accepted, as the leak
of the capability is. The runtime's own threads (§ Runtime threads) are spawned through
`thread::runtime_spawn` and not counted: their spawn returns once they are at their wait. A child's
death bridge is idle there whenever the counts are zero. The log sender (§ Log sender) is not while
it holds a line, and would then write the process's memory through the point, so `quiesce` first
gives it `LOG_CALL_TIMEOUT_MS`, or `timeout` when that is shorter, to send what it holds, and is
refused when it has not. The filesystem session table (§ Filesystem sessions) keeps its sessions'
caps past a quiesce point in a `rebound` static, which the restore entry forgets.

### Restore classes

A restore keeps the runtime's memory as captured, and every value in it that names a capability of
the captured process names a slot the new process does not hold. Every `static` of the crates whose
code runs in the restored process before `quiesce` returns (`runtime/ruststd/src/`, `shared/log/`
and `shared/registry-client/`), a `thread_local!` one among them, therefore carries its restore
class on a `// restore: <class>` line among the comment and attribute lines directly above it:

- `rebound`: its value names a capability of the process or state made from one (a cap slot, a
  mapping, a Notification, a registration with a server), or is a value two restores of one
  checkpoint must not share. A function marked `// restore: reset` in its own file names it, and
  sets it anew from the new process's caps without using the captured ones; the restore entry,
  `restore_entry` in `src/os/seraph.rs`, marked `// restore: entry`, calls every reset and resets
  the statics of its own file.
- `none`: a restore keeps its value as captured, since the value names no capability (a counter,
  a flag, a byte buffer) or names only what the restore remakes as it was (a memmgr region, the
  heap's bytes).

The `src-restore-class` rule of `cargo xtask lint-docs` ([xtask/README.md](../../xtask/README.md)
§ `cargo xtask lint-docs`) fails on a static without a class, an unknown class, a `rebound`
static no reset of its file names, and a reset the entry does not call. A runtime value that holds
a capability past a quiesce point outside a static, which only the main thread's `Parker` does,
records the restore count it was made under and drops the capability unused once the count moved
on.

---

## Implementation order

ruststd is implemented before [`libc/`](../libc/README.md), which is design intent and not
yet implemented. Native Rust `std` does not go through libc; it maps directly onto Seraph
primitives.

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/userspace-memory-model.md](../../docs/userspace-memory-model.md) | Three-surface VA model, frame-allocation contract |
| [docs/build-system.md](../../docs/build-system.md) | Std userspace target specs, including the inline stack probes that reach a thread stack's guard |
| [docs/process-lifecycle.md](../../docs/process-lifecycle.md) | ProcessInfo handover, `memmgr_endpoint_cap` discipline, process death |
| [docs/fault-handling.md](../../docs/fault-handling.md) | Pager fault reply: `FAULT_REPLY_FORWARD` declines an unregistered guard-page fault, which the exception handler declines in turn, killing the faulting thread as an unhandled fault |
| [docs/capability-model.md](../../docs/capability-model.md) | "Kill process" pattern: a terminal fault on any thread tears down the whole process |
| [services/memmgr/docs/ipc-interface.md](../../services/memmgr/docs/ipc-interface.md) | Wire shape of `REQUEST_MEMORY_CAPS`/`RELEASE_MEMORY_CAPS`, `REGISTER_REGION`/`UNREGISTER_REGION` |
| [services/procmgr/docs/ipc-interface.md](../../services/procmgr/docs/ipc-interface.md) | `REGISTER_THREAD`, which each spawned thread sends, and the `CREATE_FROM_FILE` and `CREATE_FROM_APP` a spawn sends |
| [services/viewd/docs/launch.md](../../services/viewd/docs/launch.md) | The job badge's resolves, `LAUNCH_VIEW` and `INHERIT_VIEW` an app's spawn sends, and referrals |
| [docs/filesystem-layout.md](../../docs/filesystem-layout.md) | The compatibility mapping std's compatibility variables follow |
| [abi/process-abi/README.md](../../abi/process-abi/README.md) | `ProcessInfo` layout and version gating |
| [shared/process-layout/README.md](../../shared/process-layout/README.md) | The stack reservation below every main-thread stack top; `main_stack_growth` |

---

## Summarized By

[abi/process-abi/README.md](../../abi/process-abi/README.md),
[Fault Handling](../../docs/fault-handling.md), [Namespace Model](../../docs/namespace-model.md),
[Process Lifecycle](../../docs/process-lifecycle.md), [Storage](../../docs/storage.md),
[Userspace Memory Model](../../docs/userspace-memory-model.md),
[runtime/libc/README.md](../libc/README.md),
[services/fixtures/program-modes/README.md](../../services/fixtures/program-modes/README.md),
[Filesystem Driver Protocol](../../services/fs/docs/fs-driver-protocol.md),
[logd IPC interface](../../services/logd/docs/ipc-interface.md),
[procmgr IPC Interface](../../services/procmgr/docs/ipc-interface.md),
[`.svc` Service Definitions](../../services/svcmgr/docs/service-definitions.md),
[shared/recv-pool/README.md](../../shared/recv-pool/README.md)
