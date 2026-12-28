# ubench

The userspace benchmark suite: it measures, in cycles, what the system's userspace paths cost a
process, and logs one result line per measurement. It is a harness, installed as
`/system/tests/ubench` ([docs/testing.md § Sysroot layout](../../docs/testing.md#sysroot-layout)),
and the CI `bench` cell boots it under icount beside the ktest benchmarks ([docs/testing.md §
Benchmarks](../../docs/testing.md#benchmarks-bench-cell)).

---

## Running

svcmgr spawns ubench from
[`rootfs/system/config/svcmgr/tests/ubench.svc`](../../rootfs/system/config/svcmgr/tests/ubench.svc),
which svcmgr does not scan. To run it, stage it with `mkdisk --ubench`, which copies the recipe into
`/system/config/svcmgr/services/`, removes every recipe that starts a program and the terminal's
recipe by name (so that the terminal adds no output of its own to the framebuffer `console_write`
measures), and stages sessiond's test recipe over its default
([docs/testing.md § Gating](../../docs/testing.md#gating)) and the services layer's image profiles,
less each that starts its session at boot, whose view service and leader would run beside the
measurements; logd's framebuffer sink, at its default level of critical, draws no line of a run
that fails nothing:

```sh
cargo xtask build --arch x86_64 --release
cargo xtask mkdisk --arch x86_64 --repack-only --ubench
cargo xtask run --arch x86_64 --icount --cpus 1 --display framebuffer --runs 1 --timeout 900 \
    --save-logs target/xtask/bench/ubench
```

`--icount` on the release build gives the counts the `bench` cell compares, since the cell boots
the release profile ([docs/testing.md § Benchmarks](../../docs/testing.md#benchmarks-bench-cell));
without `--icount` the counts are time on the host. A boot without `--display framebuffer` has no
framebuffer, and `console_write` logs a SKIP line. The recipe seeds `devmgr.class.framebuffer`, the
class `console_write` writes through, `pwrmgr.shutdown`, through which ubench powers the system
off once it logged its pass marker, and `sessiond.deny`, on which it waits for sessiond's start
(§ Settled CPU).

---

## Source Layout

```
services/ubench/
├── Cargo.toml
├── README.md
└── src/
    ├── main.rs            # Seeds, the pin, the benchmark sequence, the marker, power-off
    ├── harness.rs         # The pin, the waits for the boot's start-up work, the settle, the CPU
    │                      #   count, the counter calibration, the result and SKIP lines, the start
    │                      #   of a thread count's workers, the process's memory charge
    ├── ipc_rt.rs          # ipc_rt: call and reply with a server thread on the same CPU
    ├── fault.rs           # fault_fill and fault_scaling: demand faults and grants
    ├── cow_fault.rs       # cow_fault: copy-on-write breaks of a memory object's pages
    ├── cap_lookup.rs      # cap_lookup: handle resolutions by several threads at once
    ├── shmem_ring.rs      # shmem_ring: the stdio pipe's byte ring
    ├── pipeline.rs        # pipeline: a producer and a consumer thread, neither pinned
    ├── console.rs         # console_write: FB_WRITE_BYTES to the framebuffer driver
    ├── fsbench.rs         # fsbench: /system/tests/fixtures/programs/fsbench at its full counts
    ├── empty_window.rs    # empty_window: two counter reads with nothing between them
    ├── fault_rate.rs      # fault_rate: one faulting process per CPU, timed from CPU 0
    └── tlb_reach.rs       # tlb_reach: dependent reads in a demand region, 4 MiB and 256 MiB
```

---

## Benchmarks

ubench runs its benchmarks in the order below, each to its end before the next. Every sample is
read from [shared/bench](../../shared/bench/README.md)'s `Counters`, `rdtsc` on x86_64 and
`csrr cycle` on riscv64. riscv64 keeps no two harts' `cycle` counters in step, so every thread
that measures is pinned to one CPU before it opens its counters: ubench's own thread to CPU 0,
and each `fault_scaling`, `cow_fault` and `cap_lookup` worker to its own. Each benchmark runs
untimed warm-up iterations before its timed ones, on a settled CPU (§ Settled CPU).

| Benchmark | Variant | One sample | Timed samples |
|---|---|---|---|
| `ipc_rt` | `words=0\|6\|7\|64` | One `ipc_call` to a server thread of ubench pinned to CPU 0, which receives with `ipc_recv` and answers with `ipc_reply` carrying the call's data words back ([shared/ipc](../../shared/ipc/README.md)). 6 is the most data words that travel in registers, 7 the first count past it, 64 the most a message holds | 1024 per count, after 64 |
| `fault_fill` | `path=fault pages=1\|16\|32`; `path=grant pages=16`; `path=grant pages=16 affinity=any` at more than one CPU | `fault`: one demand fault backing `pages` pages, the window memmgr chose from the region's access pattern ([memmgr Memory Pool § Demand faults](../memmgr/docs/memory-pool.md#demand-faults)): the store's delivery to memmgr, memmgr's backing of the window (run selection, zeroing, the maps) and the resume, in a region `register_demand_paged` registered, whose registration funds its page tables, so no sample funds any. Untimed stores first bring the region to the pattern's state, then each timed store is one fault of the row's window: `pages=1` stores into page 7 of every other chunk, after the 8 isolated faults that turn the region sparse (`SPARSE_SCORE`); `pages=16` stores into the first page of chunks in pairs, a chunk left out after each pair, so each fault backs its chunk, `DEMAND_CHUNK_PAGES`; `pages=32` stores into the first page past a sequential stream, whose window has grown to `WINDOW_MAX` (32). Before each row, untimed, ubench backs and releases a region of the row's size, so the row's faults draw frames memmgr has just freed, whose lines the zero finds in the cache: the same frame state whatever the rows before backed. A row that drew past them would zero frames the cache no longer holds, at two to four times the cycles (x86_64 under KVM: 6 to 8 thousand for a 16-page chunk against 17 to 24 thousand). `grant`: `REQUEST_MEMORY_CAPS` for the chunk's pages with `REQUIRE_CONTIGUOUS`, the cap's map into a reservation with `mem_map_funded`, which funds page tables when the map is refused for want of them, and the first store into it: the cost of one 16-page chunk. The chunks start at the first 2 MiB boundary of their reservation (the span one last-level page table maps on both architectures) from which all their spans lie inside one 1 GiB span: the reservation's first 2 MiB boundary, or, when the spans from there would cross a 1 GiB boundary, that boundary. So the chunk that opens a span, which takes the kernel's new table zeroed inside its window, is every 32nd chunk from the first in every boot, where a base anywhere else in its span would move those windows with the arena's ASLR draw; the reservation, of twice the chunks' spans and one span more, holds such a base wherever the arena places it. The base is 64 KiB-aligned with it: memmgr carves a whole-chunk grant at a 64 KiB-aligned frame where its pool allows ([Userspace Memory Model § Page Reservations](../../docs/userspace-memory-model.md#page-reservations), Placement), and the riscv64 kernel maps a chunk as one Svnapot group only when its address is aligned too, so the row measures that one map in every boot whose pool allows it. Around each grant, outside its counter reads, ubench reads memmgr's pool status twice before it, the first read's turn filling memmgr's caches, and once after it, and at one CPU the row fails when the window held a cache refill, moved memmgr's metadata, or did not draw one chunk from the receive thread's run cache (`QUERY_POOL_STATUS` `data[35]`, `data[20]`, `data[23]`; [memmgr Memory Pool § Per-CPU caches](../memmgr/docs/memory-pool.md#per-cpu-caches)): each grant then draws its chunk the same way whatever layout memmgr's pool was left in. The grants do not cost alike: each links its region id, the next of the process's ascending sequence, into its record's grant tree, an AA tree ([memmgr Memory Pool § Per-Process Tracking](../memmgr/docs/memory-pool.md#per-process-tracking)), whose rebalancing after an insert follows the tree's count, so consecutive grants alternate between the cost with no rebalancing step and the cost with one or more (x86_64 under icount: about 28600 instructions against 29000 to 30800), and half of any run of consecutive grants are the cheap ones. The line is therefore an amortized row and reports its samples' mean as `mean=`, which the gate compares ([shared/bench/README.md § Amortized rows](../../shared/bench/README.md#amortized-rows)) | 64 per row, after 8 (`path=grant`: after 4); `affinity=any`: 128 grants in 8 windows of 16, after 4 |
| `fault_scaling` | `threads=1\|2\|4\|8 pages=16` | The `path=fault pages=16` sample of `fault_fill`, in its pattern, taken by k threads at once: thread i is pinned to CPU i, opens its own counters there and registers its own region, and all start their timed stores together, after an untimed back and release of k regions' pages, as `fault_fill` primes its rows. The line of k holds every thread's samples. A count above the CPUs online logs a SKIP line | 64 per thread, after 8 |
| `cow_fault` | `threads=1\|2\|4\|8` | The first store into one page of a private read-write attachment of a sealed memory object ([memmgr Memory Pool § Memory objects](../memmgr/docs/memory-pool.md#memory-objects)): the write fault's delivery to memmgr, memmgr's copy of the object page into a page it draws for it and the copy's map over the page, and the resume. ubench seals the object once, 68 pages from one contiguous grant, each page marked in its last word; k threads, thread i pinned to CPU i with its own counters and its own private attachment of the whole object, store into their pages at once, so no two stores share a page, and each then checks that every page holds its store and its object page's mark. The line of k holds every thread's samples. A count above the CPUs online logs a SKIP line | 64 per thread, after 4 |
| `cap_lookup` | `threads=1\|4\|8 slots=distinct\|shared` | 16 `SYS_CAP_INFO` calls reading `CAP_INFO_TAG_RIGHTS` of a Notification cap (`calls=`), each of which resolves the handle in ubench's `CSpace`, pins the object, reads the slot's tag and rights and drops the pin ([core/kernel/docs/capability-internals.md § Storage: Hybrid Radix Directory](../../core/kernel/docs/capability-internals.md#storage-hybrid-radix-directory)), taken by k threads at once: thread i is pinned to CPU i and opens its own counters there. `distinct` gives each thread a cap of its own to a Notification of its own, so no two threads share a slot or an object; `shared` gives every thread one cap. The line of k holds every thread's samples. A count above the CPUs online logs a SKIP line | 256 per thread, after 32 |
| `shmem_ring` | `bytes=64\|512\|4096\|65536 wrap=no\|yes` | `bytes` moved through a byte ring of the stdio pipe's capacity, 2048 bytes ([shared/shmem](../../shared/shmem/README.md), `runtime/ruststd/src/sys/pipe/seraph.rs`): `SpscWriter::write` of what fits, `SpscReader::read` of it, until every byte passed, as a pipe's writer and reader take turns. One thread does both, so a sample is the copies and the index updates, with no notification or IPC. The ring copies a write or a read as two segments where it passes the body's end, so every sample starts at a stated ring index, reached by an untimed transfer before it. `wrap=no` starts at index 0, where no copy splits. `wrap=yes` starts half the transfer, or half the ring when the transfer is larger, before the body's end: the first write and read split into halves, as does every ring-full of a larger transfer | 256 per size and `wrap`, after 16 |
| `pipeline` | `work=0\|1024\|8192\|65536` | A window of 64 items, 64 bytes each, passed from a producer thread to a consumer thread through a byte ring of the stdio pipe's capacity, 2048 bytes, with the pipe's doorbell protocol ([shared/shmem § Doorbell protocol](../../shared/shmem/README.md#doorbell-protocol)); each side runs `work` iterations of a multiply-add chain per item, a fixed instruction count wherever it runs. Neither thread is pinned: ubench's thread spawns the producer and the producer the consumer. ubench's thread times the window from CPU 0 (below) | 32 per `work`, after a calibration and 2 |
| `console_write` | `bytes=64\|4096` | `bytes` of text, lines of 63 letters and a newline, sent to the framebuffer driver as `FB_WRITE_BYTES` calls of at most 512 bytes each, as the terminal sends its child's output (`services/terminal/src/output.rs`). Before each size's warm-up, untimed writes of 4096 bytes fill the screen, so every timed write of either size scrolls it, whatever the screen held before | 64 per size, after 16 |
| `fsbench` | — | [`/system/tests/fixtures/programs/fsbench`](../fixtures/fsbench/README.md) spawned with no iteration count, its full benchmark, which logs its own `fsbench.read`, `fsbench.write` and `fsbench.open` lines | as fsbench's |
| `empty_window` | — | Two counter reads with nothing between them: the offset every other line includes ([docs/testing.md § Benchmarks](../../docs/testing.md#benchmarks-bench-cell)) | 1024, after 64 |
| `fault_rate` | `procs=1\|2\|4\|8 pages=16` | A window in which k processes, process i pinned to CPU i, each take the first store into 16 chunks of a region of its own, `DEMAND_CHUNK_PAGES` pages each, so that memmgr backs `window_ops=` 16·k chunks, one fault each. Each process is [`program-modes faultstorm`](../fixtures/program-modes/README.md#faultstorm) in `touch` and the `paired` layout, whose chunks no fault's window joins; between two windows each replaces its region with a fresh one, untimed. So each window draws the frames the processes' previous regions freed, after the untimed windows, a frame state the row sets itself. The turns of the replacement's requests fill memmgr's caches to their bound ([memmgr Memory Pool § Per-CPU caches](../memmgr/docs/memory-pool.md#per-cpu-caches)). At one CPU in the bench cell's 512 MiB a receive thread's run cache holds 32 chunks (`CACHE_CHUNKS_MAX`), so a window's 16 chunks take half of it: the line at one CPU measures demand faults served from the caches, with no refill in the window, and fails when its windows held one (`refill` holds, below). A 17th chunk would put a refill in every window. A refill's selection from the pool walks the free pool's trees, whose layout the boot's host-timed history leaves and no benchmark can set, so no row gates its cost: it is reported, ungated, in the upper percentiles of `fault_fill` and `fault_scaling` and in the lines at more than one CPU, where the bound is 15 chunks and the windows hold refills. ubench's thread times the window from CPU 0 (below). A count above the CPUs online logs a SKIP line | 16 per count, after a calibration and 2 |
| `tlb_reach` | `mib=4\|256` | 4096 dependent 8-byte reads (`accesses=`) in one demand region of 256 MiB, each read's word holding the address of the next: a chase round one random cycle (Sattolo's shuffle, fixed seed) through 32768 words, each alone in its aligned pair of cache lines and at the same offset in its page in either case. `mib=256` puts each word in a page of its own, every other page of the region; `mib=4` packs 32 into each of the region's first 1024 pages | 64 per case, after 8 (one lap of the cycle) |

Each `fault` line of `fault_fill` carries two extras, read outside the timed window from ubench's
own charge, `QUERY_MEMORY_USAGE` before and after each store: `faults=`, the timed stores memmgr
backed pages for, and `backed_pages=`, the pages it backed for them. A store whose page an earlier
fault already backed adds to neither, so `faults=` at `n=` and `backed_pages=` at `n=` times
`pages=` show that every sample was one fault of the row's window. Each `grant` line of
`fault_fill` but the window row's carries `mean=`, its samples' mean, rounded down: it is an
amortized row ([shared/bench/README.md § Amortized
rows](../../shared/bench/README.md#amortized-rows)), and `bench-check` compares the mean.

The `path=grant affinity=any` line of `fault_fill` is a window row ([shared/bench/README.md § Window
rows](../../shared/bench/README.md#window-rows)): 128 grants of the `grant` sample in windows of
`window_ops=` 16, taken by ubench's thread with its affinity cleared between the window's two
counter reads, as fsbench's `affinity=any` rows take theirs. The pinned `grant` line measures a
caller the synchronous wake rule never places beside memmgr, which outranks it; this one measures
the caller it can place there ([core/kernel/docs/scheduler.md](../../core/kernel/docs/scheduler.md)
§ Thread Assignment). It carries `remote_wakes=`, the thread's wakes linked on another CPU than its
waker's over the counted windows (`CAP_INFO_THREAD_PLACEMENT`): one per grant while memmgr's reply
wakes it from another CPU, none while memmgr serves it on its own. At one CPU the case logs a SKIP
line.

`pipeline` measures where the kernel runs two threads that hand work to each other, as
[core/kernel/docs/scheduler.md § Thread
Assignment](../../core/kernel/docs/scheduler.md#thread-assignment) places them, so neither is
pinned, and neither can read a counter that times a window: either may move between two reads.
ubench's thread, pinned to CPU 0, is the pipeline's head and tail instead. Per window it reads its
counter, wakes the producer through a notification, waits on another for the consumer's word that
the window's 64 items have passed, and reads again, so a sample is the window's elapsed cycles on
CPU 0 wherever the pair ran, a window row ([shared/bench/README.md § Window
rows](../../shared/bench/README.md#window-rows)); throughput is `window_ops=` over the sample. The
window holds what the observer costs it: the producer's wake from CPU 0 at its start, which is the
first placement each window asks of the kernel, and the observer's own wake at its end, once per 64
items. The observer is blocked for the rest of the window and takes no CPU time from the pair. At
one CPU the three threads share the CPU and the window never idles; at more, CPU 0 halts when
nothing else runs there, and a window counts that time only if the counter runs through a halt.
Every window in which CPU 0 halted is therefore checked against the kernel's elapsed microseconds
([shared/bench/README.md § Window rate check](../../shared/bench/README.md#window-rate-check)), its
halts read by marks of the line's idle-halt span around it; a window in which CPU 0 did not halt
counts as read, since its counter ran throughout. A second pair of counter reads, outside the
clock's, judges a checked window, and a window whose outer cycles fall short of its elapsed time,
because the counter stopped, is left out of the samples and counted in `clock_stopped=`, and a line
all of whose windows were left out is the benchmark's FAIL line, which names `window_us=`. Each
line's extras, after its summary: `window_ops=`, the items a sample holds; `apart=`, the timed
windows at whose end the two threads were last on different CPUs; `clock_stopped=`; and
`window_us=`, the mean elapsed microseconds of a timed window, over every one, which gives the
throughput even where every window was left out. The line at one CPU gates like every other; the
lines at more report. After each result line ubench logs `pipeline placement: work=<n> cpus=<k>`
with `remote_wakes=`, `idle_wakes=`, `wake_moves=` and `pulls=`: how much the two threads'
placement counters grew over the timed windows, summed, from the counters
[core/kernel/docs/scheduler.md § Placement
Counters](../../core/kernel/docs/scheduler.md#placement-counters) names. They take a line of their
own so that the result line stays within the bytes the log carries whole (below).

`fault_rate` measures the demand faults the system serves per second when every CPU faults at once,
which memmgr's receive threads, one per CPU, serve together, each fault's bookkeeping in a section
of the ledger lock G and its run's write and map with G released ([memmgr Memory Pool §
Concurrency](../memmgr/docs/memory-pool.md#concurrency)). No one process can time the window, which
the faults of all of them make, so ubench's thread, pinned to CPU 0, times it as `pipeline`'s
observer does: per window it reads its counter, writes each process its start byte, `t`, reads each
one's answer that its chunks are backed, and reads its counter again, a window row
([shared/bench/README.md § Window rows](../../shared/bench/README.md#window-rows)). Process 0
shares CPU 0 with the observer, which is blocked in its read for most of the window. Every window in
which CPU 0 halted is checked against the kernel's elapsed microseconds as `pipeline`'s are, the
windows left out counted in `clock_stopped=`, and a line all of whose windows were left out is the
benchmark's FAIL line. The window also holds each process's wake by its start byte and the wait for
the slowest one's answer, so the rate is not taken from it: each process times its own round on the
kernel's elapsed clock, from its start byte to its last chunk backed, and answers with that span
([program-modes § faultstorm](../fixtures/program-modes/README.md#faultstorm)). Each line's
extras: `window_ops=`, the chunks a window backs; `clock_stopped=`; `window_us=`, the mean
elapsed microseconds of a timed window, over every one; and `faults_per_s=`, the sum over the
processes of each one's chunks per its own mean span over the timed windows, in chunks per second
([shared/bench/README.md § Concurrent spans](../../shared/bench/README.md#concurrent-spans)), the
rate whose ratio between 8 CPUs and 1 judges memmgr's fault path's scaling, and which in host mode
includes the reference host's own slowdown at 8 busy CPUs ([docs/testing.md §
Benchmarks](../../docs/testing.md#benchmarks-bench-cell)). The line at one CPU
gates like every other; the lines at more report.

`faults_per_s=` is not the window's rate, `window_ops=` × 1000000 / `window_us=`, which counts each
window's start and finish with its faults. The 8-to-1 ratios #266 and #2071 record from that window
rate, 0.47 (PR #1780) and 2.32 (after PR #2054), are in the window's measure, which `faults_per_s=`
took until the processes timed their own spans. Each line still carries both terms, so its window
rate can be computed; a ratio is compared only with one in its own measure. After each
result line ubench logs `fault_rate locks: procs=<k> cpus=<n>` with `ledger_contended=`,
`ledger_spins=`, `stripe_contended=`, `stripe_spins=`, `shared_contended=` and `shared_spins=`:
how much memmgr's lock-wait counts grew over the timed windows, summed, each window's growth read
from two `QUERY_POOL_STATUS` replies (`data[24]` to `data[27]`, `data[43]` and `data[44]`,
[memmgr IPC Interface § Label 6](../memmgr/docs/ipc-interface.md#label-6-query_pool_status)) taken
outside its counter reads, while every process waits. They count lock takes, not faults:
`ledger_contended=` the exclusive takes of the ledger lock that found it held, or held shared, and
`ledger_spins=` the spin iterations they made until it served them, `stripe_contended=` and
`stripe_spins=` the same of the per-process stripe locks, and `shared_contended=` and
`shared_spins=` the same of the ledger lock's shared takes, which wait for an exclusive hold
([memmgr Memory Pool § Concurrency](../memmgr/docs/memory-pool.md#concurrency)). A fault takes the
ledger lock in at least two sections, shared for the common fault and exclusive for any other, a
cache refill after its reply takes it again, and the counts also hold the takes of every other
request memmgr served in those windows, so `ledger_contended=` can exceed the faults the windows
served, `window_ops=` times 16. After the locks line ubench logs one
`fault_rate holds: procs=<k> cpus=<n> kind=<kind>` line for each kind of hold of memmgr's ledger
lock, in the order `fault_take`, `fault_end`, `refill` and `other`, its exclusive holds, which
`data[31]` to `data[38]` define, then `fault_take_shared` and `fault_end_shared`, a fault's
shared holds, which `data[39]` to `data[42]` define ([memmgr IPC Interface § Label
6](../memmgr/docs/ipc-interface.md#label-6-query_pool_status)), read with the lock waits: `holds=`,
how much the kind's holds grew over the timed windows, summed; `held_us=`, the microseconds the
kind's holds held the lock, from the ticks of the cycle counter memmgr reads on each holder's CPU at
every take and release, converted at the rate ubench calibrated on its own CPU's counter, which
advances at the same rate; and `median_ns=`, the median over the timed windows of a window's ticks
per hold, in nanoseconds, of the windows with a hold of the kind. A hold during which
its CPU stopped running, as a virtual CPU the host deschedules does, adds that time to `held_us=`,
and moves `median_ns=` only when it falls in half the windows or more. After the holds lines ubench
logs `fault_rate spans: procs=<k> cpus=<n>` with `span_us=`, one process's mean span of one timed
window, and `spread_us=`, the mean over the timed windows of the latest start less the earliest, the
part of a span in which fewer than k processes were faulting. It runs after every benchmark
but `tlb_reach`, so that its processes' deaths and the pages memmgr reclaims from them fall in no
other benchmark's windows: memmgr serves that reclaim before the faults that back `tlb_reach`'s
region, which precede its first window.

`tlb_reach` measures what a read costs as the pages it reaches outgrow the TLBs, on the demand path
a process's own memory takes (`register_demand_paged`), the path that large pages for userspace
change (#44). Its two cases read 32768 words in the same order, each at the same offset in its page
in both and alone in its aligned pair of cache lines, so that no adjacent-line prefetch fills a line
another read takes; they differ in how many pages the words spread over: 32768 at `mib=256`, past
every level of a TLB of 4 KiB pages, and 1024 at `mib=4`, within a second-level TLB. The
instructions, the number of lines and their offsets are the same in both, so `mib=256` less `mib=4`
in host mode, read as below, is the translation's cost, the walks and the page-table lines they
read, together with whatever the physical frames memmgr backed each case with do to the caches'
sets, which neither case chooses. With no hardware event counter on a line ([shared/bench/README.md
§ Event counters](../../shared/bench/README.md#event-counters)) that difference is how the cost is
read. Under icount both cases count the same instructions, and their lines guard the loop and the
absence of a fault in it. On the reference host the host-mode `mib=256` line is bimodal from boot to
boot, and `mib=4` is not: of the five boots its baseline was taken from, three read a `mib=256` p50
of 385k to 532k cycles and two 1.57M to 1.77M, while `mib=4` read 201k to 320k in all five, so its
band is wide and one boot's difference carries the mode it fell in (75k to 1.45M over those boots).
A comparison of a mechanism with it, such as large pages, therefore boots each image at least five
times under the grant and compares each image's lowest `mib=256` and lowest `mib=4` p50 over its
boots, never one boot's difference with another's or with the stored baseline. Each read takes its
address from the one before it, so no two walks overlap and no prefetcher predicts the next line.
The windows run whole laps of the cycle, so the chase ends at its first word, which the case checks
after its last window.

Before its windows the benchmark backs every page of the region by a store, so no timed read
faults, and it holds the region resident: memmgr sweeps, harvests and evicts only while its
pressure level reads `LOW` or `CRITICAL` ([memmgr Memory Pool §
Eviction](../memmgr/docs/memory-pool.md#eviction)). A level other than `NORMAL` once the region is
backed logs a SKIP line naming the level, and a case whose resident or swapped pages
(`QUERY_MEMORY_USAGE`) moved across its windows, or after which the level no longer reads
`NORMAL`, fails. A boot at `cargo xtask run`'s default 512 MiB, the bench cell's, holds the region
at `NORMAL`; a smaller one may log the SKIP line, after which the bench cell fails on the
baselines no run measured. It runs last, so that its region's release falls in no other
benchmark's windows.

Both lines carry two extras, read from memmgr's `QUERY_POOL_STATUS` before and after the stores
that back the region, outside every timed window: `windows_reserved=`, the superpage windows
memmgr reserved meanwhile (`data[46]`), and `windows_whole=`, the windows a fault filled
meanwhile, each then backed whole from its one aligned run (`data[47]`) ([memmgr Memory Pool §
Superpage windows](../memmgr/docs/memory-pool.md#superpage-windows)). They count every process's
windows, and they tell a boot whose `mib=256` line reads the 4 KiB figure because memmgr reserved
no window (no rise of `windows_reserved=`) from one whose windows were filled but not mapped or
kept as large leaves (`windows_whole=` risen by the region's windows). A failed read leaves both
out.

### Settled CPU

Before each measured loop, its warm-up included, ubench settles the measuring thread's CPU
(`harness::settle`, through [shared/bench § Settling](../../shared/bench/README.md#settling)): it
sleeps 1 ms at a time until a sleep in which the CPU halted, which the CPU does only once no thread
waits to run there. After 100 sleeps none of which saw a halt, the benchmark fails with that reason
rather than measure. A worker of `fault_scaling`, `cow_fault` and `cap_lookup` settles its own CPU
as the last step of its set-up, before it arrives at the gate, so the workers still start together;
`pipeline` and `fault_rate` settle CPU 0 before their calibration, and `fault_fill path=grant
affinity=any` before its warm-up grants. The sleeps fall before the idle-halt span opens, so a
line's `idle_halts=` counts none of them. fsbench, which the `fsbench` benchmark spawns, settles
CPU 0 the same way before each of its timed loops
([fsbench § Method](../fixtures/fsbench/README.md#method)).

A settle does not see a thread woken by the tick that ends its own sleep ([shared/bench §
Settling](../../shared/bench/README.md#settling)), nor one a device wakes later, in the loop. So
start-up work of the ubench image that goes on after ubench starts must end before the first row,
and whoever adds a service to that image checks that its start does. Two pieces of it do go on, and
ubench waits for the end of each before its first benchmark:

- init's reap: the kernel's reaper tears init's objects down after procmgr's reap has deleted them,
  init's CSpace last. ubench asks procmgr whether init is reaped and its CSpace freed
  (`QUERY_INIT_REAP`, [procmgr IPC Interface](../procmgr/docs/ipc-interface.md)), every 1 ms for at
  least 30 s;
- sessiond's start, which reads its configuration from the disk and waits for logd's handover.
  ubench calls sessiond through its `sessiond.deny` seed, a `SEND` without a right that sessiond's
  test recipe provides: the call waits, for at most 30 s, until a service thread receives it, and is
  then refused. What sessiond's start still does after that needs only the CPU, so the next settle
  sees its end: it starts no session, since the ubench staging removes each profile that starts one
  at boot, and reads no provisioning statement, since its test recipe runs it with `hold`.

A loop that opened while either ran could open with a thread waiting that the reap or sessiond woke,
the kernel's reaper or logd among them, or have one arrive as it ran, and that thread would wait
through the rest of `ipc_rt`'s loop, which is shorter than one turn at ubench's level. ubench fails
its set-up when a wait's time runs out, a call fails, or procmgr or sessiond answers anything else.

Every row is therefore measured with no thread of an earlier step, or of the boot's start-up,
waiting on the measuring CPU as its loop opens. Without the settle, a thread an earlier step woke
can still wait there: after a result line, logd's sink writer, which writes the line after the log
call has returned ([logd](../logd/README.md) § Role). While it waits, each direct switch of an IPC
call or reply, which tests the run queue before it passes the CPU to the woken thread
([core/kernel/docs/scheduling-internals.md § Wake Protocol
Invariants](../../core/kernel/docs/scheduling-internals.md#wake-protocol-invariants)), costs more,
about 37 instructions per `ipc_rt` round trip on x86_64 under icount, until a timer tick lets the
waiting thread run, at a point that follows the tick's phase, which is at host time
([docs/testing.md § Benchmarks](../../docs/testing.md#benchmarks-bench-cell)). A one-CPU `ipc_rt`
line then took one of two values from boot to boot, whichever held for most of its loop.

The rows therefore do not show what a thread waiting on the CPU adds to a direct switch. No row of
ubench or of ktest's Tier 3 ([core/ktest/README.md](../../core/ktest/README.md)) measures a direct
switch with another thread waiting, so no gated row measures that cost.

---

## Output

Lines are logged under the name `ubench`. The run opens with `starting`, and each benchmark then
logs one of:

- its result lines, in the form
  [shared/bench/README.md § Result line](../../shared/bench/README.md#result-line) specifies, with
  suite `ubench` (fsbench's under its own name and suite):

  ```text
  bench ubench.<name> <variant> arch=<arch> cpus=<k> unit=cycles n=<n> min=<v> p50=<v>
      p90=<v> p99=<v> max=<v> [faults=<n> backed_pages=<n>] [mean=<v>] [window_ops=<n> ...]
      idle_halts=<n>
  ```

  wrapped above for width only, `idle_halts=` being the halts of the measuring CPU over the measured
  loop ([shared/bench/README.md § Idle halts](../../shared/bench/README.md#idle-halts)): in
  `fault_fill path=grant affinity=any`, a window row whose reads the measured thread takes, over
  every window whose span closed, and in `pipeline` and `fault_rate`, whose reads a pinned observer
  takes, over one span around the calibration, warm-up and timed windows, the sum of the marks that
  read each window's halts and the parts between them; a window row's `n=` is the
  windows that counted, and its other extras are those of § Benchmarks; a failed placement read
  leaves `remote_wakes=` out;
- for a window row whose reads the measured thread takes and whose counted windows fall below half
  its windows, no result line but a WARN line, `fault_fill path=grant affinity=any: counted windows
  below the floor`, with the counts, after which the bench cell fails on the row's baseline, which
  no run measured ([shared/bench/README.md § Window rows](../../shared/bench/README.md#window-rows))
  (`pipeline` and `fault_rate` have no floor: each reports the windows that counted, however few,
  and fails when none did, § Benchmarks);
- `bench <name> SKIP (<why>)` for a case the boot cannot run (a thread or process count above the
  CPUs online, no framebuffer, or a pressure level other than `NORMAL` once `tlb_reach`'s region
  is backed), beside the lines of the cases it ran;
- `bench <name> FAIL (<why>)` when the benchmark failed: a failed call, a reply of the wrong size,
  data that did not round-trip, an unsuccessful exit of fsbench or of a `fault_rate` process, a
  `refill` hold in `fault_rate`'s windows at one CPU, or a result line longer than `LOG_LINE_BYTES`
  (256), the longest line logd carries whole (`LINE_BUF_SIZE`, [logd IPC
  Interface](../logd/docs/ipc-interface.md)), which the log would split.

A failed set-up (the pin, the waits for init's reap and sessiond's start, the CPU count) logs
`set-up failed: <why>` in place of the benchmarks' lines and counts as one failure.

The run ends with `ALL TESTS PASSED` when no benchmark failed and `SOME TESTS FAILED` after a
`failed=<n>` line otherwise
([docs/testing.md § Reporting marker](../../docs/testing.md#reporting-marker)), then powers the
system off. `cargo xtask bench-check` counts each FAIL line as a failure of the gate
([xtask/README.md § `cargo xtask bench-check`](../../xtask/README.md#cargo-xtask-bench-check)).

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [docs/testing.md](../../docs/testing.md) | Harnesses, the sysroot layout, and the `bench` cell |
| [shared/bench/README.md](../../shared/bench/README.md) | Counters and the result line |
| [memmgr Memory Pool](../memmgr/docs/memory-pool.md) | Demand faults and the chunk |
| [xtask/README.md](../../xtask/README.md) | `bench-check` and `bench-baseline` |

---

## Summarized By

[Testing](../../docs/testing.md), [services/README.md](../README.md),
[memmgr Memory Pool](../memmgr/docs/memory-pool.md),
[shared/bench/README.md](../../shared/bench/README.md)
