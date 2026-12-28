# shared/bench

What every Seraph benchmark shares: the counters it reads around a measured operation, the
hardware event counters it may read with them, the samples it records and their summary, and the
one result line it reports, with the parser that reads the line back.

---

## Source Layout

```
bench/
├── Cargo.toml
├── README.md
└── src/
    ├── lib.rs              # Crate root and re-exports
    ├── counters.rs         # Counters, Reading
    ├── events.rs           # ColumnPlan, Column, EventCounters (feature `pmu`)
    ├── stats.rs            # Samples, Summary, summarize, mean
    ├── rate.rs             # CycleRate, calibrate: the window rate check and cycles to time
    ├── line.rs             # Report, Unit, Value, parse_line, Parsed, LineError, ParseError
    ├── window.rs           # WindowShape, WindowEnd, WindowTally
    ├── threshold.rs        # ThresholdCalibration, ThresholdLoop, Observed, THRESHOLD_FACTOR
    ├── spans.rs            # Span, SpanError, SpanTally
    ├── settle.rs           # settle, Unsettled, SETTLE_SLEEPS, SETTLE_SLEEP_MS
    └── arch/
        ├── mod.rs          # Architecture dispatch
        ├── x86_64/mod.rs   # ARCH, the rdtsc read
        └── riscv64/mod.rs  # ARCH, the cycle read
```

`no_std`, no allocation. Host-tested (`cargo xtask test`).

The counters, the architecture's name (`ARCH`) and `Report::write`, which writes that name,
exist only on the architectures Seraph runs on and come with the default `counters` feature,
which adds the dependency on [`shared/pmu`](../pmu/README.md) for the event columns' events and
their width-masked difference. A reader of result lines builds without it, with no dependency, on
any host: xtask's `bench-check` and `bench-baseline`
([xtask/README.md](../../xtask/README.md#cargo-xtask-bench-check)) take the crate with
`default-features = false`. The `pmu` feature adds `EventCounters` (§ Event counters), which
makes the PMU syscalls through `shared/pmu`'s `client` feature.

---

## Counters

A thread opens its own `Counters` with `Counters::open()` after it is pinned to the CPU it
measures on, and reads them only there: each counter is a per-CPU register, and riscv64 keeps no
two harts' `cycle` counters in step. The handle is neither `Send` nor `Sync`. `read()`
returns a `Reading` of every column a result line can report: `cycles`, `instret`, and four
programmable `events` (`EVENT_SLOTS`). `Counters` reads the cycle counter alone; the others read
`None`, and `EventCounters` fills them (§ Event counters). `Reading::since` subtracts an earlier
reading, column by column, each wrapping at 64 bits; `Reading::since_width` subtracts the
`instret` and `events` columns across at most one wrap of a counter of a given width.

The kernel reads the same counter: a kernel built with its `sched-stages` feature calls
`Counters::open()` and `read()` from `schedule()`, in kernel mode with interrupts disabled
([core/kernel/docs/scheduler.md](../../core/kernel/docs/scheduler.md#stage-breakdown) § Stage
Breakdown), and memmgr reads it on each receive thread's own CPU to time a sample of the holds of
its ledger lock
([services/memmgr/docs/memory-pool.md](../../services/memmgr/docs/memory-pool.md#concurrency)
§ Concurrency).
Both therefore stay free of syscalls, allocation and any other side effect: `open` builds the
handle alone, and `read` executes the counter read and nothing else.

| Architecture | Cycle counter | User-mode access |
|---|---|---|
| x86-64 | `rdtsc`: reference cycles at a constant rate on a CPU with an invariant TSC | The kernel clears `CR4.TSD` on every CPU |
| riscv64 | `csrr cycle`: the hart's cycles | The kernel sets `scounteren.CY` on every hart |

A read bounds the region between two reads as
[docs/testing.md § Benchmarks](../../docs/testing.md#benchmarks-bench-cell) states. Its inline
assembly declares that it may read and write memory, so the compiler keeps each load and store on
the side of the read where the program puts it. On x86-64 the read is `mfence; lfence; rdtsc;
lfence`, so that the CPU orders it too. On riscv64 the hart orders `csrr cycle` only with itself.

---

## Event counters

`EventCounters` (the `pmu` feature) reads the cycle counter and up to five hardware counters
(`EVENT_COUNTERS`) through a `PmuControl` capability
([docs/capability-model.md § `PmuControl`](../../docs/capability-model.md#pmucontrol)), which svcmgr
gives the one service whose recipe sets
[`pmu_authority = yes`](../../services/svcmgr/docs/service-definitions.md#pmu_authority). A
thread pinned to the CPU it measures on, and running there, opens them with
`EventCounters::open(pmu, thread_cap, events, mode)`, which configures the CPU's counters with the
portable events (`pmu::PmuEvent`) and grants the thread their reads; `close` revokes the reads and
releases the counters, on the same CPU. The handle is neither `Send` nor `Sync`.

Each event fills one `Reading` column, by the `ColumnPlan` of the events in the order given:
`Instructions` fills `instret`, and every other event fills the next `events` slot. `Cycles` is
one of those: the PMU's core clock cycles, beside the `cycles` column's cycle counter of
§ Counters, which on x86-64 counts reference cycles. A set of events that a reading cannot hold
(an event given twice, or more than four besides `Instructions`) is refused `InvalidArgument`
before any syscall; a CPU with no counters, or one that does not count an event, refuses the open
`NotSupported`, as `SYS_PMU_CONFIGURE` does. A benchmark that counts more events runs once for
each group of them.

`read` reads the cycle counter, then each hardware counter in the order of the events, with no
syscall, so the span between two reads holds the hardware counters' reads of the first and the
cycle counter's read of the second. The hardware counters are as wide as
`CAP_INFO_PMU_COUNTERS` reports, which may be narrower than 64 bits, so two of their readings are
subtracted with `EventCounters::since`, which is `Reading::since_width` at the counters' width.
`Counters`, which the kernel's `sched-stages` build reads, makes no PMU call in either build.

---

## Samples and summary

A benchmark records one sample per measured operation into a buffer it owns, through
`Samples::new(&mut buf)`: ktest hands it a static array, a program a `Vec`. `record` refuses a
sample past the buffer's length rather than wrap over an earlier one, so a benchmark runs at most
`capacity()` iterations.

`Samples::summary()`, or `summarize` over a slice, sorts the samples in place and returns their
`Summary`: the count, the minimum, the maximum, and the 50th, 90th and 99th percentiles by
nearest rank. The p-th percentile of n sorted samples is the sample of rank ceil(p × n / 100),
ranks counted from 1, so every reported value is a sample that was taken. No sample gives no
summary.

---

## Result line

Every benchmark reports each measurement as one line:

```text
bench <suite>.<name> [<variant>=<word> ...] arch=<arch> cpus=<k> unit=<cycles|insns>
    n=<n> min=<v> p50=<v> p90=<v> p99=<v> max=<v> [<extra>=<u64> ...]
```

The line is a single line of space-separated tokens, wrapped above for width only.

| Part | Meaning |
|---|---|
| `<suite>` | The program that ran the benchmark: `ktest`, `fsbench`, `ubench` |
| `<name>` | The benchmark within the suite |
| Variant parameters | The case of the benchmark that ran (`pages=32`, `op=unmap`); before `arch=` |
| `arch=` | The architecture the reporting program is built for: `x86_64` or `riscv64` |
| `cpus=` | CPUs the system runs |
| `unit=` | The counter the samples were read from: `cycles` or `insns` (instructions retired) |
| `n=` to `max=` | The summary of the samples |
| Extras | Further measurements of the run (`tlb_elided=`, `workers=`, `idle_halts=` of § Idle halts, `mean=` of § Amortized rows); after `max=` |

The suite, the name and the variant parameters identify a measurement: a comparison of two runs
pairs their lines by them, and compares the columns from `arch=` on. The extras are measured
with the samples, never part of the identity.

A suite, a name and a parameter key are `[a-z][a-z0-9_]*`, and a variant value is
`[a-z0-9_]+`; every other value is a decimal `u64`. No parameter takes the key of a fixed column
(`arch`, `cpus`, `unit`, `n`, `min`, `p50`, `p90`, `p99`, `max`), and no two parameters of a
line share a key. A line's summary covers at least one sample and holds
`min <= p50 <= p90 <= p99 <= max`.

`Report::write` checks a report against these rules before it writes anything. `parse_line`
reads a line with any prefix before the `bench` token (a log timestamp, a process tag): a line
whose `bench` token, standing as a word, is followed by a token with a `.` carries a result
line, which parses or returns the first rule it breaks; any other line returns `Ok(None)`, so a
whole log can be scanned. A program logs no other text of the form `bench <word>.<word>`.

---

## Amortized rows

A row's operation has an amortized cost when a structure it updates spreads its work over
consecutive operations, as a balanced tree's rebalancing after an insert does. The row's samples
then fall into clusters whose shares the structure fixes, not the system's code: of any run of
consecutive operations a fixed share pays none of the structure's extra work, and the rest pay one
or more steps of it. When a boundary between two clusters falls at the median's rank, the
nearest-rank p50 is the dearest sample of the one cluster, or the cheapest of the other, and one
sample moved across the boundary moves the p50 by the gap between them: a timer tick in one
window, or a shift of the structure's phase, which the history before the row sets.

Such a row reports its samples' mean, rounded down (`mean`), as the extra `mean=` (`MEAN`),
and `bench-check` compares that mean in icount mode, not the p50
([xtask/README.md § `cargo xtask bench-check`](../../xtask/README.md#cargo-xtask-bench-check)).
The mean moves by a change over the sample count: a step of the structure that falls inside or
outside the window moves it by the step's cost over the count, and a tick by the tick's cost over
the count. It does not shed a tick as the p50 does, since every tick a window takes is in it. A row
declares itself amortized only when its operation's cost is amortized by design, and its window is
long against a tick, so that the ticks of a run move its mean by a small part of its band.
`ubench.fault_fill path=grant` is such a row
([services/ubench/README.md § Benchmarks](../../services/ubench/README.md#benchmarks)).

---

## Window rows

A benchmark that cannot time one operation per sample, because a thread of the measured path may
run on another CPU between two counter reads, times windows of several operations instead and
reports a window row: a result line of the form above, each of whose samples is one window's
whole count, the difference of two counter reads taken on one CPU, so `n=` counts windows. The
row carries the extra `window_ops=` (`WINDOW_OPS_KEY`), the operations each window holds, so a
sample's cost per operation is the sample divided by `window_ops=`, and names itself by a
variant parameter, so it never pairs with a per-operation row of the same case.
`WindowShape::for_ops` splits a benchmark's operations into windows of `WINDOW_OPS` (16), or
one window of all of them when there are fewer. Whether a row gates follows the rule of its CPU
count and benchmark, as for any row
([docs/testing.md § Benchmarks](../../docs/testing.md#benchmarks-bench-cell)).

A difference of two reads on one CPU measures the window, wherever the measured threads ran in
between, only when both reads ran on that CPU and the CPU's counter ran throughout: the CPU did not
halt between them, or its counter runs through a halt ([docs/testing.md §
Benchmarks](../../docs/testing.md#benchmarks-bench-cell)). A row whose reads are taken by a thread
pinned to the measuring CPU, which does not itself run the measured path, meets the first condition
by its pin. When that thread blocks while the measured threads run, its CPU may halt in the window,
so such a row (`ubench.pipeline`, `ubench.fault_rate`) checks each window in which its CPU halted
against a clock that runs through a halt (§ Window rate check) and counts the windows it leaves out
in `clock_stopped=`. A row whose reads are taken by the measured thread, with no affinity between
them, cannot, and meets it as fsbench's rows do: pinned to the measuring CPU, the thread opens its
idle-halt span (§ Idle halts) and takes the opening read, then clears its affinity, which moves
nothing, so the window holds that syscall too; after the window's operations it takes the closing
read and closes the span at once, with no blocking call between, and `WindowEnd::from_close`
classifies the window by the close. A close that fails ran on another CPU than the open (`Moved`),
one that returns halts saw the CPU halt (`Halted`), and one that returns `0` counts the window
(`Counted`). Such a row carries the counts of the windows it left out, `moved=` (`MOVED`) and
`halted=` (`HALTED`), and a row whose counted windows are fewer than half its windows
(`WindowShape::floor`) does not measure its case, only the windows that happened to stay on the CPU,
so the benchmark logs no result line for it. A row with a baseline that no run logs is then
`MISSING`, which fails the bench cell under icount whether the row gates or not ([xtask/README.md §
`cargo xtask bench-check`](../../xtask/README.md#cargo-xtask-bench-check)): its count does not gate,
since the other CPUs' work moves it, but a case whose windows mostly leave its CPU no longer
measures what its row names. fsbench's `affinity=any` rows are such rows
([services/fixtures/fsbench/README.md](../../services/fixtures/fsbench/README.md)), as is ubench's
`fault_fill path=grant affinity=any` ([services/ubench/README.md](../../services/ubench/README.md)).

---

## Threshold rows

A benchmark that times an event it cannot start, such as a tick of the timer, cannot place each
window around one event. It times windows back to back instead and keeps only those that the
event lengthened. The rest of the loop's windows are untimed. Its line is a threshold row: it
carries the extra `threshold=` (`THRESHOLD_KEY`), twice the shortest window of a calibration
pass (`ThresholdCalibration`), and stops at its `n`-th sample.

A window past the threshold is not yet a sample. On hardware something other than the event
lengthens windows too, such as a host that holds the vCPU, and far more often than a rare event
does. The benchmark therefore also reads a count of the events that the system keeps, outside every
window, after each window or untimed gap that ran long (`ThresholdLoop::observe`), and keeps the
window only when the count went up by one since the last read and the gap before the window was
short, so that the event fell in the window. An event that falls between two windows makes that
gap long and is not timed. An event in the few instructions around a read of the count is the one
the check cannot place: a later window that something else lengthens is then taken for it.

Under icount nothing but the event lengthens a window, so the row's samples there are the last
`n` windows of its loop whose count exceeds the threshold. Every
window of the loop is read at the same two addresses, so that
[xtask/README.md § `cargo xtask path-account`](../../xtask/README.md#cargo-xtask-path-account)
can find which windows are the row's samples. ktest's `timer_tick` is such a row
([core/ktest/README.md](../../core/ktest/README.md)).

---

## Idle halts

Under QEMU's icount (`cargo xtask run --icount`) a timed window that idles counts host time: while
every vCPU idles, the guest's clock follows the host's ([docs/testing.md §
Benchmarks](../../docs/testing.md#benchmarks-bench-cell)). Every harness therefore calls
`SYS_SYSTEM_INFO(IdleHalts)` (`syscall::idle_halts`, which answers for the calling CPU alone) right
before a measured loop, which marks that CPU's idle-halt count in the calling thread, and right
after it, which returns the halts since the mark, both outside every timed window, with the thread
pinned to that CPU across both calls (a window row's thread, unpinned between them, is held to the
CPU by the close, § Window rows) and making no other such call between them but the marks that split
the span into parts, whose halts the span sums (`pipeline` and `fault_rate`, below). The line
reports that count as the extra `idle_halts=` (`IDLE_HALTS`): the times the CPU found no thread to
run while the loop ran. The kernel counts only from the mark: a call that has none on its CPU (the
thread's first, or one after a move) returns an error, and the line then carries no count.

The span holds every timed window of the line and the untimed work of the loop between them (a
warm-up iteration, a check, a step that readies the next sample). A count of zero says that no
window idled; a count above zero says that a window, or the untimed work beside it, waited with
the CPU idle. `cargo xtask bench-check` fails a gating measurement whose line reports a halt, or
no count
([xtask/README.md § `cargo xtask bench-check`](../../xtask/README.md#cargo-xtask-bench-check)),
and reports the count of every other: a benchmark that idles by design (`ICOUNT_IO_BOUND`), a
measurement at more than one CPU, where only the measuring CPU's halts are counted, and host mode,
where a count says that the loop waited on an event.

| Harness | Span | CPU |
|---|---|---|
| [ktest](../../core/ktest/README.md) Tier 3 | `Harness::recorder`, taken right before the loop, to its `Recorder::summary`, right after; in `fault_round_trip`, `Harness::legs` to `Legs::summaries` | CPU 0 |
| [ubench](../../services/ubench/README.md) | `IdleSpan::open` and `close` around each loop, its warm-up iterations included, opened on a settled CPU (§ Settling); in `fault_scaling`, `cow_fault` and `cap_lookup`, each worker around its own loop, the line summing them; in `fault_fill path=grant affinity=any`, a window row whose reads the measured thread takes, around each window, the line summing the spans that closed (§ Window rows); in `pipeline` and `fault_rate`, one span around the calibration, warm-up and timed windows, split by a mark on each side of each window, whose halts the window's check reads (§ Window rate check), the line summing the parts | `BENCH_CPU` (0); each worker's CPU |
| [fsbench](../../services/fixtures/fsbench/README.md) | Around each timed loop, after its warm-up, opened on a settled CPU (§ Settling); in a window row, around each window, the first opened on a settled CPU, the line summing the spans that closed (§ Window rows) | CPU 0 |

A line whose samples other threads took on their own CPUs (`ktest.tlb_shootdown_concurrent`,
`ktest.fault_round_trip placement=apart`) carries no count.

---

## Settling

A thread an earlier step woke can still wait in the measuring CPU's run queue as a measured loop
opens: after a result line, logd's sink writer, which writes the line after the log call has
returned. Until a timer tick lets that thread run, at a point that follows the tick's phase, which
under icount is host time, the loop measures a path that finds a thread waiting, which can cost
more than the same path on an idle queue ([ubench § Settled
CPU](../../services/ubench/README.md#settled-cpu)). `settle` takes that state out of the loop: it
sleeps `SETTLE_SLEEP_MS` (1 ms) at a time until a sleep in which the CPU halted, which the CPU does
only once no thread waits to run there, so every thread an earlier step woke has run until it
blocked. After `SETTLE_SLEEPS` (100) sleeps none of which saw a halt it returns
`Unsettled::Busy`, and `Unsettled::Read` when a read after a sleep fails; the caller then does not
measure.

A settle does not see a thread that wakes with its caller. A sleep ends at a tick, and the halt it
read came before that tick, so another sleeper the tick woke, or a thread that sleeper then woke,
can wait in the queue as the settle returns. A sleeper or a device that wakes a thread in the loop
can leave one waiting there too. A row is therefore stable only when no periodic sleeper and no
start-up work of the boot runs beside it on the CPU, which its harness sees to: ubench first waits
for the end of init's reap and of sessiond's start ([ubench § Settled
CPU](../../services/ubench/README.md#settled-cpu)).

The caller passes its idle-halt call and its sleep, so the crate makes no syscall. The settle reads
the halts as § Idle halts does, with the thread pinned to the CPU: a mark before each sleep, whose
value it does not read, and a read after it. Its last read falls before the loop's span opens, so
the span counts none of its sleeps. ubench and fsbench settle before each measured loop (§ Idle
halts), ktest does not.

---

## Window rate check

A window whose reading thread blocks while other threads do its work elsewhere
(`ubench.pipeline`, `ubench.fault_rate`) leaves the reading CPU with nothing to run, and the CPU
halts in it. The window then counts its elapsed time only if the counter runs through a halt:

| Counter | Through a halt |
|---|---|
| x86-64 `rdtsc`, a CPU with an invariant TSC | Runs at its constant rate in every C-state |
| x86-64 `rdtsc` under KVM | The host's TSC: runs |
| riscv64 `cycle` on hardware | Left to the implementation: a hart may stop it while it waits in `wfi` |
| riscv64 `cycle` under QEMU's TCG | Runs: the host's tick counter (from QEMU's source) |
| Either under icount | Runs: the shared icount clock, which follows the host's time while every vCPU idles ([docs/testing.md § Benchmarks](../../docs/testing.md#benchmarks-bench-cell)) |

riscv64's `time` runs through a halt, but U-mode does not read it: the kernel grants `cycle` alone,
as
[core/kernel/docs/cross-boundary-disclosure.md](../../core/kernel/docs/cross-boundary-disclosure.md)
records. Such a benchmark therefore reads, around each window, a clock that runs through a halt,
the kernel's elapsed microseconds (`SYS_SYSTEM_INFO(ElapsedUs)`, from `rdtsc` on x86-64 and `time`
on riscv64), and measures the counter's rate against it over spans in which its CPU is kept busy.

Time passes between a clock read and the counter read beside it: the clock's read is a syscall,
which under QEMU costs as much as the host's own clock does (several microseconds where the host
keeps time on `acpi_pm`), the host may stall a vCPU at any instruction, and under icount at more
than one CPU the shared clock also counts the other vCPUs' instructions. Each window is therefore a
`ClockedSpan`, six reads in this order: the counter, the clock, the counter; the measured region;
the counter, the clock, the counter. The cycles between the inner two counter reads, around the
region alone, are the sample. Those between the outer two hold both clock reads and whatever passed
beside them, so a counter that ran throughout never leaves them short of the elapsed time, however
long the clock's reads took, and they judge the window. A row that checks its windows so carries
`clock_stopped=` (`CLOCK_STOPPED_KEY`), by which [xtask/README.md § `cargo xtask
path-account`](../../xtask/README.md#cargo-xtask-path-account) knows its windows' form.

One rate judges every window of a row, so `calibrate` takes the middle one of the rates of
`CALIBRATION_SPANS` (5) spans: a host that moves a virtual CPU to a CPU whose counter differs, in
fewer than half of the spans, does not move the rate. Each span's rate is its inner cycles over its
elapsed microseconds, so the clock's reads, or a stall beside one, lower a rate and never raise it:
a lower rate asks less of a window. A counter stops only while its CPU halts, so a window over
which the CPU did not halt counted its elapsed time whatever its cycles: the benchmark reads the
CPU's halts in each window by marks of its idle-halt span (§ Idle halts) on either side of the
window's reads, and `CycleRate::window_counted` takes a window with no halt as read and judges any
other, or one whose halts were not read, by `CycleRate::counted` of its outer cycles.
`CycleRate::counted` takes cycles that reach the elapsed microseconds at that rate, less
`RATE_SLACK_MICROS` (1), which two reads truncated to whole microseconds can differ by past the
time between them, within `RATE_TOLERANCE_PERCENT` (5). A checked window that falls short is left
out of the samples, so a counter that stops in a halt shows as windows left out. A stop goes unseen
when it is no longer than the sum of the tolerance, the slack, the time between each outer counter
read and the clock read beside it, and what a low calibrated rate leaves uncovered. A stall beside
a window's clock read is part of that time, and stalls in most calibration spans lower the rate, so
where a host can stall a vCPU the sum has no fixed bound: `clock_stopped=0` says that no stop was
seen, not that every sample is whole. A window is left out with its counter running only when the
counter itself differs between two reads, as when a host moves a virtual CPU in the window between
CPUs whose counters differ by more than the tolerance. On x86-64 the elapsed clock is the TSC
itself, and the check rests on the invariant TSC § Counters requires.

`CycleRate::nanos` converts a count of the counter's cycles to nanoseconds at the rate: ubench's
`fault_rate` reports memmgr's holds of its ledger lock, which memmgr counts in cycles, as time this
way.

---

## Concurrent spans

A benchmark whose k workers run one window together, each on its own CPU, cannot take its rate from
the window an observer times: that window, from the observer's start signal to the last worker's
answer, also holds each worker's wake and the wait for the slowest. Each worker instead reads a
clock every CPU shares (the kernel's elapsed microseconds; the cycle counter is per CPU, § Counters)
when it starts its part and when it finishes, and returns the two reads as a `Span`.
`SpanTally` takes one window's spans at a time, one per worker in a fixed order, and refuses a
window whose count of spans is not its workers' or whose span ends before it starts. Over the
recorded windows it gives:

- `rate_per_s(ops)`: the sum over the workers of `ops` per window over the worker's mean span, in
  operations per second, so each worker's rate counts whatever the others took; `None` before a
  window, or when a worker's spans sum to no microsecond;
- `mean_span_us()`: one worker's mean span of one window;
- `mean_spread_us()`: the mean of the latest start less the earliest, the part of a span in which
  fewer than k workers ran, so a rate whose spread is not small against its spans is read with it.

ubench's `fault_rate` is its consumer.

---

## Consumers

| Consumer | Suite | What it reports |
|---|---|---|
| [`core/ktest`](../../core/ktest/README.md) | `ktest` | Tier 3, one line per kernel benchmark (§ Tier 3) |
| [`services/fixtures/fsbench`](../../services/fixtures/fsbench/README.md) | `fsbench` | `fsbench.read`, per read size and path; `fsbench.write`, per write size; `fsbench.open`, at `depth=3`; at more than one CPU, the window rows `fsbench.read size=16 path=inline affinity=any` and `fsbench.open depth=3 affinity=any` |
| [`core/kernel`](../../core/kernel/README.md), with its `sched-stages` feature | none: it prints no result line | `SYS_SYSTEM_INFO(SchedStages)`, the cycles of each stage of `schedule()`, which ktest's `context_switch_pair` line reports as extras |
| [`services/ubench`](../../services/ubench/README.md) | `ubench` | `ubench.ipc_rt`, `ubench.fault_fill`, `ubench.fault_scaling`, `ubench.cow_fault`, `ubench.cap_lookup`, `ubench.shmem_ring`, `ubench.pipeline`, `ubench.console_write`, `ubench.fault_rate`, `ubench.tlb_reach`, per variant, and `ubench.empty_window` |

---

## Summarized By

[Scheduler Internals](../../core/kernel/docs/scheduler.md),
[core/ktest/README.md](../../core/ktest/README.md), [Performance](../../docs/performance.md),
[services/fixtures/fsbench/README.md](../../services/fixtures/fsbench/README.md),
[services/ubench/README.md](../../services/ubench/README.md)
