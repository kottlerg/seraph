// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/ubench/src/fault_rate.rs

//! `fault_rate`: the demand faults per second the system serves when k
//! processes, one per CPU, each fault fresh chunks of a region of its own at
//! once (services/ubench/README.md § Benchmarks).
//!
//! Each process is `program-modes faultstorm`
//! (services/fixtures/program-modes/README.md § faultstorm), pinned to its own
//! CPU and driven over its stdin and stdout, its chunks in the `paired`
//! layout, so each of its stores is one fault backing its chunk alone
//! (services/memmgr/docs/memory-pool.md § Demand faults). None of them can time the window:
//! the faults of all of them make it. ubench's own thread, pinned to
//! [`BENCH_CPU`], times it instead, as `pipeline`'s observer does: per window
//! it reads its counter, starts every process, waits for each one's word that
//! its chunks are backed, and reads again, so a sample is the window's elapsed
//! cycles on that CPU. The CPU may halt in a window, so every window in which
//! it halted is also checked against the kernel's elapsed microseconds
//! ([`bench::CycleRate::window_counted`]), and a window whose counter did not
//! count its elapsed time is left out.
//!
//! That window also holds each process's wake by its start byte and the wait
//! for the slowest one's answer. The rate, `faults_per_s=`, is therefore taken
//! from the processes' own spans instead: each times its round on the kernel's
//! elapsed clock and returns the span with its answer, and the rate is the sum
//! over the processes of each one's chunks per its own mean span
//! ([`bench::SpanTally`]).
//!
//! Around each timed window, outside its counter reads, the observer also
//! reads memmgr's lock-wait counts (`QUERY_POOL_STATUS`), and after each
//! result line logs how much they grew over the timed windows
//! (services/ubench/README.md § Benchmarks). It reads memmgr's holds of its
//! ledger lock by kind and mode the same way, and logs, for each kind, the holds, the
//! holds memmgr timed, the time the holds held the lock, estimated from the
//! timed ones, and the median over the windows of a window's mean timed
//! hold, which a window in which a CPU of the guest stopped running while it
//! held the lock moves no more than any other window.

use std::io::{Read, Write};
use std::os::seraph::startup_info;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use bench::{Counters, CycleRate, Span, SpanTally, Value, WINDOW_OPS_KEY, summarize};
use ipc::{IpcMessage, memmgr_errors, memmgr_labels};

use crate::harness::{IdleSpan, Outcome, calibrate, elapsed_us, report, settle, skip};

/// Where the build installs the fixture whose `faultstorm` mode faults.
const PROGRAM_MODES: &str = "/tests/fixtures/programs/program-modes";

/// The process counts measured.
const PROCS: [u32; 4] = [1, 2, 4, 8];

/// The largest of [`PROCS`]: the processes one window's spans hold at most.
const MOST_PROCS: usize = 8;

/// The processes' spans of one process count's timed windows.
type Spans = SpanTally<MOST_PROCS>;

/// Bytes of a process's answer to a timed round: `d` and two `u64`s.
const SPAN_ANSWER_BYTES: usize = 17;

/// Pages in one chunk: `DEMAND_CHUNK_PAGES`.
const CHUNK_PAGES: u64 = 16;

/// Chunks each process faults per window, each the first touch of a chunk of
/// a region registered for that window. At one CPU it is at most half the
/// receive thread's run cache, `CACHE_CHUNKS_MAX` (32) in
/// `services/memmgr/free-pool/src/pool/cache.rs`, which the untimed region
/// replacement fills, so a window draws its chunks from the cache and refills
/// none: the one-CPU line measures demand faults served from the caches. A
/// 17th chunk would put a refill, whose selection from the pool follows the
/// pool's layout, in every window, and `line` fails the one-CPU line when
/// the windows held a refill (`services/memmgr/docs/memory-pool.md` § Per-CPU
/// caches).
const CHUNKS: u64 = 16;

/// Untimed windows before the timed ones.
const WARMUP_WINDOWS: u64 = 2;

/// Timed windows per process count.
const WINDOWS: u64 = 16;

/// The lock-wait counts a `fault_rate locks:` line reports, in its order,
/// each with the `QUERY_POOL_STATUS` data word that holds it
/// (services/memmgr/docs/ipc-interface.md § Label 6).
const LOCK_WAITS: [(&str, usize); 6] = [
    ("ledger_contended", 24),
    ("ledger_spins", 25),
    ("stripe_contended", 26),
    ("stripe_spins", 27),
    ("shared_contended", 49),
    ("shared_spins", 50),
];

/// The kinds of hold of memmgr's ledger lock the `fault_rate holds:` lines
/// report, one line each, in this order, its exclusive holds and then its
/// shared ones: the kind's name and the
/// `QUERY_POOL_STATUS` data word of its holds, the two words after it
/// holding the holds memmgr timed and their cycle-counter ticks
/// (services/memmgr/docs/ipc-interface.md § Label 6).
const HOLD_KINDS: [(&str, usize); 6] = [
    ("fault_take", 31),
    ("fault_end", 34),
    ("refill", 37),
    ("other", 40),
    ("fault_take_shared", 43),
    ("fault_end_shared", 46),
];

/// One kind of [`HOLD_KINDS`] over the timed windows.
#[derive(Default)]
struct KindHolds
{
    /// How much its holds grew, summed.
    holds: u64,
    /// How much its timed holds grew, summed.
    timed: u64,
    /// How much the timed holds' ticks grew, summed.
    ticks: u64,
    /// Each window's ticks per timed hold, of the windows with a timed hold
    /// of the kind.
    per_hold: Vec<u64>,
}

/// memmgr's counts that a window's growth is read from.
struct PoolCounts
{
    /// The counts of [`LOCK_WAITS`], in its order.
    waits: [u64; LOCK_WAITS.len()],
    /// The holds, timed holds and their ticks of each kind of
    /// [`HOLD_KINDS`], in its order.
    holds: [(u64, u64, u64); HOLD_KINDS.len()],
}

/// Run the benchmark: one result line per process count the CPUs online
/// allow, a SKIP line for each other.
pub fn run(counters: &Counters, cpus: u32) -> Outcome
{
    for procs in PROCS
    {
        if procs > cpus
        {
            skip(
                "fault_rate",
                &format!("procs={procs}: needs {procs} CPUs, {cpus} online"),
            );
            continue;
        }
        line(counters, cpus, procs).map_err(|e| format!("procs={procs}: {e}"))?;
    }
    Ok(())
}

/// The cycles `region` took, between two counter reads. Every window of the
/// benchmark, the calibration's included, is read here, so that all of them
/// read the counter at the same two addresses (`harness::Timed`).
#[inline(never)]
fn timed(counters: &Counters, region: &mut dyn FnMut() -> Outcome) -> Result<u64, String>
{
    let start = counters.read();
    let ran = region();
    let cycles = counters.read().since(&start).cycles;
    ran.map(|()| cycles)
}

/// What the observer measured of one process count.
struct Measured
{
    /// Each counted window's cycles.
    samples: Vec<u64>,
    /// Timed windows left out because their counter did not count their
    /// elapsed time.
    clock_stopped: u64,
    /// The mean elapsed microseconds of a timed window, over every one.
    window_us: u64,
    /// The halts of [`BENCH_CPU`] over the calibration and the windows.
    idle_halts: Option<u64>,
    /// How much each count of [`LOCK_WAITS`] grew over the timed windows,
    /// summed.
    lock_waits: [u64; LOCK_WAITS.len()],
    /// Each kind of [`HOLD_KINDS`] over the timed windows.
    holds: [KindHolds; HOLD_KINDS.len()],
    /// The counter's rate, which converts the holds' ticks: memmgr's
    /// receive threads read the same counter on their own CPUs, which
    /// advances at the rate it does on [`BENCH_CPU`].
    rate: CycleRate,
    /// Each process's spans over the timed windows, on the heap, which keeps
    /// [`observe`]'s frame under the stack bound.
    spans: Box<Spans>,
}

/// Measure `procs` processes and log their line.
fn line(counters: &Counters, cpus: u32, procs: u32) -> Outcome
{
    let mut storm = Storm::spawn(procs)?;
    let measured = observe(counters, &mut storm);
    let ended = storm.end();
    let measured = measured?;
    ended?;
    let window_ops = CHUNKS.saturating_mul(u64::from(procs));
    if measured.samples.is_empty()
    {
        return Err(format!(
            "no window counted its elapsed time: clock_stopped={} window_us={}",
            measured.clock_stopped, measured.window_us
        ));
    }
    let faults_per_s = measured.spans.rate_per_s(CHUNKS).ok_or_else(|| {
        format!(
            "a process's spans summed to no microsecond: span_us={:?}",
            measured.spans.mean_span_us()
        )
    })?;
    if cpus == 1
    {
        no_refill(&measured.holds)?;
    }
    let mut samples = measured.samples;
    report(
        "fault_rate",
        &[
            ("procs", Value::Num(u64::from(procs))),
            ("pages", Value::Num(CHUNK_PAGES)),
        ],
        cpus,
        &mut samples,
        &[
            (WINDOW_OPS_KEY, window_ops),
            ("clock_stopped", measured.clock_stopped),
            ("window_us", measured.window_us),
            ("faults_per_s", faults_per_s),
        ],
        measured.idle_halts,
    )?;
    // The lock waits take a line of their own: with them the result line
    // could pass the length the log carries whole (harness::LOG_LINE_BYTES).
    let waits: Vec<String> = LOCK_WAITS
        .iter()
        .zip(measured.lock_waits)
        .map(|((key, _), grown)| format!("{key}={grown}"))
        .collect();
    std::os::seraph::log!(
        "fault_rate locks: procs={procs} cpus={cpus} {}",
        waits.join(" ")
    );
    for ((kind, _), held) in HOLD_KINDS.iter().zip(measured.holds)
    {
        let mut per_hold = held.per_hold;
        let median = summarize(&mut per_hold).map_or(0, |s| s.p50);
        // The timed holds' mean stands for every hold of the kind.
        let mean_ns = measured
            .rate
            .nanos(held.ticks)
            .checked_div(held.timed)
            .unwrap_or(0);
        std::os::seraph::log!(
            "fault_rate holds: procs={procs} cpus={cpus} kind={kind} holds={} timed={} held_us={} median_ns={}",
            held.holds,
            held.timed,
            mean_ns.saturating_mul(held.holds) / 1000,
            measured.rate.nanos(median)
        );
    }
    log_spans(&measured.spans, cpus, procs);
    Ok(())
}

/// Fails when the timed windows held a refill of memmgr's run cache: at one
/// CPU each window draws its [`CHUNKS`] from the receive thread's full cache,
/// and a refill would put the pool's selection, whose cost follows the pool's
/// layout, in the gated line.
fn no_refill(holds: &[KindHolds; HOLD_KINDS.len()]) -> Outcome
{
    let refills = HOLD_KINDS
        .iter()
        .zip(holds)
        .find(|((kind, _), _)| *kind == "refill")
        .map_or(0, |(_, held)| held.holds);
    if refills == 0
    {
        return Ok(());
    }
    Err(format!(
        "the timed windows held {refills} refill holds of memmgr's ledger lock: {CHUNKS} chunks a window exceed half the receive thread's run cache"
    ))
}

/// The observer: once every process registered its first region, calibrate
/// the counter and time each window; between two windows every process
/// replaces its region with a fresh one, outside the timed reads.
fn observe(counters: &Counters, storm: &mut Storm) -> Result<Measured, String>
{
    storm.expect_all(b'r')?;
    let mut samples = Vec::new();
    let mut clock_stopped = 0u64;
    let mut elapsed = 0u64;
    let mut lock_waits = [0u64; LOCK_WAITS.len()];
    let mut holds: [KindHolds; HOLD_KINDS.len()] = core::array::from_fn(|_| KindHolds::default());
    settle()?;
    let mut idle = IdleSpan::open();
    let mut spans = Spans::new(storm.faulters.len())
        .map(Box::new)
        .ok_or_else(|| format!("{} processes, at most {MOST_PROCS}", storm.faulters.len()))?;
    let rate = calibrate(counters, timed)?;
    for i in 0..WARMUP_WINDOWS + WINDOWS
    {
        if i > 0
        {
            storm.send_all(b'n')?;
            storm.expect_all(b'r')?;
        }
        let timed_window = i >= WARMUP_WINDOWS;
        // The lock waits and holds of the window alone: read after the
        // processes replaced their regions and before the window starts them.
        let counts_before = if timed_window
        {
            Some(read_pool_counts()?)
        }
        else
        {
            None
        };
        // The halts of BENCH_CPU in the window alone: the mark before it ends
        // the span's part since the last window.
        let _ = idle.mark();
        let (cycles, micros) = window(counters, storm)?;
        let halts = idle.mark();
        let Some(before) = counts_before
        else
        {
            continue;
        };
        let after = read_pool_counts()?;
        // Each count only moves up, wrapping (ipc-interface.md § Label 6).
        for ((sum, now), then) in lock_waits.iter_mut().zip(after.waits).zip(before.waits)
        {
            *sum = sum.saturating_add(now.wrapping_sub(then));
        }
        for ((kind, now), then) in holds.iter_mut().zip(after.holds).zip(before.holds)
        {
            let grown = now.0.wrapping_sub(then.0);
            let timed = now.1.wrapping_sub(then.1);
            let ticks = now.2.wrapping_sub(then.2);
            kind.holds = kind.holds.saturating_add(grown);
            kind.timed = kind.timed.saturating_add(timed);
            kind.ticks = kind.ticks.saturating_add(ticks);
            if let Some(per_hold) = ticks.checked_div(timed)
            {
                kind.per_hold.push(per_hold);
            }
        }
        spans
            .record(storm.spans())
            .map_err(|e| format!("the processes' spans: {e:?}"))?;
        elapsed = elapsed.saturating_add(micros);
        if rate.window_counted(cycles, micros, halts)
        {
            samples.push(cycles);
        }
        else
        {
            clock_stopped = clock_stopped.saturating_add(1);
        }
    }
    let idle_halts = idle.close();
    Ok(Measured {
        samples,
        clock_stopped,
        window_us: elapsed / WINDOWS,
        idle_halts,
        lock_waits,
        holds,
        rate,
        spans,
    })
}

/// memmgr's lock-wait counts and holds now.
fn read_pool_counts() -> Result<PoolCounts, String>
{
    let memmgr = startup_info().memmgr_endpoint;
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let msg = IpcMessage::new(memmgr_labels::QUERY_POOL_STATUS);
    // SAFETY: ipc_buf is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(memmgr, &msg, ipc_buf) }
        .map_err(|e| format!("QUERY_POOL_STATUS: err={e}"))?;
    if reply.label != memmgr_errors::SUCCESS
    {
        return Err(format!("QUERY_POOL_STATUS: label={:#x}", reply.label));
    }
    let last = LOCK_WAITS
        .iter()
        .map(|&(_, word)| word)
        .chain(HOLD_KINDS.iter().map(|&(_, word)| word.saturating_add(2)))
        .max()
        .unwrap_or(0);
    if reply.word_count() <= last
    {
        return Err(format!(
            "QUERY_POOL_STATUS: words={} last_word={last}",
            reply.word_count()
        ));
    }
    Ok(PoolCounts {
        waits: LOCK_WAITS.map(|(_, word)| reply.word(word)),
        holds: HOLD_KINDS.map(|(_, word)| {
            (
                reply.word(word),
                reply.word(word.saturating_add(1)),
                reply.word(word.saturating_add(2)),
            )
        }),
    })
}

/// Log the processes' spans of one process count.
fn log_spans(spans: &Spans, cpus: u32, procs: u32)
{
    std::os::seraph::log!(
        "fault_rate spans: procs={procs} cpus={cpus} span_us={} spread_us={}",
        spans.mean_span_us().unwrap_or(0),
        spans.mean_spread_us().unwrap_or(0)
    );
}

/// One window: the counter read, every process started on a timed round,
/// each one's answer that its chunks are backed awaited with its span
/// ([`Storm::spans`]), the counter read again, between two reads of the
/// elapsed clock; its cycles and its elapsed microseconds.
fn window(counters: &Counters, storm: &mut Storm) -> Result<(u64, u64), String>
{
    let first = elapsed_us()?;
    let cycles = timed(counters, &mut || {
        storm.send_all(b't')?;
        storm.expect_spans()
    })?;
    let last = elapsed_us()?;
    Ok((cycles, last.saturating_sub(first)))
}

/// One `faultstorm` process and the ends of its stdin and stdout.
struct Faulter
{
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
}

/// The processes of one count: process i pinned to CPU i.
struct Storm
{
    /// The processes, process i at index i.
    faulters: Vec<Faulter>,
    /// Each process's span of the last timed round, in process order; the
    /// first `faulters.len()` hold them.
    spans: [Span; MOST_PROCS],
}

impl Storm
{
    /// Spawn `procs` processes, each faulting [`CHUNKS`] chunks per round
    /// from one thread with one store each.
    fn spawn(procs: u32) -> Result<Self, String>
    {
        let mut storm = Self {
            faulters: Vec::new(),
            spans: [Span {
                start_us: 0,
                end_us: 0,
            }; MOST_PROCS],
        };
        for cpu in 0..procs
        {
            let mut child = Command::new(PROGRAM_MODES)
                .args([
                    "faultstorm",
                    &cpu.to_string(),
                    &CHUNKS.to_string(),
                    "1",
                    "touch",
                    "paired",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .map_err(|e| format!("spawn the process for CPU {cpu}: {e}"))?;
            let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take())
            else
            {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("the process for CPU {cpu} has no stdio pipes"));
            };
            storm.faulters.push(Faulter {
                child,
                stdin,
                stdout,
            });
        }
        Ok(storm)
    }

    /// Send `byte` to every process.
    fn send_all(&mut self, byte: u8) -> Outcome
    {
        for (cpu, f) in self.faulters.iter_mut().enumerate()
        {
            f.stdin
                .write_all(&[byte])
                .and_then(|()| f.stdin.flush())
                .map_err(|e| {
                    format!(
                        "send {:?} to the process for CPU {cpu}: {e}",
                        char::from(byte)
                    )
                })?;
        }
        Ok(())
    }

    /// Read one byte from every process, each `byte`.
    fn expect_all(&mut self, byte: u8) -> Outcome
    {
        for (cpu, f) in self.faulters.iter_mut().enumerate()
        {
            let mut got = [0u8; 1];
            f.stdout.read_exact(&mut got).map_err(|e| {
                format!(
                    "read {:?} from the process for CPU {cpu}: {e}",
                    char::from(byte)
                )
            })?;
            let [answer] = got;
            if answer != byte
            {
                return Err(format!(
                    "the process for CPU {cpu} answered {:?}, not {:?}",
                    char::from(answer),
                    char::from(byte)
                ));
            }
        }
        Ok(())
    }

    /// Read every process's answer to a timed round, `d` and its span, into
    /// [`Storm::spans`].
    fn expect_spans(&mut self) -> Outcome
    {
        for ((cpu, f), span) in self
            .faulters
            .iter_mut()
            .enumerate()
            .zip(self.spans.iter_mut())
        {
            let mut got = [0u8; SPAN_ANSWER_BYTES];
            f.stdout
                .read_exact(&mut got)
                .map_err(|e| format!("read the span of the process for CPU {cpu}: {e}"))?;
            let [answer, times @ ..] = got;
            if answer != b'd'
            {
                return Err(format!(
                    "the process for CPU {cpu} answered {:?}, not 'd'",
                    char::from(answer)
                ));
            }
            let (start, end) = times.split_at(8);
            let read = |bytes: &[u8]| bytes.try_into().map(u64::from_le_bytes);
            *span = Span {
                start_us: read(start).map_err(|_| format!("the span of CPU {cpu}"))?,
                end_us: read(end).map_err(|_| format!("the span of CPU {cpu}"))?,
            };
        }
        Ok(())
    }

    /// Each process's span of the last timed round, in process order.
    fn spans(&self) -> &[Span]
    {
        self.spans.get(..self.faulters.len()).unwrap_or_default()
    }

    /// End every process: `x` to each, then its exit, which must be a
    /// success.
    fn end(mut self) -> Outcome
    {
        let sent = self.send_all(b'x');
        let mut first_error = sent.err();
        for (cpu, mut f) in self.faulters.into_iter().enumerate()
        {
            // A process that did not take its x ends at its stdin's end.
            drop(f.stdin);
            match f.child.wait()
            {
                Ok(status) if status.success() =>
                {}
                Ok(status) =>
                {
                    let _ = first_error.get_or_insert_with(|| {
                        format!("the process for CPU {cpu} exited: {status}")
                    });
                }
                Err(e) =>
                {
                    let _ = first_error
                        .get_or_insert_with(|| format!("wait for the process for CPU {cpu}: {e}"));
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}
