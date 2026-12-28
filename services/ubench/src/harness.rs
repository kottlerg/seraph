// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/ubench/src/harness.rs

//! What every ubench benchmark shares: the pinning of a measuring thread, the
//! settling of its CPU before a measured loop, the span of the CPU's idle-halt
//! count over the loop, the result line it logs, and the SKIP line of a case it
//! cannot run.
//!
//! A benchmark returns `Err` with a reason when it fails; `main` logs that
//! reason as the benchmark's FAIL line (services/ubench/README.md § Output).

use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::Duration;

use bench::{ClockedSpan, Counters, CycleRate, IDLE_HALTS, Report, Unit, Value};
use ipc::gate::{Refusal, refusal_of};
use ipc::{IpcMessage, procmgr_errors, procmgr_labels, sessiond_labels};
use syscall_abi::SystemInfoType;

/// The suite of every result line ubench logs itself.
pub const SUITE: &str = "ubench";

/// The CPU the harness thread, and every single-CPU benchmark, runs on: CPU 0
/// is online on every boot.
pub const BENCH_CPU: u32 = 0;

/// The longest line the log carries whole: logd's `LINE_BUF_SIZE`
/// (services/logd/docs/ipc-interface.md). A longer line is split, and its
/// second part is no result line.
pub const LOG_LINE_BYTES: usize = 256;

/// A benchmark's outcome: `Ok` once it logged its result lines and the SKIP
/// lines of the cases it could not run, `Err` with the reason it failed.
pub type Outcome = Result<(), String>;

/// The microseconds of each span over which [`calibrate`] measures the
/// counter's rate.
const CALIBRATION_MICROS: u64 = 2000;

/// A benchmark's timed region: `region` run in one [`clocked`] span. Each
/// window row passes its own, so that its calibration and its windows read the
/// counter at the same four addresses, which `cargo xtask path-account` divides
/// a program's windows by (xtask/README.md § `cargo xtask path-account`).
pub type Timed = fn(&Counters, &mut dyn FnMut() -> Outcome) -> Result<ClockedSpan, String>;

/// Run `region` in a span checked against the elapsed clock: between two
/// counter reads, those between two reads of the clock, and those between two
/// more counter reads.
#[expect(
    clippy::inline_always,
    reason = "each window row's own function holds the counter reads, so that no two rows share their addresses"
)]
#[inline(always)]
pub fn clocked(
    counters: &Counters,
    region: &mut dyn FnMut() -> Outcome,
) -> Result<ClockedSpan, String>
{
    let outer = counters.read();
    let first = elapsed_us()?;
    let start = counters.read();
    let ran = region();
    let cycles = counters.read().since(&start).cycles;
    let last = elapsed_us()?;
    let covering = counters.read().since(&outer).cycles;
    ran.map(|()| ClockedSpan {
        cycles,
        covering,
        micros: last.saturating_sub(first),
    })
}

/// The counter's rate against the elapsed clock ([`bench::calibrate`]), over
/// spans of [`CALIBRATION_MICROS`] in which the calling thread keeps its CPU
/// busy, so that the CPU does not halt, each read through `timed`.
pub fn calibrate(counters: &Counters, timed: Timed) -> Result<CycleRate, String>
{
    bench::calibrate(|| {
        timed(counters, &mut || {
            let first = elapsed_us()?;
            while elapsed_us()?.saturating_sub(first) < CALIBRATION_MICROS
            {}
            Ok(())
        })
    })
    .map_err(|e: bench::Uncalibrated<String>| e.to_string())
}

/// The kernel's elapsed microseconds (`SystemInfoType::ElapsedUs`).
pub fn elapsed_us() -> Result<u64, String>
{
    syscall::system_info(SystemInfoType::ElapsedUs as u64)
        .map_err(|e| format!("elapsed time: error {e}"))
}

/// Pin the calling thread to `cpu` and move it there.
///
/// Hard affinity moves a thread running elsewhere at its next entry to the
/// scheduler, so the thread yields once: it then runs on `cpu`, and a
/// `bench::Counters` it opens reads that CPU's counters.
pub fn pin_to(cpu: u32) -> Result<(), String>
{
    let thread = std::os::seraph::thread::current_thread_cap();
    syscall::thread_set_affinity(thread, cpu)
        .map_err(|e| format!("pin to CPU {cpu}: error {e}"))?;
    syscall::thread_yield().map_err(|e| format!("yield after the pin to CPU {cpu}: error {e}"))
}

/// Settle the calling thread's CPU before a measured loop (`bench::settle`):
/// sleep until a sleep in which the CPU halted, which it does only once no
/// thread waits to run there. Every thread an earlier step woke, such as
/// logd's sink writer after the previous result line, has then run until it
/// blocked. A thread woken by the tick that ends the sleep is not seen, nor is
/// one a device wakes later ([`await_boot`]).
///
/// A thread left waiting in the CPU's run queue as the loop opens makes every
/// direct switch of the loop's IPC test the queue, at a cost of its own, until
/// a timer tick lets that thread run, at a point that follows the tick's phase
/// (services/ubench/README.md § Settled CPU). The caller is pinned to the CPU,
/// and makes no idle-halt call between this and its span's open.
///
/// # Errors
/// A failed idle-halt read, or `bench::SETTLE_SLEEPS` sleeps none of which
/// saw the CPU halt: the loop would open with a thread waiting, so it does
/// not run.
pub fn settle() -> Outcome
{
    bench::settle(syscall::idle_halts, || {
        std::thread::sleep(Duration::from_millis(bench::SETTLE_SLEEP_MS));
    })
    .map_err(|e| format!("settle: {e}"))
}

/// The pause between two of [`await_init_reap`]'s queries, in milliseconds.
const INIT_REAP_POLL_MS: u64 = 1;

/// The queries [`await_init_reap`] makes before it gives up: at least 30 s of
/// pauses, past logd's handover, which the reap waits for, and the reap's two
/// waits of at most 500 ms each.
const INIT_REAP_POLLS: u32 = 30_000;

/// The longest [`await_sessiond`] waits for its answer, in milliseconds.
const SESSIOND_WAIT_MS: u32 = 30_000;

/// Wait for the end of the start-up work that runs beside ubench's start:
/// init's reap, then sessiond's start, whose service endpoint `sessiond`
/// names. Either can wake a thread inside a loop, or as one opens, where no
/// [`settle`] sees it (services/ubench/README.md § Settled CPU).
///
/// # Errors
/// As [`await_init_reap`] and [`await_sessiond`].
pub fn await_boot(sessiond: u64) -> Outcome
{
    await_init_reap()?;
    await_sessiond(sessiond)
}

/// Wait until sessiond serves its endpoint, on which `sessiond` is a SEND
/// carrying no right (`sessiond.deny`): a request on it stays queued until a
/// service thread receives, and is then refused for the right it lacks.
///
/// sessiond starts those threads once it has read its configuration and opened
/// its storage and log sessions. What its start still does then waits for
/// nothing but the CPU: it starts its other threads and logs a line. It starts
/// no session, since the ubench staging removes each profile that starts one
/// at boot, and reads no provisioning statement, since its test recipe runs it
/// under `sessiond_labels::HOLD_ARG`. The next [`settle`] sees the end of
/// that.
///
/// When sessiond never serves, the kernel ends the call at
/// [`SESSIOND_WAIT_MS`], whether or not a thread has received it.
///
/// # Errors
/// No seed, no answer in [`SESSIOND_WAIT_MS`], or another answer than that
/// refusal.
fn await_sessiond(sessiond: u64) -> Outcome
{
    if sessiond == 0
    {
        return Err("sessiond's start: no sessiond.deny seed".to_owned());
    }
    let request = IpcMessage::new(sessiond_labels::OPEN_SESSION);
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call_timeout(sessiond, &request, ipc_buf, SESSIOND_WAIT_MS) }
        .map_err(|e| format!("sessiond's start: call failed: error {e}"))?;
    match refusal_of(&reply)
    {
        Some(Refusal::MissingRight) => Ok(()),
        _ => Err(format!(
            "sessiond's start: sessiond replied {:#x}",
            reply.label
        )),
    }
}

/// Wait until procmgr reports that init is reaped and its `CSpace` freed
/// (`QUERY_INIT_REAP`, services/procmgr/docs/ipc-interface.md), which runs
/// beside ubench's start.
///
/// The kernel's reaper frees the `CSpace` last of init's objects, some time
/// after procmgr's reap, so a loop opened before that can open with the reaper
/// waiting on the CPU (services/ubench/README.md § Settled CPU).
///
/// # Errors
/// A failed or refused query, or [`INIT_REAP_POLLS`] of them with init not
/// reaped or its `CSpace` still held.
fn await_init_reap() -> Outcome
{
    let procmgr = std::os::seraph::startup_info().procmgr_endpoint;
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let query = IpcMessage::new(procmgr_labels::QUERY_INIT_REAP);
    for _ in 0..INIT_REAP_POLLS
    {
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        let reply = unsafe { ipc::ipc_call(procmgr, &query, ipc_buf) }
            .map_err(|e| format!("init's reap: query failed: error {e}"))?;
        if reply.label != procmgr_errors::SUCCESS
        {
            return Err(format!("init's reap: procmgr replied {}", reply.label));
        }
        if reply.word(0) != 0 && reply.word(1) != procmgr_labels::INIT_REAP_PROBE_HELD
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(INIT_REAP_POLL_MS));
    }
    Err(format!(
        "init's reap: not done after {INIT_REAP_POLLS} queries {INIT_REAP_POLL_MS} ms apart"
    ))
}

/// CPUs the system runs (`SystemInfoType::CpuCount`).
pub fn cpu_count() -> Result<u32, String>
{
    let count = syscall::system_info(syscall_abi::SystemInfoType::CpuCount as u64)
        .map_err(|e| format!("CPU count: error {e}"))?;
    u32::try_from(count).map_err(|_| format!("CPU count {count} does not fit in u32"))
}

/// The idle-halt count of the CPU the calling thread runs on, marked right
/// before a measured loop, whose halts since the mark [`IdleSpan::close`]
/// reads right after it (shared/bench/README.md § Idle halts). The thread is
/// pinned to that CPU for the whole loop and makes no `IdleHalts` call in it
/// but through the span: [`IdleSpan::mark`] reads the halts of a part of the
/// loop, a window, and the span sums every part.
pub struct IdleSpan
{
    /// The halts read so far, `None` once a read failed.
    halts: Option<u64>,
}

impl IdleSpan
{
    /// Mark the count where the measured loop begins: an `IdleHalts` call
    /// whose value is not read.
    pub fn open() -> Self
    {
        let _ = syscall::idle_halts();
        Self { halts: Some(0) }
    }

    /// The halts of the CPU since the span's previous call, which this call
    /// adds to the span's count; `None` when the read failed, and the span
    /// then has no count.
    pub fn mark(&mut self) -> Option<u64>
    {
        let halts = syscall::idle_halts().ok();
        self.halts = self.halts.zip(halts).map(|(sum, h)| sum.saturating_add(h));
        halts
    }

    /// The halts of the CPU since [`IdleSpan::open`], read where the
    /// measured loop ends; `None` when a read failed, and the line then
    /// carries no `idle_halts=`.
    pub fn close(mut self) -> Option<u64>
    {
        // The span ends here: it is consumed, so a span is closed once.
        let _ = self.mark();
        self.halts
    }
}

/// Log the result line of `name` and `variant` over `samples`, cycles each,
/// with `extras` after its summary and then `idle_halts`, the halts of the
/// measuring CPU over the measured loop ([`IdleSpan`]), when it has them.
///
/// # Errors
/// No sample, a report the line's rules refuse
/// (shared/bench/README.md § Result line), or a line longer than
/// [`LOG_LINE_BYTES`].
pub fn report(
    name: &str,
    variant: &[(&str, Value<'_>)],
    cpus: u32,
    samples: &mut [u64],
    extras: &[(&str, u64)],
    idle_halts: Option<u64>,
) -> Outcome
{
    let summary = bench::summarize(samples).ok_or_else(|| "no sample recorded".to_string())?;
    let mut extras = extras.to_vec();
    extras.extend(idle_halts.map(|halts| (IDLE_HALTS, halts)));
    let report = Report {
        suite: SUITE,
        name,
        variant,
        cpus,
        unit: Unit::Cycles,
        summary,
        extras: &extras,
    };
    let mut line = String::new();
    report
        .write(&mut line)
        .map_err(|e| format!("result line: {e}"))?;
    if line.len() > LOG_LINE_BYTES
    {
        return Err(format!(
            "result line of {} bytes over the log's {LOG_LINE_BYTES}",
            line.len()
        ));
    }
    std::os::seraph::log!("{line}");
    Ok(())
}

/// The caller's own charge, from memmgr's `QUERY_MEMORY_USAGE`
/// (services/memmgr/docs/ipc-interface.md § Label 10).
#[derive(Clone, Copy)]
pub struct MemoryUsage
{
    /// Pages charged to the caller's budget node (`own_pages`).
    pub own: u64,
    /// The pages of [`MemoryUsage::own`] neither swapped nor charged for metadata
    /// (`resident_pages`).
    pub resident: u64,
    /// The pages of [`MemoryUsage::own`] memmgr evicted (`swapped_pages`).
    pub swapped: u64,
}

/// The caller's charge, read from memmgr.
///
/// # Errors
/// A failed call, or a reply other than `SUCCESS`.
pub fn memory_usage() -> Result<MemoryUsage, String>
{
    let memmgr = std::os::seraph::startup_info().memmgr_endpoint;
    let msg = ipc::IpcMessage::new(ipc::memmgr_labels::QUERY_MEMORY_USAGE);
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(memmgr, &msg, ipc_buf) }
        .map_err(|e| format!("QUERY_MEMORY_USAGE call failed: error {e}"))?;
    if reply.label != ipc::memmgr_errors::SUCCESS
    {
        return Err(format!(
            "QUERY_MEMORY_USAGE answered label={:#x}",
            reply.label
        ));
    }
    Ok(MemoryUsage {
        own: reply.word(0),
        resident: reply.word(3),
        swapped: reply.word(4),
    })
}

/// Log the SKIP line of one case of `name`, the case and why it did not run in
/// `why`.
pub fn skip(name: &str, why: &str)
{
    std::os::seraph::log!("bench {name} SKIP ({why})");
}

/// What the workers of one thread count are told once all are set up
/// ([`run_workers`]).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Signal
{
    /// Not yet decided.
    Wait,
    /// Every worker was spawned: start the measured loop.
    Go,
    /// A worker could not be spawned: stop without measuring.
    Abort,
}

/// The start of one thread count: the workers set up, each arrives, and once
/// all have arrived the harness thread signals them together.
pub struct Gate
{
    /// The workers that arrived, and the signal.
    state: Mutex<(u32, Signal)>,
    cv: Condvar,
}

impl Gate
{
    /// A worker is set up: count it, wake the harness thread, and wait for
    /// the signal.
    pub fn arrive_and_wait(&self) -> Signal
    {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.0 = state.0.saturating_add(1);
        self.cv.notify_all();
        while state.1 == Signal::Wait
        {
            state = self.cv.wait(state).unwrap_or_else(PoisonError::into_inner);
        }
        state.1
    }

    /// The harness thread: wait until `workers` have arrived, then send
    /// `signal` to every one of them.
    fn release(&self, workers: u32, signal: Signal)
    {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        while signal == Signal::Go && state.0 < workers
        {
            state = self.cv.wait(state).unwrap_or_else(PoisonError::into_inner);
        }
        state.1 = signal;
        drop(state);
        self.cv.notify_all();
    }
}

/// What one worker of a thread count returns: its timed samples and the halts
/// of its CPU over its measured loop, `None` when the read failed.
pub type WorkerSamples = Result<(Vec<u64>, Option<u64>), String>;

/// Run one thread count: spawn `threads` workers, named `name` and their
/// CPU, each running `worker` with its CPU index and the gate, start them
/// together, and merge their samples and the idle halts of their CPUs over
/// their measured loops, the halts `None` when a worker's read failed.
///
/// A worker arrives at the gate whatever its set-up's outcome, so a failed
/// set-up never holds the others back, and reports the failure after it.
pub fn run_workers<F>(threads: u32, name: &str, worker: F) -> WorkerSamples
where
    F: Fn(u32, &Gate) -> WorkerSamples + Send + Sync + 'static,
{
    let gate = Arc::new(Gate {
        state: Mutex::new((0, Signal::Wait)),
        cv: Condvar::new(),
    });
    let worker = Arc::new(worker);
    let mut workers = Vec::new();
    let mut spawn_error = None;
    for cpu in 0..threads
    {
        let gate = Arc::clone(&gate);
        let worker = Arc::clone(&worker);
        match std::thread::Builder::new()
            .name(format!("{name}-{cpu}"))
            .spawn(move || worker(cpu, &gate))
        {
            Ok(handle) => workers.push(handle),
            Err(e) =>
            {
                spawn_error = Some(format!("spawn the worker for CPU {cpu}: {e}"));
                break;
            }
        }
    }
    // Every spawned worker arrives before it waits, so a Go waits for all of
    // them and an Abort releases those that did.
    let spawned = u32::try_from(workers.len()).unwrap_or(u32::MAX);
    gate.release(
        spawned,
        if spawn_error.is_none()
        {
            Signal::Go
        }
        else
        {
            Signal::Abort
        },
    );
    let mut merged = Vec::new();
    let mut idle_halts = Some(0u64);
    let mut first_error = spawn_error;
    for handle in workers
    {
        match handle.join()
        {
            Ok(Ok((samples, halts))) =>
            {
                merged.extend(samples);
                idle_halts = idle_halts.zip(halts).map(|(sum, h)| sum.saturating_add(h));
            }
            Ok(Err(e)) => _ = first_error.get_or_insert(e),
            Err(_) => _ = first_error.get_or_insert_with(|| "a worker panicked".to_string()),
        }
    }
    match first_error
    {
        Some(e) => Err(e),
        None => Ok((merged, idle_halts)),
    }
}
