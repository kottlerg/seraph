// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/ubench/src/cap_lookup.rs

//! `cap_lookup`: what resolving a capability handle costs a thread when
//! several threads of one process resolve handles at once, the lookup every
//! syscall that uses a capability makes in its process's `CSpace`
//! (core/kernel/docs/capability-internals.md § Storage: Hybrid Radix
//! Directory; services/ubench/README.md § Benchmarks).
//!
//! A sample is [`CALLS`] `SYS_CAP_INFO` calls reading
//! `CAP_INFO_TAG_RIGHTS` of a Notification cap: each call resolves the handle,
//! pins the object, reads the slot's tag and rights, and drops the pin, and
//! does no other work. k threads, thread i pinned to CPU i with its own
//! counters, take their samples at once. `slots=distinct` gives each thread a
//! cap of its own, to its own Notification, so the threads share neither a
//! slot nor an object; `slots=shared` gives every thread the same cap.

use std::sync::Arc;

use bench::{Counters, Value};
use syscall_abi::CAP_INFO_TAG_RIGHTS;

use crate::harness::{
    Gate, IdleSpan, Outcome, Signal, cpu_count, pin_to, report, run_workers, settle, skip,
};

/// The thread counts measured.
const THREADS: [u32; 3] = [1, 4, 8];

/// `SYS_CAP_INFO` calls in one sample.
const CALLS: u32 = 16;

/// Untimed samples before the timed ones.
const WARMUP: usize = 32;

/// Timed samples per thread.
const SAMPLES: usize = 256;

/// The extra giving the calls one sample holds.
const CALLS_KEY: &str = "calls";

/// Which caps the threads of one line resolve.
#[derive(Clone, Copy)]
enum Slots
{
    /// A cap of its own per thread, to a Notification of its own.
    Distinct,
    /// One cap for every thread.
    Shared,
}

impl Slots
{
    fn word(self) -> &'static str
    {
        match self
        {
            Slots::Distinct => "distinct",
            Slots::Shared => "shared",
        }
    }
}

/// Run the benchmark: one result line per slot kind and thread count, and a
/// SKIP line for a thread count above the CPUs online.
pub fn run(cpus: u32) -> Outcome
{
    for slots in [Slots::Distinct, Slots::Shared]
    {
        for threads in THREADS
        {
            if threads > cpus
            {
                skip(
                    "cap_lookup",
                    &format!(
                        "threads={threads} slots={}: needs {threads} CPUs, {cpus} online",
                        slots.word()
                    ),
                );
                continue;
            }
            line(cpus, slots, threads)?;
        }
    }
    Ok(())
}

/// One line: `threads` workers over the caps `slots` gives them.
fn line(cpus: u32, slots: Slots, threads: u32) -> Outcome
{
    let context = format!("threads={threads} slots={}", slots.word());
    let caps = Caps::create(slots, threads).map_err(|e| format!("{context}: {e}"))?;
    let handles = Arc::new(caps.handles.clone());
    let (mut samples, idle_halts) = run_workers(threads, "ubench-lookup", move |cpu, gate| {
        let handle = usize::try_from(cpu)
            .ok()
            .and_then(|i| handles.get(i).copied());
        lookup_worker(cpu, handle, gate)
    })
    .map_err(|e| format!("{context}: {e}"))?;
    drop(caps);
    report(
        "cap_lookup",
        &[
            ("threads", Value::Num(u64::from(threads))),
            ("slots", Value::Word(slots.word())),
        ],
        cpus,
        &mut samples,
        &[(CALLS_KEY, u64::from(CALLS))],
        idle_halts,
    )
}

/// The Notification caps of one line, one per worker in thread order, and the
/// caps created for it, deleted on drop.
struct Caps
{
    handles: Vec<u64>,
    created: Vec<u64>,
}

impl Caps
{
    /// `threads` handles: each a fresh Notification for `Slots::Distinct`,
    /// one fresh Notification repeated for `Slots::Shared`.
    fn create(slots: Slots, threads: u32) -> Result<Self, String>
    {
        let mut caps = Caps {
            handles: Vec::new(),
            created: Vec::new(),
        };
        let fresh = match slots
        {
            Slots::Distinct => threads,
            Slots::Shared => 1,
        };
        for _ in 0..fresh
        {
            let cap = notification().ok_or_else(|| "create a notification".to_string())?;
            caps.created.push(cap);
        }
        for i in 0..threads
        {
            let index = match slots
            {
                Slots::Distinct => usize::try_from(i).unwrap_or(usize::MAX),
                Slots::Shared => 0,
            };
            let cap = caps
                .created
                .get(index)
                .copied()
                .ok_or_else(|| format!("no cap for thread {i}"))?;
            caps.handles.push(cap);
        }
        Ok(caps)
    }
}

impl Drop for Caps
{
    fn drop(&mut self)
    {
        // The notifications are this line's alone; a failed delete leaks one
        // slot of a process that exits after the suite.
        for cap in &self.created
        {
            let _ = syscall::cap_delete(*cap);
        }
    }
}

/// A fresh notification cap.
fn notification() -> Option<u64>
{
    std::os::seraph::object_slab_retype(syscall_abi::NOTIFICATION_RETYPE_BYTES, |slab| {
        syscall::cap_create_notification(slab).ok()
    })
}

/// One worker: pinned to `cpu`, with counters opened there, it resolves
/// `handle` [`CALLS`] times per sample once the gate opens, and returns its
/// timed samples and the halts of its CPU over its measured loop
/// ([`IdleSpan`]).
///
/// It arrives at the gate whatever its set-up's outcome, so a failed set-up
/// never holds the others back; it reports the failure after the gate.
fn lookup_worker(
    cpu: u32,
    handle: Option<u64>,
    gate: &Gate,
) -> Result<(Vec<u64>, Option<u64>), String>
{
    let setup = pin_to(cpu).and_then(|()| {
        // The CPU count bounds `cpu`: a worker past it would not run there.
        let online = cpu_count()?;
        if cpu >= online
        {
            return Err(format!("CPU {cpu} is not online ({online} CPUs)"));
        }
        handle.ok_or_else(|| format!("CPU {cpu}: no cap"))
    });
    // Settled last, once pinned and set up, so the measured loop opens with
    // no other thread waiting on this CPU (`settle`).
    let setup = setup.and_then(|handle| {
        settle()
            .map(|()| handle)
            .map_err(|e| format!("CPU {cpu}: {e}"))
    });
    let counters = Counters::open();
    let signal = gate.arrive_and_wait();
    let handle = setup?;
    if signal != Signal::Go
    {
        return Err(format!("CPU {cpu}: the run was aborted"));
    }
    let mut samples = Vec::with_capacity(SAMPLES);
    let mut failed = None;
    let idle = IdleSpan::open();
    for i in 0..WARMUP + SAMPLES
    {
        let start = counters.read();
        for _ in 0..CALLS
        {
            if let Err(e) = syscall::cap_info(handle, CAP_INFO_TAG_RIGHTS)
            {
                failed.get_or_insert(e);
            }
        }
        let cycles = counters.read().since(&start).cycles;
        if i >= WARMUP
        {
            samples.push(cycles);
        }
    }
    let idle_halts = idle.close();
    if let Some(e) = failed
    {
        return Err(format!("CPU {cpu}: cap_info: error {e}"));
    }
    Ok((samples, idle_halts))
}
