// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/ubench/src/cow_fault.rs

//! `cow_fault`: what a copy-on-write break costs a process, and how that cost
//! grows when several CPUs break pages at once (services/ubench/README.md
//! § Benchmarks).
//!
//! A sample is the first store into one page of a private attachment of a
//! sealed memory object: the write fault's delivery to memmgr, which gives the
//! page a copy of its object page and maps the copy writable
//! (services/memmgr/docs/memory-pool.md § Memory objects), and the resume. The
//! object is sealed once, from one contiguous grant; each thread attaches its
//! own private attachment of it, so no two stores share a page.

use std::os::seraph::{
    ReservedRange, mem_map_funded, reserve_pages, startup_info, unregister_demand_paged,
    unreserve_pages,
};

use bench::{Counters, Value};
use ipc::{IpcMessage, memmgr_errors, memmgr_labels};
use syscall_abi::{MAP_READ, MAP_WRITABLE, PAGE_SIZE};

use crate::harness::{
    Gate, IdleSpan, Outcome, Signal, WorkerSamples, cpu_count, pin_to, report, run_workers, settle,
    skip,
};

/// Timed stores per thread.
const SAMPLES: u64 = SAMPLES_LEN as u64;

/// [`SAMPLES`] as a length.
const SAMPLES_LEN: usize = 64;

/// Untimed stores before the timed ones.
const WARMUP_PAGES: u64 = 4;

/// Pages of the object, and of each thread's attachment of it: one per store.
const OBJECT_PAGES: u64 = WARMUP_PAGES + SAMPLES;

/// The thread counts `cow_fault` measures.
const THREADS: [u32; 4] = [1, 2, 4, 8];

/// The word of an object page that holds its pattern: the page's last.
const LAST_WORD: u64 = PAGE_SIZE / 8 - 1;

/// The word a store writes at the start of its page.
const WRITTEN: u64 = 1;

/// The pattern object page `page` holds in its last word.
const fn pattern(page: u64) -> u64
{
    0xC0F0_0000_0000_0000 ^ page
}

/// The address of word `word` of page `page` from `base`, inside a range of
/// [`OBJECT_PAGES`] pages at `base` for every page below that and every
/// word of a page, so the arithmetic does not wrap.
const fn word_va(base: u64, page: u64, word: u64) -> u64
{
    base.wrapping_add(page.wrapping_mul(PAGE_SIZE))
        .wrapping_add(word.wrapping_mul(8))
}

/// `cow_fault`: one result line for each thread count of [`THREADS`] that the
/// system has CPUs for, k threads, thread i pinned to CPU i with its own
/// counters and its own private attachment, storing into their pages at once.
/// The line of k holds every thread's timed samples, and as `idle_halts=` the
/// halts of every thread's CPU over that thread's measured loop, summed. A
/// count above the CPUs online logs a SKIP line.
pub fn run(cpus: u32) -> Outcome
{
    let handle = seal()?;
    let measured = measure(handle, cpus);
    let released = release(handle);
    measured?;
    released
}

/// Each thread count's line over the object whose handle is `handle`.
fn measure(handle: u64, cpus: u32) -> Outcome
{
    for threads in THREADS
    {
        if threads > cpus
        {
            skip(
                "cow_fault",
                &format!("threads={threads}: needs {threads} CPUs, {cpus} online"),
            );
            continue;
        }
        let (mut samples, idle_halts) = run_workers(threads, "ubench-cow", move |cpu, gate| {
            cow_worker(cpu, handle, gate)
        })
        .map_err(|e| format!("threads={threads}: {e}"))?;
        report(
            "cow_fault",
            &[("threads", Value::Num(u64::from(threads)))],
            cpus,
            &mut samples,
            &[],
            idle_halts,
        )?;
    }
    Ok(())
}

/// memmgr's reply to `msg` over `target`, `what` naming the request in an
/// error.
fn call(target: u64, msg: &IpcMessage, what: &str) -> Result<IpcMessage, String>
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_call(target, msg, ipc_buf) }.map_err(|e| format!("{what}: error {e}"))
}

/// Seal an object of [`OBJECT_PAGES`] pages, page p holding [`pattern`] of p
/// in its last word: one contiguous grant, mapped, filled, unmapped and handed
/// back with `SEAL_OBJECT`. Returns the object's handle.
fn seal() -> Result<u64, String>
{
    let info = startup_info();
    let (grant, id) = request_grant(info.memmgr_endpoint)?;
    let range =
        reserve_pages(OBJECT_PAGES).map_err(|e| format!("reserve the fill range: {e:?}"))?;
    let va = range.va_start();
    // SAFETY: the range is a fresh reservation of this process's own, which
    // nothing else maps and where no Rust object or IPC page lies.
    let mapped = unsafe {
        mem_map_funded(
            grant,
            info.self_aspace,
            va,
            0,
            OBJECT_PAGES,
            MAP_READ | MAP_WRITABLE,
        )
    };
    if let Err(e) = mapped
    {
        unreserve_pages(range);
        return Err(format!("map the grant: error {e}"));
    }
    for page in 0..OBJECT_PAGES
    {
        // SAFETY: the grant's pages were just mapped read-write over the
        // reservation, and hold no Rust object.
        unsafe {
            core::ptr::write_volatile(word_va(va, page, LAST_WORD) as *mut u64, pattern(page));
        }
    }
    // SAFETY: the span is the grant's pages, mapped above; no reference points
    // into it.
    let unmapped = unsafe { syscall::mem_unmap(info.self_aspace, va, OBJECT_PAGES) };
    unmapped.map_err(|e| format!("unmap the grant: error {e}"))?;
    unreserve_pages(range);
    let msg = IpcMessage::builder(memmgr_labels::SEAL_OBJECT)
        .word(0, 1)
        .word(1, id)
        .cap(grant)
        .build();
    let reply = call(info.memmgr_endpoint, &msg, "SEAL_OBJECT")?;
    if reply.label != memmgr_errors::SUCCESS
    {
        return Err(format!("SEAL_OBJECT answered label={:#x}", reply.label));
    }
    reply
        .caps()
        .first()
        .copied()
        .ok_or_else(|| "SEAL_OBJECT replied no handle".to_string())
}

/// A contiguous grant of [`OBJECT_PAGES`] pages from `memmgr_ep`: its cap and
/// its region id.
fn request_grant(memmgr_ep: u64) -> Result<(u64, u64), String>
{
    let flags = u64::from(memmgr_labels::REQUIRE_CONTIGUOUS) << 32;
    let msg = IpcMessage::builder(memmgr_labels::REQUEST_MEMORY_CAPS)
        .word(0, OBJECT_PAGES | flags)
        .build();
    let reply = call(memmgr_ep, &msg, "REQUEST_MEMORY_CAPS")?;
    let (counts, ids) = ipc::memmgr_grant_layout(&reply)
        .ok_or_else(|| format!("REQUEST_MEMORY_CAPS answered label={:#x}", reply.label))?;
    match (counts, ids, reply.caps())
    {
        ([pages], [id], [cap]) if *pages == OBJECT_PAGES => Ok((*cap, *id)),
        _ => Err(format!("REQUEST_MEMORY_CAPS granted {counts:?} pages")),
    }
}

/// Release the object over its handle (`OBJECT_RELEASE`) and delete the
/// handle. The object's frames go back once no attachment holds it, and every
/// worker detached its own.
fn release(handle: u64) -> Outcome
{
    let reply = call(
        handle,
        &IpcMessage::new(memmgr_labels::OBJECT_RELEASE),
        "OBJECT_RELEASE",
    );
    let _ = syscall::cap_delete(handle);
    let label = reply?.label;
    if label != memmgr_errors::SUCCESS
    {
        return Err(format!("OBJECT_RELEASE answered label={label:#x}"));
    }
    Ok(())
}

/// Attach [`OBJECT_PAGES`] pages of the object whose handle is `handle`,
/// privately and read-write, at a fresh reservation (`ATTACH_OBJECT`, which
/// takes a copy of the handle and deletes it).
fn attach(handle: u64) -> Result<ReservedRange, String>
{
    let info = startup_info();
    let range =
        reserve_pages(OBJECT_PAGES).map_err(|e| format!("reserve the attachment: {e:?}"))?;
    let copy = match syscall::cap_copy(handle, info.self_cspace, syscall::RIGHTS_EP_SEND)
    {
        Ok(copy) => copy,
        Err(e) =>
        {
            unreserve_pages(range);
            return Err(format!("copy the object handle: error {e}"));
        }
    };
    let msg = IpcMessage::builder(memmgr_labels::ATTACH_OBJECT)
        .word(0, range.va_start())
        .word(1, OBJECT_PAGES * PAGE_SIZE)
        .word(2, MAP_READ | MAP_WRITABLE)
        .word(3, 0)
        .word(4, memmgr_labels::ATTACH_PRIVATE)
        .cap(copy)
        .build();
    let label = call(info.memmgr_endpoint, &msg, "ATTACH_OBJECT").map(|r| r.label);
    if label != Ok(memmgr_errors::SUCCESS)
    {
        unreserve_pages(range);
        return Err(match label
        {
            Ok(label) => format!("ATTACH_OBJECT answered label={label:#x}"),
            Err(e) => e,
        });
    }
    Ok(range)
}

/// Unregister the attachment at `range` and give back its range, once
/// memmgr has answered: std's teardown of a registered range
/// (`unregister_demand_paged`), which makes `UNREGISTER_REGION` again while
/// it is interrupted and keeps the range reserved when no answer comes, since
/// memmgr may then still hold the attachment there.
fn detach(range: ReservedRange) -> Outcome
{
    // SAFETY: no Rust reference and no IPC buffer lies in the attachment's
    // range, which ubench reaches only by volatile accesses.
    unsafe { unregister_demand_paged(range) }.map_err(|e| format!("detach: {e}"))
}

/// One worker of `cow_fault`: pinned to `cpu`, with counters opened there and
/// a private attachment of its own of the object whose handle is `handle`, it
/// stores into each of its pages once the gate opens, then checks that every
/// page holds the store and its object page's pattern, and returns its timed
/// samples and the halts of its CPU over its measured loop ([`IdleSpan`]).
///
/// It arrives at the gate whatever its set-up's outcome, so a failed set-up
/// never holds the others back; it reports the failure after the gate.
fn cow_worker(cpu: u32, handle: u64, gate: &Gate) -> WorkerSamples
{
    let setup = pin_to(cpu).and_then(|()| {
        // The CPU count bounds `cpu`: a worker past it would not run there.
        let online = cpu_count()?;
        if cpu >= online
        {
            return Err(format!("CPU {cpu} is not online ({online} CPUs)"));
        }
        attach(handle).map_err(|e| format!("CPU {cpu}: {e}"))
    });
    // Settled last, once pinned and set up, so the measured loop opens with
    // no other thread waiting on this CPU (`settle`).
    let setup = setup.and_then(|range| match settle()
    {
        Ok(()) => Ok(range),
        Err(e) =>
        {
            let _ = detach(range);
            Err(format!("CPU {cpu}: {e}"))
        }
    });
    let counters = Counters::open();
    let signal = gate.arrive_and_wait();
    let range = setup?;
    if signal != Signal::Go
    {
        let _ = detach(range);
        return Err(format!("CPU {cpu}: the run was aborted"));
    }
    let base = range.va_start();
    let mut samples = Vec::with_capacity(SAMPLES_LEN);
    let idle = IdleSpan::open();
    for page in 0..OBJECT_PAGES
    {
        let va = word_va(base, page, 0);
        let start = counters.read();
        // SAFETY: `va` starts a page of a private read-write attachment this
        // thread attached, which holds no Rust object; the store's fault is
        // served by memmgr's copy of the object page.
        unsafe { core::ptr::write_volatile(va as *mut u64, WRITTEN) };
        let cycles = counters.read().since(&start).cycles;
        if page >= WARMUP_PAGES
        {
            samples.push(cycles);
        }
    }
    let idle_halts = idle.close();
    let read = |page, word| {
        // SAFETY: the page lies in the attachment, which every store above
        // has given a copy mapped read-write; no Rust reference points into
        // it.
        unsafe { core::ptr::read_volatile(word_va(base, page, word) as *const u64) }
    };
    let copied =
        (0..OBJECT_PAGES).all(|p| read(p, 0) == WRITTEN && read(p, LAST_WORD) == pattern(p));
    let detached = detach(range).map_err(|e| format!("CPU {cpu}: {e}"));
    if !copied
    {
        return Err(format!(
            "CPU {cpu}: a copied page does not hold its store and its object page"
        ));
    }
    detached?;
    Ok((samples, idle_halts))
}
