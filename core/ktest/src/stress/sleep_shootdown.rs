// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/sleep_shootdown.rs

//! Stress: CPUs that each sleep 1 ms in a loop while another thread's unmaps
//! shoot down the CPUs running the address space (Issue #2211).
//!
//! ## The hazard
//!
//! A sleep path that takes one lock every CPU's sleeps share, with
//! interrupts off, makes the sleepers convoy on it, and a TLB shootdown then
//! waits for the acknowledgement of each CPU stuck in the convoy. The one
//! global sleep-list lock of Issue #2211 did this until, at 128 CPUs, the IPI
//! watchdog fired. The IPI ladder measures each pass of its wait, so such a
//! convoy now shows here as time rather than as a failure: the longest sleep
//! and the slowest unmap the cell logs, which the boot logs the boundary runs
//! save carry, and its wall time, which the ktest-timing report carries. The
//! cell fails when a sleep or a mapping change fails, when a thread does not
//! finish within its bound, or when the kernel stops.
//!
//! ## How this exercises it
//!
//! One sleeper per booted CPU, at most [`MAX_CPUS`], is pinned to its CPU and
//! runs [`ROUNDS`] sleeps of 1 ms, each of which must return `Ok`. One
//! unpinned driver thread, at the sleepers' priority, maps one page at a
//! fixed free address of the harness's own address space, writes a word to it
//! and unmaps it, over and over until every sleeper is done; each unmap shoots
//! down the CPUs running the address space. The cell's last unmap reclaims
//! the page's tables, so it leaves the address space's page-table budget as
//! it found it.
//!
//! Every stack and its guard is set up, and the page the driver maps is
//! mapped and unmapped once, before the first thread starts, and the threads
//! wait for the release by yielding, so no mapping change the cell does not
//! mean enters the measured run. The harness runs at `INIT_PRIORITY`, above
//! the threads' fair level, so a yield would not cede its CPU to the sleeper
//! pinned there: it waits for the threads in 1 ms sleeps, one more sleeper
//! beside them. The cell asserts no timing (a sleep ends at the first tick at
//! or after its deadline, so it may return before 1 ms has passed); it logs
//! the sleepers, its wall time, the longest sleep, the slowest unmap and the
//! unmaps made.
//!
//! Runs at any CPU count. Each CPU runs a sleeper and the driver shares one,
//! so a boot of [`MAX_CPUS`] CPUs runs more threads than the shared
//! `STRESS_STACKS` hold; the cell carries its own guarded stacks, as
//! `lifecycle_storm` does, and uses the first [`MAX_CPUS`] CPUs of a larger
//! boot. The wait for the threads is bounded through [`crate::scaled_bound`].

use core::mem::ManuallyDrop;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use syscall::{
    cap_create_thread, cap_delete, mem_map, mem_unmap, mem_unmap_reclaim, system_info, thread_exit,
    thread_sleep, thread_yield,
};
use syscall_abi::{MAP_WRITABLE, SystemInfoType};

use crate::{GuardedStack, TestContext, TestResult, spawn};

/// This cell's log name.
const CELL: &str = "stress::sleep_shootdown";

/// Most CPUs the cell drives; a wider boot uses its first this many.
const MAX_CPUS: usize = 128;

/// Sleeps of [`SLEEP_MS`] each sleeper takes.
const ROUNDS: u32 = 200;

/// Each sleep, in milliseconds.
const SLEEP_MS: u64 = 1;

/// Base bound, in microseconds, on the wait for every thread to be done;
/// applied through [`crate::scaled_bound`].
const WAIT_US: u64 = 60_000_000;

/// The free address of the harness's address space the driver maps its page
/// at; no other cell uses it.
const DRIVER_VA: u64 = 0x1_9A00_0000;

/// The word the driver writes to its page.
const DRIVER_WORD: u64 = 0x5EED_5EED_5EED_5EED;

/// A sleeper's error code: none, or a sleep that returned an error.
const ERR_NONE: u32 = 0;
const ERR_SLEEP: u32 = 1;

/// The driver's error code: none, a failed map, a failed unmap.
const DRIVER_OK: u32 = 0;
const DRIVER_MAP: u32 = 1;
const DRIVER_UNMAP: u32 = 2;

/// A thread's stack: two pages above its guard, for a syscall.
type Stack = GuardedStack<2>;

/// The stack index of the driver; the sleepers use indices below
/// [`MAX_CPUS`].
const DRIVER_STACK: usize = MAX_CPUS;

// Element c is used by thread c alone; the cell's threads are deleted before
// it returns and stress cells run sequentially.
static mut STACKS: [Stack; MAX_CPUS + 1] = [const { Stack::ZERO }; MAX_CPUS + 1];

/// The release flag every thread waits on.
static START: AtomicBool = AtomicBool::new(false);
/// Sleepers that have published their result.
static SLEEPERS_DONE: AtomicU32 = AtomicU32::new(0);
/// The number of sleepers the driver waits for.
static SLEEPERS: AtomicU32 = AtomicU32::new(0);
/// Whether the driver has published its result.
static DRIVER_DONE: AtomicBool = AtomicBool::new(false);
/// The frame the driver maps, and the address-space handle it maps it into.
static FRAME: AtomicU64 = AtomicU64::new(0);
static ASPACE: AtomicU64 = AtomicU64::new(0);
/// Each sleeper's error code.
static SLEEPER_ERR: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(ERR_NONE) }; MAX_CPUS];
/// Each sleeper's longest sleep, in microseconds.
static LONGEST_SLEEP_US: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// The driver's error code, its slowest unmap in microseconds, and its
/// count of unmaps.
static DRIVER_ERR: AtomicU32 = AtomicU32::new(DRIVER_OK);
static SLOWEST_UNMAP_US: AtomicU64 = AtomicU64::new(0);
static UNMAPS: AtomicU64 = AtomicU64::new(0);

/// Run the cell: fail if a sleep returned an error, if a map or
/// an unmap failed, or if the threads were not all done within the bound.
/// Setup or teardown that fails returns `Err` naming the step.
pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stress::sleep_shootdown: system_info(CpuCount) failed")?;
    let n = usize::try_from(cpus).unwrap_or(MAX_CPUS).clamp(1, MAX_CPUS);

    START.store(false, Ordering::Release);
    SLEEPERS_DONE.store(0, Ordering::Release);
    SLEEPERS.store(u32::try_from(n).unwrap_or(u32::MAX), Ordering::Release);
    DRIVER_DONE.store(false, Ordering::Release);
    ASPACE.store(ctx.aspace_cap, Ordering::Release);
    DRIVER_ERR.store(DRIVER_OK, Ordering::Release);
    SLOWEST_UNMAP_US.store(0, Ordering::Release);
    UNMAPS.store(0, Ordering::Release);
    for slot in &SLEEPER_ERR
    {
        slot.store(ERR_NONE, Ordering::Release);
    }
    for slot in &LONGEST_SLEEP_US
    {
        slot.store(0, Ordering::Release);
    }

    let frame =
        crate::frame_pool::alloc().ok_or("stress::sleep_shootdown: frame pool exhausted")?;
    FRAME.store(frame, Ordering::Release);

    let mut threads = [0u64; MAX_CPUS + 1];
    let mut created = 0usize;
    let mut result = reserve_page(ctx, frame)
        .and_then(|()| spawn_all(ctx, n, &mut threads, &mut created))
        .and_then(|()| {
            let begun = crate::elapsed_us();
            START.store(true, Ordering::Release);
            await_done(n, begun)?;
            let ended = crate::elapsed_us();
            check_results(n)?;
            log_timing(n, ended.saturating_sub(begun));
            Ok(())
        });

    for &th in threads.iter().take(created)
    {
        if cap_delete(th).is_err() && result.is_ok()
        {
            result = Err("stress::sleep_shootdown: delete thread failed");
        }
    }
    // A driver deleted mid-map leaves its page mapped. The reclaiming unmap
    // clears the page if it is, and in either case returns the tables the
    // page needed to the address space's page-table budget, which later
    // cells' large mappings (`bench::tlb`'s `tlb_reach`) draw on.
    // SAFETY: `DRIVER_VA` is this cell's own page; no thread of the cell
    // runs, the threads being deleted above.
    let _ = unsafe { mem_unmap_reclaim(ctx.aspace_cap, DRIVER_VA, 1) };
    // SAFETY: `frame` came from `frame_pool::alloc` and is unmapped above.
    unsafe { crate::frame_pool::free(frame) };
    result
}

/// Map and unmap the driver's page once, so the tables that hold it exist
/// before the first thread starts.
fn reserve_page(ctx: &TestContext, frame: u64) -> TestResult
{
    // SAFETY: `DRIVER_VA` is a free address of the harness's address space
    // that no other cell uses, and `frame` is a frame the cell owns.
    unsafe { mem_map(frame, ctx.aspace_cap, DRIVER_VA, 0, 1, MAP_WRITABLE) }
        .map_err(|_| "stress::sleep_shootdown: reserve mem_map failed")?;
    // SAFETY: the page was mapped above.
    unsafe { mem_unmap(ctx.aspace_cap, DRIVER_VA, 1) }
        .map_err(|_| "stress::sleep_shootdown: reserve mem_unmap failed")
}

/// Unmap the guard page of every stack the cell's threads use, so no
/// shootdown the cell does not mean happens after the first thread starts.
fn unmap_guards(n: usize) -> TestResult
{
    for c in (0..n).chain(core::iter::once(DRIVER_STACK))
    {
        // SAFETY: `STACKS` is a static array of stacks, reached only through
        // `addr_of!`.
        unsafe { Stack::top_at(core::ptr::addr_of!(STACKS), c) }
            .map_err(|_| "stress::sleep_shootdown: stack index out of range")?;
    }
    Ok(())
}

/// Create and start every CPU's sleeper, pinned, then the driver, recording
/// each handle as it exists. Every guard is unmapped first
/// ([`unmap_guards`]).
fn spawn_all(
    ctx: &TestContext,
    n: usize,
    threads: &mut [u64; MAX_CPUS + 1],
    created: &mut usize,
) -> TestResult
{
    unmap_guards(n)?;
    for c in 0..=n
    {
        let driver = c == n;
        let index = if driver { DRIVER_STACK } else { c };
        let th = cap_create_thread(ctx.memory_base, ctx.aspace_cap, ctx.cspace_cap, 0, 0, 0)
            .map_err(|_| "stress::sleep_shootdown: create thread failed")?;
        *threads
            .get_mut(c)
            .ok_or("stress::sleep_shootdown: thread index out of range")? = th;
        *created = c.saturating_add(1);
        // SAFETY: `STACKS` is a static array of stacks, reached only through
        // `addr_of!`.
        let top = unsafe { Stack::top_at(core::ptr::addr_of!(STACKS), index) }
            .map_err(|_| "stress::sleep_shootdown: stack index out of range")?;
        if driver
        {
            // SAFETY: `top` tops `STACKS[DRIVER_STACK]`, the driver's own
            // stack, on which no other live thread runs.
            unsafe { spawn::configure_and_start_thread(th, driver_entry, top, 0) }
                .map_err(|_| "stress::sleep_shootdown: start driver failed")?;
        }
        else
        {
            let cpu =
                u32::try_from(c).map_err(|_| "stress::sleep_shootdown: cpu index overflow")?;
            // The guard's drop would delete the handle `threads` holds.
            let guard = ManuallyDrop::new(spawn::SpawnedChild { th, cs: 0 });
            // SAFETY: `top` tops `STACKS[c]`, this sleeper's own stack, on
            // which no other live thread runs.
            unsafe { spawn::configure_and_start_pinned(&guard, sleeper_entry, top, c as u64, cpu) }
                .map_err(|_| "stress::sleep_shootdown: start sleeper failed")?;
        }
    }
    Ok(())
}

/// Sleep 1 ms at a time, bounded by [`WAIT_US`] scaled, until every sleeper
/// and the driver has published its result. `begun` is the clock at the
/// release. The harness outranks the threads, so it sleeps rather than yields
/// to let the sleeper pinned to its CPU run.
fn await_done(n: usize, begun: u64) -> TestResult
{
    let target = u32::try_from(n).unwrap_or(u32::MAX);
    let bound = crate::scaled_bound(WAIT_US);
    loop
    {
        let finished = SLEEPERS_DONE.load(Ordering::Acquire);
        let driver = DRIVER_DONE.load(Ordering::Acquire);
        if finished >= target && driver
        {
            return Ok(());
        }
        if crate::elapsed_us().saturating_sub(begun) > bound
        {
            crate::tally::log_cell_u64(CELL, " sleepers finished=", u64::from(finished));
            crate::tally::log_cell_u64(CELL, " sleepers expected=", u64::from(target));
            crate::tally::log_cell_u64(CELL, " driver done=", u64::from(driver));
            return Err("stress::sleep_shootdown: the threads were not all done within the bound");
        }
        let _ = thread_sleep(SLEEP_MS);
    }
}

/// Fail on a sleeper's error or on the driver's error, logging the first
/// sleeper's CPU.
fn check_results(n: usize) -> TestResult
{
    for (c, slot) in SLEEPER_ERR.iter().enumerate().take(n)
    {
        let code = slot.load(Ordering::Acquire);
        if code != ERR_NONE
        {
            crate::tally::log_cell_u64(CELL, " sleeper error cpu=", c as u64);
            return Err("stress::sleep_shootdown: a sleep returned an error");
        }
    }
    match DRIVER_ERR.load(Ordering::Acquire)
    {
        DRIVER_OK => Ok(()),
        DRIVER_MAP => Err("stress::sleep_shootdown: the driver's mem_map failed"),
        _ => Err("stress::sleep_shootdown: the driver's mem_unmap failed"),
    }
}

/// Log the cell's timing lines: the sleepers, the wall time from the release
/// to the last thread done, the longest sleep, the slowest unmap and the
/// unmaps made.
fn log_timing(n: usize, wall_us: u64)
{
    let longest = LONGEST_SLEEP_US
        .iter()
        .take(n)
        .map(|slot| slot.load(Ordering::Acquire))
        .max()
        .unwrap_or(0);
    crate::tally::log_cell_u64(CELL, " sleepers=", n as u64);
    crate::tally::log_cell_u64(CELL, " wall us=", wall_us);
    crate::tally::log_cell_u64(CELL, " longest sleep us=", longest);
    crate::tally::log_cell_u64(
        CELL,
        " slowest unmap us=",
        SLOWEST_UNMAP_US.load(Ordering::Acquire),
    );
    crate::tally::log_cell_u64(CELL, " unmaps=", UNMAPS.load(Ordering::Acquire));
}

/// Sleeper `c`: wait for the release flag, take [`ROUNDS`] sleeps, each of
/// which must return `Ok`, track the longest, then publish the result and
/// exit.
///
/// The wait yields rather than sleeps, so the sleeps the cell measures are
/// the only ones.
extern "C" fn sleeper_entry(arg: u64) -> !
{
    while !START.load(Ordering::Acquire)
    {
        let _ = thread_yield();
    }
    let c = usize::try_from(arg).unwrap_or(0);
    let mut error = ERR_NONE;
    let mut longest = 0u64;
    for _ in 0..ROUNDS
    {
        let begun = crate::elapsed_us();
        if thread_sleep(SLEEP_MS).is_err()
        {
            error = ERR_SLEEP;
            break;
        }
        longest = longest.max(crate::elapsed_us().saturating_sub(begun));
    }
    if let (Some(err_slot), Some(long_slot)) = (SLEEPER_ERR.get(c), LONGEST_SLEEP_US.get(c))
    {
        long_slot.store(longest, Ordering::Release);
        err_slot.store(error, Ordering::Release);
    }
    SLEEPERS_DONE.fetch_add(1, Ordering::AcqRel);
    thread_exit()
}

/// Driver: wait for the release flag, then map, write and unmap the page
/// until every sleeper is done, timing each unmap; a map or unmap error ends
/// it with the error recorded.
extern "C" fn driver_entry(_arg: u64) -> !
{
    while !START.load(Ordering::Acquire)
    {
        let _ = thread_yield();
    }
    let frame = FRAME.load(Ordering::Acquire);
    let aspace = ASPACE.load(Ordering::Acquire);
    let target = SLEEPERS.load(Ordering::Acquire);
    let mut slowest = 0u64;
    let mut unmaps = 0u64;
    let mut error = DRIVER_OK;
    while SLEEPERS_DONE.load(Ordering::Acquire) < target
    {
        // SAFETY: `DRIVER_VA` is this cell's own free page and `frame` its own
        // frame; only this thread maps either while the cell runs.
        if unsafe { mem_map(frame, aspace, DRIVER_VA, 0, 1, MAP_WRITABLE) }.is_err()
        {
            error = DRIVER_MAP;
            break;
        }
        // SAFETY: the page at `DRIVER_VA` is mapped writable and 8-aligned, just
        // above.
        unsafe { core::ptr::write_volatile(DRIVER_VA as *mut u64, DRIVER_WORD) };
        let begun = crate::elapsed_us();
        // SAFETY: the page was mapped above.
        let unmapped = unsafe { mem_unmap(aspace, DRIVER_VA, 1) };
        slowest = slowest.max(crate::elapsed_us().saturating_sub(begun));
        if unmapped.is_err()
        {
            error = DRIVER_UNMAP;
            break;
        }
        unmaps = unmaps.saturating_add(1);
    }
    SLOWEST_UNMAP_US.store(slowest, Ordering::Release);
    UNMAPS.store(unmaps, Ordering::Release);
    DRIVER_ERR.store(error, Ordering::Release);
    DRIVER_DONE.store(true, Ordering::Release);
    thread_exit()
}
