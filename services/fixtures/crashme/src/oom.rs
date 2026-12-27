// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fixtures/crashme/src/oom.rs

//! The modes for the crash service's hold of a fault memmgr declined for want
//! of memory (services/crashd/docs/operation.md § Hold). The tester runs
//! `oom-fill` beside one or more of `oom-touch`, `oom-crowd`, `oom-handle` and
//! `oom-copy`, and `oom-forge` alone.
//!
//! `crashme oom-fill <ms>` commits what memmgr can still promise a process
//! outside the system reserve until its pressure level reads `CRITICAL`,
//! prints `full`, keeps it there for `<ms>` milliseconds, taking back what
//! other processes free meanwhile, and exits, which gives it all back.
//! `crashme oom-touch <pages>` registers a demand region of `<pages>` pages
//! before that, and on its second line of stdin writes each page in turn:
//! memmgr declines the first write past the free pages above its growth floor,
//! the crash service holds it, and the write either completes once the filler
//! exits, the process printing how long its longest write took, or the hold
//! times out and the process dies of the fault. `crashme oom-crowd <threads>
//! <pages>` does so on `<threads>` threads at once, each in a part of the
//! region of its own. `crashme oom-handle <pages>` binds its main thread's
//! exception class to a handler of its own first, which receives the fault when
//! the hold times out, and `crashme oom-copy <pages>` has the kernel write the
//! pages, whose call fails then: both print what they got, keep their pages
//! until a third line of stdin, and exit 0.
//! None allocates while the level is `CRITICAL`. The fill is `mem_fill`'s, shared
//! with the `memhog` fixture.
//!
//! `crashme oom-forge <code>` needs no filler: it handles its own page faults
//! and forwards one memmgr never saw with memmgr's decline code `<code>`, which
//! the crash service must report and not hold.
//!
//! `crashme oom-hold <pages>` touches `<pages>` pages of heap, prints
//! `holding <pages>` and waits to be destroyed: a program of an operator
//! session that svctest's `oom_policy` and `sessiond_operator` phases start
//! through the session's leader, the `leader` fixture, for oomd to stop as a
//! job (docs/session-supervision.md).

use std::io::{BufRead, Write};
use std::os::seraph::thread::BuilderExt;
use std::process::exit;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use mem_fill::Fill;
use syscall_abi::{
    FAULT_CLASS_EXCEPTION, FAULT_CLASS_VM, FAULT_FORWARD_REASON_WORD, FAULT_KIND_VM, FAULT_LABEL,
    FAULT_REPLY_FORWARD, SyscallError,
};

/// Exit code: a `QUERY_POOL_STATUS` call to memmgr failed or was refused.
const FILL_STATUS_FAILED: i32 = 2;
/// Exit code: the level did not read `CRITICAL`, with nothing left to
/// commit, for `mem_fill::SETTLE_MS` within `mem_fill::TIMEOUT_MS`.
const FILL_NOT_CRITICAL: i32 = 3;
/// Exit code: the ballast's allocation failed.
const FILL_BALLAST_FAILED: i32 = 4;
/// Exit code: the mode's argument is not a number of milliseconds.
const FILL_USAGE: i32 = 5;
/// Exit code: a mode that faults could not make its region, its threads or its
/// endpoint, or read its stdin.
const TOUCH_SETUP_FAILED: i32 = 6;
/// Exit code: `oom-hold`'s argument is not a number of pages.
const HOLD_USAGE: i32 = 7;
/// Exit code: an argument of a mode that faults is not a non-zero number.
const TOUCH_USAGE: i32 = 8;
/// Exit code: no access of a mode that ends at its first declined one was
/// declined.
const TOUCH_NOT_DECLINED: i32 = 9;
/// Exit code: `oom-handle`'s handler received another message than the page
/// fault of a page of its region.
const HANDLE_WRONG_FAULT: i32 = 10;
/// Exit code: `oom-copy`'s copy failed with an error other than
/// `InvalidAddress`.
const COPY_WRONG_ERROR: i32 = 11;

/// The page size `oom-hold` touches its heap at, and `oom-touch` writes its
/// region at.
const PAGE_BYTES: usize = 4096;

/// Bytes of stack each mode touches before the window, below its frame.
const STACK_TOUCH_BYTES: usize = 16 * 1024;

/// `crashme oom-fill <ms>`: fill memmgr's pool down to its growth floor, print
/// `full`, hold it there for `<ms>`, and exit 0.
pub fn fill(arg: Option<&str>) -> !
{
    let Some(full_for) = arg
        .and_then(|ms| ms.parse().ok())
        .map(Duration::from_millis)
    else
    {
        println!("usage: crashme oom-fill <ms>");
        exit(FILL_USAGE);
    };
    let Some(mut fill) = Fill::new()
    else
    {
        exit(FILL_BALLAST_FAILED);
    };
    std::os::seraph::thread::touch_stack::<STACK_TOUCH_BYTES>();
    say("filling");
    match fill.to_critical()
    {
        Ok(()) =>
        {}
        Err(mem_fill::Failed::Status) => exit(FILL_STATUS_FAILED),
        Err(mem_fill::Failed::NotCritical) => exit(FILL_NOT_CRITICAL),
    }
    say("full");
    let until = Instant::now();
    while until.elapsed() < full_for
    {
        fill.top_up();
        std::thread::sleep(Duration::from_millis(mem_fill::TICK_MS));
    }
    // The exit gives memmgr back every commitment and grant.
    exit(0);
}

/// A demand region of a mode, whose pages it reaches for the first time while
/// the level is `CRITICAL`. The runtime places it in an arena of a random base,
/// so an address of the region in a line of the crash service's names this
/// process.
#[derive(Clone, Copy)]
struct Region
{
    base: usize,
    pages: usize,
}

impl Region
{
    /// Register `pages` pages.
    fn new(pages: usize) -> Self
    {
        let base = u64::try_from(pages)
            .ok()
            .and_then(|count| std::os::seraph::register_demand_paged(count).ok())
            .and_then(|region| usize::try_from(region.va_start()).ok());
        let Some(base) = base
        else
        {
            exit(TOUCH_SETUP_FAILED);
        };
        Self { base, pages }
    }

    /// The addresses of the region's pages, in order.
    fn addresses(self) -> impl Iterator<Item = usize>
    {
        (self.base..).step_by(PAGE_BYTES).take(self.pages)
    }

    /// The `part`th of `parts` equal parts.
    fn part(self, part: usize, parts: usize) -> Self
    {
        let pages = self.pages.checked_div(parts).unwrap_or(0);
        let skipped = part.saturating_mul(pages).saturating_mul(PAGE_BYTES);
        Self {
            base: self.base.saturating_add(skipped),
            pages,
        }
    }

    /// Read a first line of stdin, which makes stdin's buffer, print `ready`
    /// with the region's first address, which makes stdout's, and wait for the
    /// second line, which the tester sends once the level is `CRITICAL`.
    fn await_go(self)
    {
        let stdin = std::io::stdin();
        let mut line = String::with_capacity(64);
        if stdin.lock().read_line(&mut line).is_err()
        {
            exit(TOUCH_SETUP_FAILED);
        }
        std::os::seraph::thread::touch_stack::<STACK_TOUCH_BYTES>();
        say(&format!("ready region={:#x}", self.base));
        line.clear();
        if stdin.lock().read_line(&mut line).is_err()
        {
            exit(TOUCH_SETUP_FAILED);
        }
    }

    /// Write each page in turn; the milliseconds the longest write took.
    fn write(self) -> u64
    {
        let mut longest = 0;
        for addr in self.addresses()
        {
            let start = now_ms();
            // SAFETY: `addr` is the start of a page of this process's demand
            // region, which only the calling thread uses; the write is volatile
            // so that it is made, and faults, here.
            unsafe { std::ptr::write_volatile(addr as *mut u8, 1) };
            longest = longest.max(now_ms().saturating_sub(start));
        }
        longest
    }
}

/// Keep the pages a mode reached until the tester sends a third line, or is
/// gone: an exit frees them, which would end the hold of another fixture. Reads
/// into the buffer stdin has, allocating nothing.
fn await_end()
{
    let _ = std::io::stdin().lock().fill_buf();
}

/// The kernel's time in milliseconds.
fn now_ms() -> u64
{
    syscall::system_info(syscall_abi::SystemInfoType::ElapsedUs as u64)
        .map_or(0, |us| us.checked_div(1000).unwrap_or(0))
}

/// The number `arg` names, not 0; the process exits with a usage line when it
/// names none.
fn count(arg: Option<&str>, usage: &str) -> usize
{
    arg.and_then(|n| n.parse::<usize>().ok())
        .filter(|&n| n != 0)
        .unwrap_or_else(|| {
            println!("usage: crashme {usage}");
            exit(TOUCH_USAGE)
        })
}

/// `crashme oom-touch <pages>`: register a demand region of `<pages>` pages,
/// read a first line of stdin and print `ready region=<address>`, then, on the
/// second line, write each page of the region in turn and print how long the
/// longest write took.
///
/// The writes after the first spend whatever free pages lie above the growth
/// floor when the window opens (a stop's frees, until the filler's next
/// top-up takes them back), so a region larger than those makes the write
/// that memmgr declines, and the crash service holds, certain.
pub fn touch(arg: Option<&str>) -> !
{
    let region = Region::new(count(arg, "oom-touch <pages>"));
    region.await_go();
    let held = region.write();
    println!("touched held_ms={held}");
    exit(0);
}

/// Threads of `oom-crowd` that run, then those whose writes completed.
static CROWD_READY: AtomicUsize = AtomicUsize::new(0);
static CROWD_DONE: AtomicUsize = AtomicUsize::new(0);
/// Set to let `oom-crowd`'s threads write.
static CROWD_GO: AtomicBool = AtomicBool::new(false);
/// How often `oom-crowd`'s threads read each other's state: a sleep allocates
/// nothing, as a first wait on a lock may.
const CROWD_TICK_MS: u64 = 5;

/// `crashme oom-crowd <threads> <pages>`: as `oom-touch`, with `<threads>`
/// threads that each write their own part of the region at once, so the crash
/// service holds a fault of each.
pub fn crowd(threads: Option<&str>, pages: Option<&str>) -> !
{
    const USAGE: &str = "oom-crowd <threads> <pages>";
    let threads = count(threads, USAGE);
    let region = Region::new(count(pages, USAGE));
    for part in (0..threads).map(|part| region.part(part, threads))
    {
        let spawned: std::io::Result<std::thread::JoinHandle<()>> =
            std::thread::Builder::new()
                .spawn_backed::<STACK_TOUCH_BYTES, _, _>(move || crowd_member(&part));
        if spawned.is_err()
        {
            exit(TOUCH_SETUP_FAILED);
        }
    }
    await_count(&CROWD_READY, threads);
    region.await_go();
    CROWD_GO.store(true, Ordering::Release);
    await_count(&CROWD_DONE, threads);
    println!("crowd done");
    exit(0);
}

/// A thread of `oom-crowd`: writes `part` once the crowd is let go, then stays,
/// since a thread's exit frees memory, which the window must not see.
fn crowd_member(part: &Region) -> !
{
    CROWD_READY.fetch_add(1, Ordering::AcqRel);
    while !CROWD_GO.load(Ordering::Acquire)
    {
        let _ = syscall::thread_sleep(CROWD_TICK_MS);
    }
    let _ = part.write();
    CROWD_DONE.fetch_add(1, Ordering::AcqRel);
    loop
    {
        let _ = syscall::thread_sleep(60_000);
    }
}

/// Wait until `count` reads `threads`.
fn await_count(count: &AtomicUsize, threads: usize)
{
    while count.load(Ordering::Acquire) < threads
    {
        let _ = syscall::thread_sleep(CROWD_TICK_MS);
    }
}

/// When `oom-handle`'s main thread began the write it is at ([`now_ms`]).
static WRITE_AT: AtomicU64 = AtomicU64::new(0);

/// `crashme oom-handle <pages>`: as `oom-touch`, with the main thread's
/// exception class bound to an endpoint of the process's own, as a debugger's
/// or a runtime's is. Its handler thread prints the reason the pager's decline
/// carries and how long the write took, and exits 0 on the third line of stdin.
pub fn handle(arg: Option<&str>) -> !
{
    let region = Region::new(count(arg, "oom-handle <pages>"));
    let bound = std::os::seraph::create_endpoint().is_some_and(|endpoint| {
        std::thread::Builder::new()
            .spawn_backed::<STACK_TOUCH_BYTES, _, _>(move || take_declined(region, endpoint))
            .is_ok()
            && bind_own(endpoint, FAULT_CLASS_EXCEPTION)
    });
    if !bound
    {
        exit(TOUCH_SETUP_FAILED);
    }
    region.await_go();
    for addr in region.addresses()
    {
        WRITE_AT.store(now_ms(), Ordering::Release);
        // SAFETY: as in [`Region::write`].
        unsafe { std::ptr::write_volatile(addr as *mut u8, 1) };
    }
    println!("every write was backed");
    exit(TOUCH_NOT_DECLINED);
}

/// Bind the classes `mask` of the calling thread's faults to `endpoint`:
/// whether the kernel took it.
fn bind_own(endpoint: u64, mask: u64) -> bool
{
    syscall::thread_set_fault_handler(
        std::os::seraph::thread::current_thread_cap(),
        endpoint,
        mask,
    )
    .is_ok()
}

/// `oom-handle`'s handler thread: receive the one fault of the main thread's
/// that memmgr declined and end the process, with 0 when it is a page fault in
/// `region` that carries a reason.
fn take_declined(region: Region, endpoint: u64) -> !
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is this thread's registered IPC buffer page.
    let Ok(fault) = (unsafe { ipc::ipc_recv(endpoint, ipc_buf) })
    else
    {
        exit(TOUCH_SETUP_FAILED);
    };
    let held = now_ms().saturating_sub(WRITE_AT.load(Ordering::Acquire));
    let bytes = region.pages.saturating_mul(PAGE_BYTES);
    let in_region = usize::try_from(fault.word(1))
        .is_ok_and(|addr| (region.base..region.base.saturating_add(bytes)).contains(&addr));
    let reason = fault.word(FAULT_FORWARD_REASON_WORD) & 0xFFFF_FFFF;
    println!("handled reason={reason} held_ms={held}");
    await_end();
    exit(
        if fault.label == FAULT_LABEL && fault.word(0) == FAULT_KIND_VM && in_region
        {
            0
        }
        else
        {
            HANDLE_WRONG_FAULT
        },
    );
}

/// `crashme oom-copy <pages>`: as `oom-touch`, with the kernel writing each
/// page (`SYS_GETRANDOM`) until it refuses one, whose error it prints with how
/// long the call took; on the third line of stdin it exits, with 0 when the
/// error is `InvalidAddress`.
pub fn copy(arg: Option<&str>) -> !
{
    let region = Region::new(count(arg, "oom-copy <pages>"));
    region.await_go();
    for addr in region.addresses()
    {
        let start = now_ms();
        // SAFETY: `addr` is the start of a page of this process's demand region,
        // which no reference covers.
        let Err(err) = (unsafe { syscall::getrandom_raw(addr as *mut u8, 1) })
        else
        {
            continue;
        };
        let held = now_ms().saturating_sub(start);
        println!("copy refused err={err} held_ms={held}");
        await_end();
        exit(
            if err == SyscallError::InvalidAddress as i64
            {
                0
            }
            else
            {
                COPY_WRONG_ERROR
            },
        );
    }
    println!("every copy was backed");
    exit(TOUCH_NOT_DECLINED);
}

/// `crashme oom-forge <code>`: bind the main thread's page-fault class to a
/// handler of the process's own that forwards each fault with `<code>`, one of
/// memmgr's decline codes for want of memory, print `ready region=<address>`,
/// and write that address, which nothing backs. The kernel gives the crash
/// service a fault that carries memmgr's code though memmgr never saw it.
pub fn forge(arg: Option<&str>) -> !
{
    let code = u64::try_from(count(arg, "oom-forge <code>")).unwrap_or(u64::MAX);
    let page = std::os::seraph::reserve_pages(1)
        .ok()
        .and_then(|range| usize::try_from(range.va_start()).ok());
    let endpoint = std::os::seraph::create_endpoint();
    let Some((page, endpoint)) = page.zip(endpoint)
    else
    {
        exit(TOUCH_SETUP_FAILED);
    };
    if std::thread::Builder::new()
        .spawn_backed::<STACK_TOUCH_BYTES, _, _>(move || forward_with(endpoint, code))
        .is_err()
    {
        exit(TOUCH_SETUP_FAILED);
    }
    // Its report is what the tester reads; a core of it would only fill the
    // crash directory.
    if !crate::declare_no_core()
    {
        exit(TOUCH_SETUP_FAILED);
    }
    std::os::seraph::thread::touch_stack::<STACK_TOUCH_BYTES>();
    say(&format!("ready region={page:#x}"));
    if !bind_own(endpoint, FAULT_CLASS_VM)
    {
        exit(TOUCH_SETUP_FAILED);
    }
    // SAFETY: the page is reserved for this process and nothing maps it, so no
    // reference covers it; the write is volatile so that it faults here, and
    // the thread does not run past it.
    unsafe { std::ptr::write_volatile(page as *mut u8, 1) };
    // The crash service resumed the write until something backed it.
    exit(TOUCH_NOT_DECLINED);
}

/// `oom-forge`'s handler thread: forward every fault on `endpoint` with `code`.
fn forward_with(endpoint: u64, code: u64) -> !
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let forward = ipc::IpcMessage::builder(FAULT_REPLY_FORWARD)
        .word(0, code)
        .build();
    loop
    {
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        if unsafe { ipc::ipc_recv(endpoint, ipc_buf) }.is_err()
        {
            exit(TOUCH_SETUP_FAILED);
        }
        // SAFETY: as above.
        let _ = unsafe { ipc::ipc_reply(&forward, ipc_buf) };
    }
}

/// `crashme oom-hold <pages>`: touch `<pages>` pages of heap, print
/// `holding <pages>`, and wait to be destroyed.
pub fn hold(arg: Option<&str>) -> !
{
    let Some(pages) = arg.and_then(|p| p.parse::<usize>().ok())
    else
    {
        println!("usage: crashme oom-hold <pages>");
        exit(HOLD_USAGE);
    };
    let mut held = vec![0u8; pages.saturating_mul(PAGE_BYTES)];
    for page in held.chunks_mut(PAGE_BYTES)
    {
        if let Some(byte) = page.first_mut()
        {
            *byte = 1;
        }
    }
    std::hint::black_box(&mut held);
    say(&format!("holding {pages}"));
    loop
    {
        let _ = syscall::thread_sleep(60_000);
    }
}

/// Print `line` and flush it, so the tester reads it at once.
fn say(line: &str)
{
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}
