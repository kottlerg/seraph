// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/fault_stop_redelivery.rs

//! Integration: a stop of a fault-blocked thread cancels its fault's delivery,
//! and the next start delivers the fault again under the binding current then
//! (core/kernel/docs/syscalls.md § `SYS_THREAD_STOP` (20); docs/fault-handling.md
//! § Delivery, Resume, and Kill). A stop and a start leave a demand-paged
//! thread's fault to its handler, never kill it.
//!
//! Four phases, each with its own faulter and its own unmapped page. Every
//! wait is bounded, so a start that kills the faulter fails the phase rather
//! than hanging the run.
//!
//!   1. **Stop, queued.** With the fault message queued on the handler
//!      endpoint unreceived (a wait set holding the endpoint confirms it), the
//!      controller stops and starts the faulter. The fault must arrive again;
//!      the controller maps the page and resumes, and the faulter's store must
//!      land.
//!   2. **Stop, received.** The controller receives the fault, stops the
//!      faulter, and maps the page, as a pager mid-service does. Its late
//!      reply must find no pending reply (`InvalidCapability`). After the
//!      start the fault must arrive again, for the same address, and a resume
//!      must let the store land.
//!   3. **Stop, kernel copy.** A `SYS_GETRANDOM` into the unmapped page faults
//!      to the handler; with that fault queued, a stop and a start must
//!      deliver it again, and a resume after the controller maps the page must
//!      restart the call, which then succeeds.
//!   4. **Stop, debugger takeover.** The controller receives the fault, stops
//!      the faulter, writes its instruction pointer to a recovery routine, and
//!      binds it to a second endpoint with another badge. After the start the
//!      fault must arrive on the second endpoint with that badge, and a resume
//!      there must run the recovery routine.

use core::sync::atomic::{AtomicU64, Ordering};

use ipc::IpcMessage;
use syscall::{
    cap_copy, cap_create_endpoint, cap_create_notification, cap_delete, mem_map, mem_unmap,
    notification_wait_timeout, thread_read_regs, thread_start, thread_stop, thread_write_regs,
    wait_set_add, wait_set_create, wait_set_remove, wait_set_wait_timeout,
};
use syscall_abi::{
    FAULT_KIND_VM, FAULT_LABEL, FAULT_REPLY_RESUME, MAP_WRITABLE, PAGE_SIZE, RIGHTS_NTF_NOTIFY,
    SyscallError,
};

use crate::{ChildStack, TestContext, TestResult, spawn};

/// First of the four unmapped pages, one a phase, that the faulters touch;
/// canonical in every paging mode (below the 2^38 Sv39 user half) and distinct
/// from other tests' VAs (crate docs § Scratch VAs).
const VA_BASE: u64 = 0x3E_C800_0000;

/// Phase count; each phase's faulter has its own stack and page.
const PHASES: usize = 4;

/// Badges bound with the first and the second endpoint.
const BADGE_FIRST: u64 = 0xC0FF_EE0A;
const BADGE_SECOND: u64 = 0xC0FF_EE0B;

/// Wait-set badge of the first endpoint while a queued phase watches it.
const WS_FIRST: u64 = 0xF2;

/// Value a store faulter writes and reads back.
const SENTINEL: u64 = 0x5709_5709_F00D_0001;

/// Bits a faulter reports: its store or copy completed; or it failed.
const DONE: u64 = 1 << 0;
const FAILED: u64 = 1 << 1;

/// Bytes the copy phase's `SYS_GETRANDOM` asks for.
const COPY_LEN: usize = 16;

/// Bound, in milliseconds, on each wait for a fault message, a queued fault,
/// or a faulter's report. Applied through [`crate::scaled_bound`], which
/// stretches it past [`crate::UNSCALED_CPUS`] CPUs.
const WAIT_MS: u64 = 1000;

/// Register-file buffer size; holds the arch `TrapFrame`
/// (`crate::arch::TRAP_FRAME_BYTES`) on every architecture, as the guard
/// below checks.
const BUF: usize = 512;
const _: () = assert!(BUF as u64 >= crate::arch::TRAP_FRAME_BYTES);

static mut FAULTER_STACKS: [ChildStack; PHASES] = [ChildStack::ZERO; PHASES];

/// The page the running phase's faulter touches, read by its entry.
static FAULT_VA: AtomicU64 = AtomicU64::new(0);

/// Child cap slot of the report notification, read by [`recovery_entry`]
/// after the controller redirects a faulter into it.
static RECOVERY_SIG: AtomicU64 = AtomicU64::new(0);

/// The caps, faulters and frames the test creates; each is released on every
/// path.
#[derive(Default)]
struct Parts
{
    first: Option<u64>,
    second: Option<u64>,
    sig: Option<u64>,
    ws: Option<u64>,
    faulters: [Option<spawn::SpawnedChild>; PHASES],
    frames: [Option<u64>; PHASES],
}

/// The objects the phases share.
struct Objects
{
    first: u64,
    second: u64,
    sig: u64,
    ws: u64,
}

pub fn run(ctx: &TestContext) -> TestResult
{
    let mut parts = Parts::default();
    let result = phases(ctx, &mut parts);
    // Deleting a thread tears the child down wherever it is, so the stacks
    // and pages are free for the next test even when a step failed.
    let mut ok = true;
    for child in parts.faulters.iter_mut().flatten()
    {
        ok &= child.delete_thread().is_ok();
        ok &= child.delete_cspace().is_ok();
    }
    for (index, frame) in parts.frames.iter().enumerate()
    {
        if let Some(mem) = *frame
        {
            // SAFETY: the page is a scratch VA (crate docs § Scratch VAs), so
            // the span holds no Rust object or IPC page of ktest; the faulter
            // that touched it is deleted.
            ok &= unsafe { mem_unmap(ctx.aspace_cap, page(index), 1) }.is_ok();
            // SAFETY: mem is from the pool and now unmapped.
            unsafe { crate::frame_pool::free(mem) };
        }
    }
    for cap in [parts.ws, parts.first, parts.second, parts.sig]
        .into_iter()
        .flatten()
    {
        ok &= cap_delete(cap).is_ok();
    }
    result?;
    if ok
    {
        Ok(())
    }
    else
    {
        Err("integration::fault_stop_redelivery: teardown failed")
    }
}

/// The page phase `index` touches.
fn page(index: usize) -> u64
{
    VA_BASE.wrapping_add((index as u64).wrapping_mul(PAGE_SIZE))
}

/// Create the shared objects and run the four phases.
fn phases(ctx: &TestContext, parts: &mut Parts) -> TestResult
{
    let objects = Objects {
        first: *parts.first.insert(
            cap_create_endpoint(ctx.memory_base)
                .map_err(|_| "integration::fault_stop_redelivery: create first endpoint failed")?,
        ),
        second: *parts
            .second
            .insert(cap_create_endpoint(ctx.memory_base).map_err(
                |_| "integration::fault_stop_redelivery: create second endpoint failed",
            )?),
        sig: *parts.sig.insert(
            cap_create_notification(ctx.memory_base)
                .map_err(|_| "integration::fault_stop_redelivery: create notification failed")?,
        ),
        ws: *parts.ws.insert(
            wait_set_create(ctx.memory_base, crate::WS_CAPACITY)
                .map_err(|_| "integration::fault_stop_redelivery: create wait set failed")?,
        ),
    };
    stop_queued(ctx, parts, &objects)?;
    stop_received(ctx, parts, &objects)?;
    stop_copy_queued(ctx, parts, &objects)?;
    stop_takeover(ctx, parts, &objects)
}

/// Phase 1: stop and start a faulter whose fault is queued unreceived.
fn stop_queued(ctx: &TestContext, parts: &mut Parts, objects: &Objects) -> TestResult
{
    let th = start_queued(ctx, parts, 0, objects, store_entry)?;
    stop_and_start(th)?;
    receive_fault(ctx, objects.first, BADGE_FIRST, page(0))?;
    back_page(ctx, parts, 0)?;
    reply_resume(ctx)?;
    expect_report(
        objects.sig,
        DONE,
        "queued fault's store did not land after the start",
    )
}

/// Phase 2: stop a faulter whose fault the controller holds, back the page,
/// and resume the fault delivered again after the start.
fn stop_received(ctx: &TestContext, parts: &mut Parts, objects: &Objects) -> TestResult
{
    let th = start_faulter(ctx, parts, 1, objects, store_entry)?;
    receive_fault(ctx, objects.first, BADGE_FIRST, page(1))?;
    thread_stop(th).map_err(|_| "integration::fault_stop_redelivery: stop (received) failed")?;
    back_page(ctx, parts, 1)?;
    expect_no_pending_reply(ctx)?;
    thread_start(th).map_err(|_| "integration::fault_stop_redelivery: start (received) failed")?;
    receive_fault(ctx, objects.first, BADGE_FIRST, page(1))?;
    reply_resume(ctx)?;
    expect_report(
        objects.sig,
        DONE,
        "received fault's store did not land after the start",
    )
}

/// Phase 3: stop and start a thread whose `SYS_GETRANDOM` copy fault is
/// queued unreceived; the resumed call must succeed.
fn stop_copy_queued(ctx: &TestContext, parts: &mut Parts, objects: &Objects) -> TestResult
{
    let th = start_queued(ctx, parts, 2, objects, copy_entry)?;
    stop_and_start(th)?;
    receive_fault(ctx, objects.first, BADGE_FIRST, page(2))?;
    back_page(ctx, parts, 2)?;
    reply_resume(ctx)?;
    expect_report(
        objects.sig,
        DONE,
        "copy fault's syscall did not succeed after the start",
    )
}

/// Phase 4: stop a faulter whose fault the controller holds, redirect it to
/// [`recovery_entry`], bind it to the second endpoint, and resume the fault
/// delivered there after the start.
fn stop_takeover(ctx: &TestContext, parts: &mut Parts, objects: &Objects) -> TestResult
{
    let th = start_faulter(ctx, parts, 3, objects, store_entry)?;
    receive_fault(ctx, objects.first, BADGE_FIRST, page(3))?;
    thread_stop(th).map_err(|_| "integration::fault_stop_redelivery: stop (takeover) failed")?;
    let mut reg_buf = [0u8; BUF];
    thread_read_regs(th, &mut reg_buf[..BUF])
        .map_err(|_| "integration::fault_stop_redelivery: thread_read_regs failed")?;
    spawn::redirect_to_entry(&mut reg_buf[..], recovery_entry as *const () as u64)?;
    // SAFETY: the frame was read from this faulter, so its stack pointer lies
    // on the faulter's own `ChildStack`; `redirect_to_entry` pointed it at
    // `recovery_entry`, an `extern "C"` entry that never returns and needs
    // nothing of the abandoned frame, with the stack pointer moved down to the
    // entry ABI's alignment on that same stack.
    unsafe { thread_write_regs(th, &reg_buf[..BUF]) }
        .map_err(|_| "integration::fault_stop_redelivery: thread_write_regs failed")?;
    crate::bind_fault_handler(th, objects.second, BADGE_SECOND)
        .map_err(|_| "integration::fault_stop_redelivery: bind to the second endpoint failed")?;
    thread_start(th).map_err(|_| "integration::fault_stop_redelivery: start (takeover) failed")?;
    receive_fault(ctx, objects.second, BADGE_SECOND, page(3))?;
    reply_resume(ctx)?;
    expect_report(
        objects.sig,
        DONE,
        "taken-over faulter never ran its recovery routine",
    )
}

/// Spawn phase `index`'s faulter with a copy of the report notification,
/// bind it to the first endpoint with [`BADGE_FIRST`], and start it at
/// `entry`, whose argument is that copy, to touch `page(index)`. Returns its
/// Thread cap.
fn start_faulter(
    ctx: &TestContext,
    parts: &mut Parts,
    index: usize,
    objects: &Objects,
    entry: extern "C" fn(u64) -> !,
) -> Result<u64, &'static str>
{
    let child = parts
        .faulters
        .get_mut(index)
        .ok_or("integration::fault_stop_redelivery: faulter index out of range")?
        .insert(
            spawn::new_child(ctx)
                .map_err(|_| "integration::fault_stop_redelivery: spawn faulter failed")?,
        );
    let child_sig = cap_copy(objects.sig, child.cs, RIGHTS_NTF_NOTIFY)
        .map_err(|_| "integration::fault_stop_redelivery: cap_copy notification failed")?;
    RECOVERY_SIG.store(child_sig, Ordering::Release);
    FAULT_VA.store(page(index), Ordering::Release);
    crate::bind_fault_handler(child.th, objects.first, BADGE_FIRST)
        .map_err(|_| "integration::fault_stop_redelivery: bind failed")?;
    // SAFETY: `FAULTER_STACKS` is a static array of stacks, reached only through `addr_of!`.
    let stack = unsafe { ChildStack::top_at(core::ptr::addr_of!(FAULTER_STACKS), index) }?;
    // SAFETY: the stack is `FAULTER_STACKS[index]`, this test's own
    // `ChildStack`, on which no other live thread runs (`ChildStack`'s rule).
    unsafe { spawn::configure_and_start(child, entry, stack, child_sig) }
        .map_err(|_| "integration::fault_stop_redelivery: start faulter failed")?;
    Ok(child.th)
}

/// [`start_faulter`], then wait until the faulter's fault message is queued
/// on the first endpoint, unreceived: the wait set holding that endpoint
/// reports it ready only with a sender queued, and nothing else sends there.
fn start_queued(
    ctx: &TestContext,
    parts: &mut Parts,
    index: usize,
    objects: &Objects,
    entry: extern "C" fn(u64) -> !,
) -> Result<u64, &'static str>
{
    wait_set_add(objects.ws, objects.first, WS_FIRST)
        .map_err(|_| "integration::fault_stop_redelivery: wait_set_add failed")?;
    let started = start_faulter(ctx, parts, index, objects, entry);
    let ready = started.and_then(|_| {
        wait_set_wait_timeout(objects.ws, crate::scaled_bound(WAIT_MS))
            .map_err(|_| "integration::fault_stop_redelivery: the fault never queued")
    });
    let removed = wait_set_remove(objects.ws, objects.first)
        .map_err(|_| "integration::fault_stop_redelivery: wait_set_remove failed");
    if ready? != WS_FIRST
    {
        return Err("integration::fault_stop_redelivery: wait set reported an unknown source");
    }
    removed?;
    started
}

/// Stop the fault-blocked `th`, then start it.
fn stop_and_start(th: u64) -> TestResult
{
    thread_stop(th).map_err(|_| "integration::fault_stop_redelivery: stop (queued) failed")?;
    thread_start(th).map_err(|_| "integration::fault_stop_redelivery: start (queued) failed")
}

/// Receive a fault on `ep` within the bound and check that it is a store or
/// copy fault at `va`, delivered with `badge`.
fn receive_fault(ctx: &TestContext, ep: u64, badge: u64, va: u64) -> TestResult
{
    // SAFETY: ctx.ipc_buf is the registered per-thread IPC buffer.
    let msg = unsafe { ipc::ipc_recv_timeout(ep, ctx.ipc_buf, crate::scaled_bound(WAIT_MS)) }
        .map_err(|_| "integration::fault_stop_redelivery: no fault message arrived")?;
    if msg.label != FAULT_LABEL
        || msg.badge != badge
        || msg.word(0) != FAULT_KIND_VM
        || msg.word(1) != va
    {
        return Err("integration::fault_stop_redelivery: unexpected fault message");
    }
    Ok(())
}

/// Map a pool frame at `page(index)`, writable, recording it for teardown.
fn back_page(ctx: &TestContext, parts: &mut Parts, index: usize) -> TestResult
{
    let mem = crate::frame_pool::alloc()
        .ok_or("integration::fault_stop_redelivery: frame_pool::alloc returned None")?;
    let slot = parts
        .frames
        .get_mut(index)
        .ok_or("integration::fault_stop_redelivery: frame index out of range")?;
    *slot = Some(mem);
    // SAFETY: the page is a scratch VA (crate docs § Scratch VAs), so the span
    // holds no Rust object or IPC page of ktest.
    unsafe { mem_map(mem, ctx.aspace_cap, page(index), 0, 1, MAP_WRITABLE) }
        .map_err(|_| "integration::fault_stop_redelivery: mem_map failed")
}

/// Reply RESUME to the fault the controller holds.
fn reply_resume(ctx: &TestContext) -> TestResult
{
    // SAFETY: ctx.ipc_buf is the registered per-thread IPC buffer.
    unsafe { ipc::ipc_reply(&IpcMessage::new(FAULT_REPLY_RESUME), ctx.ipc_buf) }
        .map_err(|_| "integration::fault_stop_redelivery: reply (RESUME) failed")
}

/// Check that a reply now finds no pending reply: the stop claimed the fault
/// the controller received.
fn expect_no_pending_reply(ctx: &TestContext) -> TestResult
{
    // SAFETY: ctx.ipc_buf is the registered per-thread IPC buffer.
    let late = unsafe { ipc::ipc_reply(&IpcMessage::new(FAULT_REPLY_RESUME), ctx.ipc_buf) };
    if late != Err(SyscallError::InvalidCapability as i64)
    {
        return Err("integration::fault_stop_redelivery: late reply found a pending fault");
    }
    Ok(())
}

/// Wait within the bound for a faulter's report on `sig` and check it is
/// `want`; `failure` names the phase's failure.
fn expect_report(sig: u64, want: u64, failure: &'static str) -> TestResult
{
    match notification_wait_timeout(sig, crate::scaled_bound(WAIT_MS))
    {
        Ok(bits) if bits == want => Ok(()),
        _ => Err(failure),
    }
}

/// Store faulter entry: store to its page, read the value back, and report.
/// The store faults; the phase backs the page, or redirects the thread into
/// [`recovery_entry`]. The loop only satisfies `-> !`.
extern "C" fn store_entry(sig_slot: u64) -> !
{
    let p = FAULT_VA.load(Ordering::Acquire) as *mut u64;
    // SAFETY: the page is a scratch VA no Rust object occupies, unmapped on
    // first touch; the controller backs it and resumes, so the store completes
    // on re-execution, or redirects the thread before it does.
    unsafe {
        p.write_volatile(SENTINEL);
    }
    // SAFETY: same page, now mapped; read back to confirm the store landed.
    let bits = if unsafe { p.read_volatile() } == SENTINEL
    {
        DONE
    }
    else
    {
        FAILED
    };
    syscall::notification_send(sig_slot, bits).ok();
    loop
    {
        core::hint::spin_loop();
    }
}

/// Copy faulter entry: hand its page to `SYS_GETRANDOM`, whose copy faults to
/// the handler, and report whether the call succeeded.
extern "C" fn copy_entry(sig_slot: u64) -> !
{
    let va = FAULT_VA.load(Ordering::Acquire);
    // SAFETY: the span lies on a scratch page, which no Rust object occupies;
    // the kernel writes it only once the controller backs it, or refuses.
    let r = unsafe { syscall::getrandom_raw(va as *mut u8, COPY_LEN) };
    let bits = if r.is_ok() { DONE } else { FAILED };
    syscall::notification_send(sig_slot, bits).ok();
    loop
    {
        core::hint::spin_loop();
    }
}

/// Recovery routine a stopped faulter is redirected into: report through the
/// published notification cap.
extern "C" fn recovery_entry(_arg: u64) -> !
{
    syscall::notification_send(RECOVERY_SIG.load(Ordering::Acquire), DONE).ok();
    loop
    {
        core::hint::spin_loop();
    }
}
