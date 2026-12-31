// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/thread_upcall.rs

//! Integration: asynchronous upcalls (docs/fault-handling.md § Asynchronous
//! Upcalls), posted with `SYS_THREAD_POST_UPCALL` and delivered through the
//! upcall class's binding.
//!
//!   1. **No handler.** A post to a thread not yet started, or to one with no
//!      upcall handler bound, is refused with `InvalidState`.
//!   2. **Syscall delivery.** A thread that yields in a loop takes the upcall
//!      at a syscall's return: the handler receives `FAULT_KIND_UPCALL` with
//!      the binding's badge, the poster's cookie, the syscall point, and the
//!      instruction pointer of the yield's syscall instruction (on riscv64
//!      the `ecall` itself, not yet stepped past), which
//!      `SYS_THREAD_READ_REGS` of the held thread reads too, and its reply
//!      resumes the thread, which yields on.
//!   3. **Nesting.** A post during a delivery is accepted and delivered after
//!      the reply, at the same syscall return; a second one meanwhile is
//!      `QueueFull`.
//!   4. **Pending.** A thread that makes no syscall keeps a syscall-point
//!      upcall pending, so a second post is refused with `QueueFull`;
//!      `CAP_INFO_THREAD_UPCALL` reads it pending alone.
//!   5. **Any-instruction delivery.** A thread spinning with no syscall takes
//!      an `UPCALL_ANY_INSTRUCTION` upcall at an interrupt's return; the
//!      handler redirects it into a recovery routine, which reports.
//!   6. **Cancel during block.** A thread blocked in a notification wait, and
//!      one in a sleep, has the wait return `Interrupted` and takes the upcall
//!      at that return.
//!   7. **Recursion.** An upcall posted while the thread's page fault is held
//!      waits for the fault: it is delivered after the fault's reply, at the
//!      thread's next syscall, and after its reply the thread takes a new post.
//!   8. **Calls.** An upcall never cuts a call: a call posted while queued on
//!      an endpoint, one posted while awaiting the reply to a message the
//!      controller received, and one entered with the upcall already pending
//!      each park, read in a call (`CAP_INFO_THREAD_UPCALL`), and return the
//!      controller's reply; the upcall is delivered at that return, before
//!      the thread runs on, and the reply is intact after it.
//!   9. **Refused park.** A thread that a post reaches while it spins with no
//!      syscall has its next blocking syscall, a notification wait, end at once:
//!      the wait returns `Interrupted` at once, and the upcall is delivered at
//!      its return.
//!  10. **Rights.** A Thread cap without `UPCALL` is refused
//!      (`InsufficientRights`), an `UPCALL`-only cap posts at the syscall point
//!      but not with `UPCALL_ANY_INSTRUCTION`, and an undefined flag bit is
//!      refused (`InvalidArgument`).
//!  11. **First entry.** A post to a started thread that has not run yet is
//!      delivered at its first entry to user mode, before its first
//!      instruction.

use core::sync::atomic::{AtomicU64, Ordering};

use ipc::IpcMessage;
use syscall::{
    cap_copy, cap_create_endpoint, cap_create_notification, cap_delete, cap_derive,
    notification_send, notification_wait, notification_wait_timeout, thread_post_upcall,
    thread_read_regs, thread_set_affinity, thread_sleep, thread_write_regs, thread_yield,
};
use syscall_abi::{
    CAP_INFO_THREAD_UPCALL, FAULT_CLASS_UPCALL, FAULT_CLASS_VM, FAULT_KIND_UPCALL, FAULT_KIND_VM,
    FAULT_LABEL, FAULT_REPLY_RESUME, RIGHTS_EP_SEND, RIGHTS_NTF_NOTIFY, RIGHTS_NTF_WAIT,
    RIGHTS_THREAD_CONTROL, RIGHTS_THREAD_OBSERVE, RIGHTS_THREAD_UPCALL, SyscallError,
    SystemInfoType, THREAD_UPCALL_IN_CALL, THREAD_UPCALL_PENDING, UPCALL_ANY_INSTRUCTION,
    UPCALL_POINT_INTERRUPT, UPCALL_POINT_SYSCALL,
};

use crate::{ChildStack, TestContext, TestResult, spawn};

/// Unmapped user VA the recursion child stores to; canonical in every paging
/// mode (below the 2^38 Sv39 user half). Distinct from other tests.
const RESERVED_VA: u64 = 0x3E_E000_0000;

/// Badges bound with the upcall and the VM endpoint.
const BADGE_UP: u64 = 0x0B5E_CA11;
const BADGE_VM: u64 = 0x0B5E_CA12;

/// Bound on a wait for a child's progress, in 1 ms polls. Applied through
/// [`crate::scaled_polls`], which stretches it past [`crate::UNSCALED_CPUS`]
/// CPUs, where a child's CPU waits for a host core.
const PROGRESS_POLLS: u32 = 2000;

/// Bound, in milliseconds, on the wait for the recovery routine's report.
/// Applied through [`crate::scaled_bound`].
const REPORT_MS: u64 = 1000;

/// The sleeping child's sleep, in milliseconds: far past the test's run, so
/// only the upcall's cancel ends it.
const LONG_SLEEP_MS: u64 = 600_000;

/// Register-file buffer size; holds the arch `TrapFrame`.
const BUF: usize = 512;
const _: () = assert!(BUF as u64 >= crate::arch::TRAP_FRAME_BYTES);

/// Children: 0 yields (syscall delivery, nesting, rights), 1 spins with a
/// pending syscall-point upcall, 2 spins for the any-instruction delivery,
/// 3 waits on a notification, 4 sleeps, 5 faults (recursion), 6 is never
/// started, 7, 8 and 10 call (posted while queued, while awaiting a reply, and
/// before the call), 9 spins and then waits (refused park), and 11 is posted
/// before it runs (first entry).
const CHILDREN: usize = 12;

/// The child index of each calling child, by its arm of phase 8.
const CALLERS: [usize; 3] = [7, 8, 10];

static mut STACKS: [ChildStack; CHILDREN] = [ChildStack::ZERO; CHILDREN];

/// The IPC buffer pages of the calling children, by arm ([`CALLERS`]).
static mut CALL_PAGES: [crate::IpcPage; 3] = [
    crate::IpcPage::ZERO,
    crate::IpcPage::ZERO,
    crate::IpcPage::ZERO,
];

/// The reply word the controller answers arm `k` of phase 8 with, `k` in its
/// low bits.
const CALL_REPLY_WORD: u64 = 0x5150_0C00;

/// Child-side progress words, one per child that reports through memory.
static YIELDS: AtomicU64 = AtomicU64::new(0);
/// The instruction pointer the yielding child's yield reports
/// (`arch::yield_reporting_ip`), stored after each yield returns.
static YIELD_IP: AtomicU64 = AtomicU64::new(0);
static WAIT_STAGE: AtomicU64 = AtomicU64::new(0);
static WAIT_RESULT: AtomicU64 = AtomicU64::new(0);
static SLEEP_STAGE: AtomicU64 = AtomicU64::new(0);
static SLEEP_RESULT: AtomicU64 = AtomicU64::new(0);
static FAULT_YIELDS: AtomicU64 = AtomicU64::new(0);
static CALL_STAGE: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
static CALL_RESULT: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
static CALL_REPLY: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
static CALL_GO: AtomicU64 = AtomicU64::new(0);
static REFUSE_STAGE: AtomicU64 = AtomicU64::new(0);
static REFUSE_GO: AtomicU64 = AtomicU64::new(0);
static REFUSE_RESULT: AtomicU64 = AtomicU64::new(0);

/// Child cap slots of the endpoints the calling children call, and of the
/// notification the refused-park child waits on.
static CALL_EP: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];
static REFUSE_NEVER: AtomicU64 = AtomicU64::new(0);

/// Child cap slot of the report notification, read by [`recovery_entry`].
static RECOVERY_SIG: AtomicU64 = AtomicU64::new(0);

/// A blocking call's result as a progress word reads it.
const RESULT_OK: u64 = 1;
const RESULT_INTERRUPTED: u64 = 2;
const RESULT_OTHER: u64 = 3;

/// The caps and children the test creates; each is deleted on every path.
#[derive(Default)]
struct Parts
{
    ep_up: Option<u64>,
    ep_vm: Option<u64>,
    ep_queued: Option<u64>,
    ep_held: Option<u64>,
    ep_parked: Option<u64>,
    sig: Option<u64>,
    never: Option<u64>,
    children: [Option<spawn::SpawnedChild>; CHILDREN],
}

pub fn run(ctx: &TestContext) -> TestResult
{
    let mut parts = Parts::default();
    let result = phases(ctx, &mut parts);
    let mut ok = true;
    for child in parts.children.iter_mut().flatten()
    {
        ok &= child.delete_thread().is_ok();
        ok &= child.delete_cspace().is_ok();
    }
    for cap in [
        parts.ep_up,
        parts.ep_vm,
        parts.ep_queued,
        parts.ep_held,
        parts.ep_parked,
        parts.sig,
        parts.never,
    ]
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
        Err("integration::thread_upcall: teardown failed")
    }
}

fn phases(ctx: &TestContext, parts: &mut Parts) -> TestResult
{
    let fail = |_| "integration::thread_upcall: object creation failed";
    let ep_up = *parts
        .ep_up
        .insert(cap_create_endpoint(ctx.memory_base).map_err(fail)?);
    let ep_vm = *parts
        .ep_vm
        .insert(cap_create_endpoint(ctx.memory_base).map_err(fail)?);
    let sig = *parts
        .sig
        .insert(cap_create_notification(ctx.memory_base).map_err(fail)?);
    let never = *parts
        .never
        .insert(cap_create_notification(ctx.memory_base).map_err(fail)?);

    no_handler(ctx, parts, ep_up)?;
    let yielder = parts.children[0]
        .as_ref()
        .ok_or("integration::thread_upcall: no yielding child")?
        .th;
    syscall_delivery(ctx, yielder, ep_up)?;
    nesting(ctx, yielder, ep_up)?;
    pending(ctx, parts, ep_up)?;
    any_instruction(ctx, parts, ep_up, sig)?;
    cancel_during_block(ctx, parts, ep_up, never)?;
    recursion(ctx, parts, ep_up, ep_vm)?;
    let ep_queued = *parts
        .ep_queued
        .insert(cap_create_endpoint(ctx.memory_base).map_err(fail)?);
    let ep_held = *parts
        .ep_held
        .insert(cap_create_endpoint(ctx.memory_base).map_err(fail)?);
    let ep_parked = *parts
        .ep_parked
        .insert(cap_create_endpoint(ctx.memory_base).map_err(fail)?);
    ipc_arms(ctx, parts, ep_up, [ep_queued, ep_held, ep_parked])?;
    refused_park(ctx, parts, ep_up, never)?;
    rights(ctx, yielder, ep_up)?;
    first_entry(ctx, parts, ep_up)
}

/// Phase 1: no handler bound, or a thread not yet started.
fn no_handler(ctx: &TestContext, parts: &mut Parts, ep_up: u64) -> TestResult
{
    let refused = Err(SyscallError::InvalidState as i64);
    let unstarted = spawn_child(ctx, parts, 6, 0)?;
    bind_upcall(unstarted, ep_up)?;
    if thread_post_upcall(unstarted, 1, 0) != refused
    {
        return Err("integration::thread_upcall: a post to an unstarted thread was accepted");
    }
    let th = spawn_child(ctx, parts, 0, 0)?;
    start_child(parts, 0, yield_entry, 0)?;
    wait_for(&YIELDS, 1)?;
    if thread_post_upcall(th, 1, 0) != refused
    {
        return Err("integration::thread_upcall: a post with no handler bound was accepted");
    }
    bind_upcall(th, ep_up)
}

/// Phase 2: delivery at a syscall's return, at the instruction pointer of
/// the syscall instruction, then resume.
fn syscall_delivery(ctx: &TestContext, th: u64, ep_up: u64) -> TestResult
{
    // A second count follows the first yield's return, and with it the
    // store of the one yield site's pointer.
    wait_for(&YIELDS, 2)?;
    let site = YIELD_IP.load(Ordering::Acquire);
    thread_post_upcall(th, 0x5150_0001, 0)
        .map_err(|_| "integration::thread_upcall: post (syscall point) failed")?;
    let ip = expect_upcall_ip(ctx, ep_up, 0x5150_0001, UPCALL_POINT_SYSCALL)?;
    if ip != site
    {
        crate::log_u64("integration::thread_upcall upcall ip=", ip);
        crate::log_u64("integration::thread_upcall yield site=", site);
        return Err(
            "integration::thread_upcall: a syscall-point upcall did not report the syscall \
             instruction's pointer",
        );
    }
    let mut regs = [0u8; BUF];
    thread_read_regs(th, 0, &mut regs)
        .map_err(|_| "integration::thread_upcall: thread_read_regs (held yielder) failed")?;
    if crate::spawn::reg_word(&regs, crate::arch::IP_OFFSET)? != site
    {
        return Err(
            "integration::thread_upcall: the registers of a thread held in a syscall-point \
             upcall did not name the syscall instruction",
        );
    }
    let before = YIELDS.load(Ordering::Acquire);
    reply_resume(ctx)?;
    wait_for(
        &YIELDS,
        before
            .checked_add(1)
            .ok_or("integration::thread_upcall: yield count overflows")?,
    )
}

/// Phase 3: a post during a delivery, and a second one.
fn nesting(ctx: &TestContext, th: u64, ep_up: u64) -> TestResult
{
    thread_post_upcall(th, 0x5150_0011, 0)
        .map_err(|_| "integration::thread_upcall: post (first) failed")?;
    expect_upcall(ctx, ep_up, 0x5150_0011, UPCALL_POINT_SYSCALL)?;
    thread_post_upcall(th, 0x5150_0012, 0)
        .map_err(|_| "integration::thread_upcall: a post during a delivery was refused")?;
    if thread_post_upcall(th, 0x5150_0013, 0) != Err(SyscallError::QueueFull as i64)
    {
        return Err("integration::thread_upcall: a second post during a delivery was accepted");
    }
    reply_resume(ctx)?;
    expect_upcall(ctx, ep_up, 0x5150_0012, UPCALL_POINT_SYSCALL)?;
    reply_resume(ctx)
}

/// Phase 4: a syscall-point upcall stays pending on a thread that makes no
/// syscall, and a second post is refused.
fn pending(ctx: &TestContext, parts: &mut Parts, ep_up: u64) -> TestResult
{
    let th = spawn_child(ctx, parts, 1, 0)?;
    bind_upcall(th, ep_up)?;
    start_child(parts, 1, spin_entry, 0)?;
    thread_post_upcall(th, 0x5150_0002, 0)
        .map_err(|_| "integration::thread_upcall: post (pending) failed")?;
    if thread_post_upcall(th, 0x5150_0003, 0) != Err(SyscallError::QueueFull as i64)
    {
        return Err("integration::thread_upcall: a second pending post was accepted");
    }
    expect_flags(
        th,
        THREAD_UPCALL_PENDING,
        "integration::thread_upcall: a spinning thread did not read its upcall pending",
    )
}

/// Phase 5: delivery at an interrupt's return to a thread that spins, and a
/// redirect into the recovery routine.
fn any_instruction(ctx: &TestContext, parts: &mut Parts, ep_up: u64, sig: u64) -> TestResult
{
    let th = spawn_child(ctx, parts, 2, 0)?;
    bind_upcall(th, ep_up)?;
    let child_sig = cap_copy(sig, child_cs(parts, 2)?, RIGHTS_NTF_NOTIFY)
        .map_err(|_| "integration::thread_upcall: cap_copy notification failed")?;
    RECOVERY_SIG.store(child_sig, Ordering::Release);
    start_child(parts, 2, spin_entry, 0)?;
    thread_post_upcall(th, 0x5150_0004, UPCALL_ANY_INSTRUCTION)
        .map_err(|_| "integration::thread_upcall: post (any instruction) failed")?;
    expect_upcall(ctx, ep_up, 0x5150_0004, UPCALL_POINT_INTERRUPT)?;
    let mut regs = [0u8; BUF];
    thread_read_regs(th, 0, &mut regs)
        .map_err(|_| "integration::thread_upcall: thread_read_regs failed")?;
    spawn::redirect_to_entry(&mut regs[..], recovery_entry as *const () as u64)?;
    // SAFETY: the frame was read from this child, so its stack pointer lies on
    // the child's own `ChildStack`; `redirect_to_entry` pointed it at
    // `recovery_entry`, an `extern "C"` entry that never returns, with the
    // stack pointer moved down to the entry ABI's alignment on that stack.
    unsafe { thread_write_regs(th, &regs[..BUF]) }
        .map_err(|_| "integration::thread_upcall: thread_write_regs failed")?;
    reply_resume(ctx)?;
    let bits = notification_wait_timeout(sig, crate::scaled_bound(REPORT_MS))
        .map_err(|_| "integration::thread_upcall: recovery wait failed")?;
    if bits == 0
    {
        return Err("integration::thread_upcall: redirected child never recovered");
    }
    Ok(())
}

/// Phase 6: a notification wait and a sleep return `Interrupted`, and the
/// upcall is delivered at that return.
fn cancel_during_block(ctx: &TestContext, parts: &mut Parts, ep_up: u64, never: u64) -> TestResult
{
    let waiter = spawn_child(ctx, parts, 3, 0)?;
    bind_upcall(waiter, ep_up)?;
    let child_never = cap_copy(never, child_cs(parts, 3)?, RIGHTS_NTF_WAIT)
        .map_err(|_| "integration::thread_upcall: cap_copy notification failed")?;
    start_child(parts, 3, wait_entry, child_never)?;
    wait_for(&WAIT_STAGE, 1)?;
    thread_post_upcall(waiter, 0x5150_0006, 0)
        .map_err(|_| "integration::thread_upcall: post (waiter) failed")?;
    expect_upcall(ctx, ep_up, 0x5150_0006, UPCALL_POINT_SYSCALL)?;
    reply_resume(ctx)?;
    wait_for(&WAIT_STAGE, 2)?;
    if WAIT_RESULT.load(Ordering::Acquire) != RESULT_INTERRUPTED
    {
        return Err("integration::thread_upcall: an interrupted wait did not fail Interrupted");
    }

    let sleeper = spawn_child(ctx, parts, 4, 0)?;
    bind_upcall(sleeper, ep_up)?;
    start_child(parts, 4, sleep_entry, 0)?;
    wait_for(&SLEEP_STAGE, 1)?;
    thread_post_upcall(sleeper, 0x5150_0007, 0)
        .map_err(|_| "integration::thread_upcall: post (sleeper) failed")?;
    expect_upcall(ctx, ep_up, 0x5150_0007, UPCALL_POINT_SYSCALL)?;
    reply_resume(ctx)?;
    wait_for(&SLEEP_STAGE, 2)?;
    if SLEEP_RESULT.load(Ordering::Acquire) != RESULT_INTERRUPTED
    {
        return Err("integration::thread_upcall: an interrupted sleep did not fail Interrupted");
    }
    Ok(())
}

/// Phase 7: an upcall waits for a held fault, and the thread takes a new post
/// after it.
#[expect(
    clippy::large_stack_frames,
    reason = "the received `fault` and the reply `IpcMessage` (568 B each), the `Result` \
              temporaries of its `ipc_recv(..)?` (about 576 B each) and the `regs` buffer (512 B); \
              on init's 16 KiB stack"
)]
fn recursion(ctx: &TestContext, parts: &mut Parts, ep_up: u64, ep_vm: u64) -> TestResult
{
    let th = spawn_child(ctx, parts, 5, 0)?;
    bind_upcall(th, ep_up)?;
    crate::bind_fault_handler_classes(th, ep_vm, BADGE_VM, FAULT_CLASS_VM)
        .map_err(|_| "integration::thread_upcall: bind (VM) failed")?;
    start_child(parts, 5, store_entry, 0)?;
    // SAFETY: ctx.ipc_buf is the calling thread's IPC buffer.
    let fault = unsafe { ipc::ipc_recv(ep_vm, ctx.ipc_buf) }
        .map_err(|_| "integration::thread_upcall: ipc_recv (fault) failed")?;
    if fault.label != FAULT_LABEL || fault.badge != BADGE_VM || fault.word(0) != FAULT_KIND_VM
    {
        return Err("integration::thread_upcall: unexpected fault message");
    }
    // The upcall stays pending while the fault is held.
    thread_post_upcall(th, 0x5150_0008, 0)
        .map_err(|_| "integration::thread_upcall: post (held fault) failed")?;
    let mut regs = [0u8; BUF];
    thread_read_regs(th, 0, &mut regs)
        .map_err(|_| "integration::thread_upcall: thread_read_regs (fault) failed")?;
    spawn::redirect_to_entry(&mut regs[..], fault_yield_entry as *const () as u64)?;
    // SAFETY: as in phase 5; `fault_yield_entry` never returns.
    unsafe { thread_write_regs(th, &regs[..BUF]) }
        .map_err(|_| "integration::thread_upcall: thread_write_regs (fault) failed")?;
    reply_resume(ctx)?;
    expect_upcall(ctx, ep_up, 0x5150_0008, UPCALL_POINT_SYSCALL)?;
    if FAULT_YIELDS.load(Ordering::Acquire) == 0
    {
        return Err("integration::thread_upcall: the upcall did not wait for the fault");
    }

    reply_resume(ctx)?;
    let before = FAULT_YIELDS.load(Ordering::Acquire);
    wait_for(
        &FAULT_YIELDS,
        before
            .checked_add(1)
            .ok_or("integration::thread_upcall: fault-yield count overflows")?,
    )?;
    thread_post_upcall(th, 0x5150_0009, 0)
        .map_err(|_| "integration::thread_upcall: post after the held upcall failed")?;
    expect_upcall(ctx, ep_up, 0x5150_0009, UPCALL_POINT_SYSCALL)?;
    reply_resume(ctx)
}

/// Phase 8: an upcall never cuts a call. Arm 0 calls an endpoint no one
/// receives on and is posted while queued; arm 1 is posted while its call,
/// which the controller received, awaits the reply; arm 2 is posted while it
/// spins with no syscall and then calls, so it parks with the upcall pending.
/// Each arm's call parks, the controller receives it (arm 1 before the post)
/// and replies, and the upcall is delivered at the call's return, before the
/// child runs on, with the reply intact. `CAP_INFO_THREAD_UPCALL` reads the
/// call and the pending upcall at each step.
#[expect(
    clippy::large_stack_frames,
    reason = "the received message and the reply `IpcMessage` (568 B each) and the `Result` \
              temporaries of its `ipc_recv(..)?` (about 576 B each); on init's 16 KiB stack"
)]
fn ipc_arms(ctx: &TestContext, parts: &mut Parts, ep_up: u64, eps: [u64; 3]) -> TestResult
{
    const IN_CALL: u64 = THREAD_UPCALL_IN_CALL;
    const IN_CALL_PENDING: u64 = THREAD_UPCALL_IN_CALL | THREAD_UPCALL_PENDING;
    for (k, ep) in eps.into_iter().enumerate()
    {
        let (Some(&index), Some(cookie), Some(call_ep), Some(stage), Some(result), Some(reply)) = (
            CALLERS.get(k),
            0x5150_0020u64.checked_add(k as u64),
            CALL_EP.get(k),
            CALL_STAGE.get(k),
            CALL_RESULT.get(k),
            CALL_REPLY.get(k),
        )
        else
        {
            return Err("integration::thread_upcall: call arm index out of range");
        };
        let page = crate::IpcPage::addr_at(core::ptr::addr_of_mut!(CALL_PAGES), k)?;
        let th = spawn_child(ctx, parts, index, page)?;
        bind_upcall(th, ep_up)?;
        let slot = cap_copy(ep, child_cs(parts, index)?, RIGHTS_EP_SEND)
            .map_err(|_| "integration::thread_upcall: cap_copy endpoint failed")?;
        call_ep.store(slot, Ordering::Release);
        start_child(parts, index, call_entry, k as u64)?;
        wait_for(stage, 1)?;
        if k == 2
        {
            post_caller(th, cookie, THREAD_UPCALL_PENDING)?;
            CALL_GO.store(1, Ordering::Release);
            // The call parks with the upcall pending: a refused park would
            // return Interrupted and take the upcall, and never read in a call.
            wait_flags(th, IN_CALL_PENDING)?;
        }
        else
        {
            wait_flags(th, IN_CALL)?;
            if k == 1
            {
                recv_call(ctx, ep)?;
                expect_flags(
                    th,
                    IN_CALL,
                    "integration::thread_upcall: a call awaiting its reply did not read in a call",
                )?;
            }
            post_caller(th, cookie, IN_CALL_PENDING)?;
        }
        if k != 1
        {
            // The post left the call queued: the controller receives it.
            recv_call(ctx, ep)?;
        }
        let word = CALL_REPLY_WORD | k as u64;
        // SAFETY: ctx.ipc_buf is the calling thread's IPC buffer.
        unsafe { ipc::ipc_reply(&IpcMessage::builder(0).word(0, word).build(), ctx.ipc_buf) }
            .map_err(|_| "integration::thread_upcall: the post cut a call short")?;
        expect_upcall(ctx, ep_up, cookie, UPCALL_POINT_SYSCALL)?;
        if stage.load(Ordering::Acquire) != 1
        {
            return Err("integration::thread_upcall: a caller ran on before its upcall");
        }
        reply_resume(ctx)?;
        wait_for(stage, 2)?;
        if result.load(Ordering::Acquire) != RESULT_OK
        {
            return Err("integration::thread_upcall: a posted call did not return its reply");
        }
        if reply.load(Ordering::Acquire) != word
        {
            return Err("integration::thread_upcall: a call's reply changed across its upcall");
        }
    }
    Ok(())
}

/// Post `cookie` to the calling child `th` at the syscall point, and check
/// that its `CAP_INFO_THREAD_UPCALL` word then reads `want`.
fn post_caller(th: u64, cookie: u64, want: u64) -> TestResult
{
    thread_post_upcall(th, cookie, 0)
        .map_err(|_| "integration::thread_upcall: post (caller) failed")?;
    expect_flags(
        th,
        want,
        "integration::thread_upcall: a posted caller read the wrong upcall state",
    )
}

/// Receive a calling child's call on `ep`, leaving its reply pending.
fn recv_call(ctx: &TestContext, ep: u64) -> TestResult
{
    // SAFETY: ctx.ipc_buf is the calling thread's IPC buffer.
    unsafe { ipc::ipc_recv(ep, ctx.ipc_buf) }
        .map(|_| ())
        .map_err(|_| "integration::thread_upcall: ipc_recv (call) failed")
}

/// Phase 9: a post that finds the thread running refuses its next park.
fn refused_park(ctx: &TestContext, parts: &mut Parts, ep_up: u64, never: u64) -> TestResult
{
    let th = spawn_child(ctx, parts, 9, 0)?;
    bind_upcall(th, ep_up)?;
    let slot = cap_copy(never, child_cs(parts, 9)?, RIGHTS_NTF_WAIT)
        .map_err(|_| "integration::thread_upcall: cap_copy notification failed")?;
    REFUSE_NEVER.store(slot, Ordering::Release);
    start_child(parts, 9, refuse_entry, 0)?;
    wait_for(&REFUSE_STAGE, 1)?;
    thread_post_upcall(th, 0x5150_0030, 0)
        .map_err(|_| "integration::thread_upcall: post (spinning) failed")?;
    REFUSE_GO.store(1, Ordering::Release);
    expect_upcall(ctx, ep_up, 0x5150_0030, UPCALL_POINT_SYSCALL)?;
    reply_resume(ctx)?;
    wait_for(&REFUSE_STAGE, 2)?;
    if REFUSE_RESULT.load(Ordering::Acquire) != RESULT_INTERRUPTED
    {
        return Err("integration::thread_upcall: a refused park did not fail Interrupted");
    }
    Ok(())
}

/// Phase 10: the rights a post needs, and its flag check.
fn rights(ctx: &TestContext, th: u64, ep_up: u64) -> TestResult
{
    let observe = cap_derive(th, RIGHTS_THREAD_OBSERVE | RIGHTS_THREAD_CONTROL)
        .map_err(|_| "integration::thread_upcall: cap_derive (no upcall) failed")?;
    let without = thread_post_upcall(observe, 1, 0);
    let deleted = cap_delete(observe);
    if without != Err(SyscallError::InsufficientRights as i64) || deleted.is_err()
    {
        return Err("integration::thread_upcall: a post without UPCALL was accepted");
    }
    if thread_post_upcall(th, 1, 1 << 1) != Err(SyscallError::InvalidArgument as i64)
    {
        return Err("integration::thread_upcall: an undefined flag was accepted");
    }
    let upcall_only = cap_derive(th, RIGHTS_THREAD_UPCALL)
        .map_err(|_| "integration::thread_upcall: cap_derive (upcall) failed")?;
    let result = upcall_only_posts(ctx, upcall_only, ep_up);
    let deleted = cap_delete(upcall_only)
        .map_err(|_| "integration::thread_upcall: cap_delete (upcall) failed");
    result?;
    deleted
}

/// With an `UPCALL`-only cap: no `UPCALL_ANY_INSTRUCTION` post, and a
/// syscall-point post that is delivered.
fn upcall_only_posts(ctx: &TestContext, cap: u64, ep_up: u64) -> TestResult
{
    if thread_post_upcall(cap, 1, UPCALL_ANY_INSTRUCTION)
        != Err(SyscallError::InsufficientRights as i64)
    {
        return Err(
            "integration::thread_upcall: an any-instruction post without CONTROL was accepted",
        );
    }
    thread_post_upcall(cap, 0x5150_000A, 0)
        .map_err(|_| "integration::thread_upcall: post (upcall-only cap) failed")?;
    expect_upcall(ctx, ep_up, 0x5150_000A, UPCALL_POINT_SYSCALL)?;
    reply_resume(ctx)
}

/// Children phase 11 starts: one runs before its post when the controller loses
/// its CPU between the start and the post.
const FIRST_ENTRIES: u32 = 8;

/// Phase 11: a child started on the controller's own CPU, which the controller
/// keeps until it waits for the child's upcall, takes the upcall at its first
/// instruction.
fn first_entry(ctx: &TestContext, parts: &mut Parts, ep_up: u64) -> TestResult
{
    let cpu = syscall::system_info(SystemInfoType::CurrentCpu as u64)
        .ok()
        .and_then(|cpu| u32::try_from(cpu).ok())
        .ok_or("integration::thread_upcall: system_info(CurrentCpu) failed")?;
    thread_set_affinity(ctx.thread_cap, cpu)
        .map_err(|_| "integration::thread_upcall: pinning the controller failed")?;
    let mut result = Ok(false);
    for _ in 0..FIRST_ENTRIES
    {
        result = first_entry_once(ctx, parts, ep_up, cpu);
        if result != Ok(false)
        {
            break;
        }
    }
    thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "integration::thread_upcall: unpinning the controller failed")?;
    if result?
    {
        Ok(())
    }
    else
    {
        Err("integration::thread_upcall: a new thread ran before its pending upcall")
    }
}

/// Start one child on `cpu` and post to it: whether the upcall reports the
/// child's entry point.
fn first_entry_once(
    ctx: &TestContext,
    parts: &mut Parts,
    ep_up: u64,
    cpu: u32,
) -> Result<bool, &'static str>
{
    const INDEX: usize = 11;
    let th = spawn_child(ctx, parts, INDEX, 0)?;
    bind_upcall(th, ep_up)?;
    let child = parts
        .children
        .get_mut(INDEX)
        .and_then(Option::as_mut)
        .ok_or("integration::thread_upcall: no child")?;
    // SAFETY: as in `start_child`.
    let stack = unsafe { ChildStack::top_at(core::ptr::addr_of!(STACKS), INDEX) }?;
    // SAFETY: as in `start_child`; the child of an earlier attempt is deleted.
    unsafe { spawn::configure_and_start_pinned(child, spin_entry, stack, 0, cpu) }?;
    thread_post_upcall(th, 0x5150_0040, UPCALL_ANY_INSTRUCTION)
        .map_err(|_| "integration::thread_upcall: post (first entry) failed")?;
    let ip = expect_upcall_ip(ctx, ep_up, 0x5150_0040, UPCALL_POINT_INTERRUPT)?;
    child
        .delete_thread()
        .map_err(|_| "integration::thread_upcall: deleting a first-entry child failed")?;
    Ok(ip == spin_entry as *const () as u64)
}

/// Spawn child `index`, its IPC buffer page at `ipc_buffer` (0 for none);
/// returns its Thread cap. The child is configured and started by
/// [`start_child`].
fn spawn_child(
    ctx: &TestContext,
    parts: &mut Parts,
    index: usize,
    ipc_buffer: u64,
) -> Result<u64, &'static str>
{
    let child = parts
        .children
        .get_mut(index)
        .ok_or("integration::thread_upcall: child index out of range")?
        .insert(
            spawn::new_child_with_buffer(ctx, ipc_buffer)
                .map_err(|_| "integration::thread_upcall: spawn failed")?,
        );
    Ok(child.th)
}

/// The `CSpace` of child `index`.
fn child_cs(parts: &Parts, index: usize) -> Result<u64, &'static str>
{
    Ok(parts
        .children
        .get(index)
        .and_then(Option::as_ref)
        .ok_or("integration::thread_upcall: no child")?
        .cs)
}

/// Configure and start child `index` at `entry(arg)`.
fn start_child(parts: &Parts, index: usize, entry: extern "C" fn(u64) -> !, arg: u64)
-> TestResult
{
    let child = parts
        .children
        .get(index)
        .and_then(Option::as_ref)
        .ok_or("integration::thread_upcall: no child")?;
    // SAFETY: `STACKS` is a static array of stacks, reached only through `addr_of!`.
    let stack = unsafe { ChildStack::top_at(core::ptr::addr_of!(STACKS), index) }?;
    // SAFETY: the stack is `STACKS[index]`, this test's own `ChildStack`, on
    // which no other live thread runs (`ChildStack`'s rule).
    unsafe { spawn::configure_and_start(child, entry, stack, arg) }
        .map_err(|_| "integration::thread_upcall: start failed")
}

/// Bind `th`'s upcall class to `ep_up` with [`BADGE_UP`].
fn bind_upcall(th: u64, ep_up: u64) -> TestResult
{
    crate::bind_fault_handler_classes(th, ep_up, BADGE_UP, FAULT_CLASS_UPCALL)
        .map_err(|_| "integration::thread_upcall: bind (upcall) failed")
}

/// Receive an upcall on `ep_up` and check its badge, kind, cookie, and
/// delivery point.
fn expect_upcall(ctx: &TestContext, ep_up: u64, cookie: u64, point: u64) -> TestResult
{
    expect_upcall_ip(ctx, ep_up, cookie, point).map(|_| ())
}

/// [`expect_upcall`], returning the instruction pointer the message reports.
fn expect_upcall_ip(
    ctx: &TestContext,
    ep_up: u64,
    cookie: u64,
    point: u64,
) -> Result<u64, &'static str>
{
    // SAFETY: ctx.ipc_buf is the calling thread's IPC buffer.
    let msg = unsafe { ipc::ipc_recv(ep_up, ctx.ipc_buf) }
        .map_err(|_| "integration::thread_upcall: ipc_recv (upcall) failed")?;
    if msg.label != FAULT_LABEL || msg.badge != BADGE_UP || msg.word(0) != FAULT_KIND_UPCALL
    {
        return Err("integration::thread_upcall: unexpected upcall message");
    }
    if msg.word(1) != cookie
    {
        return Err("integration::thread_upcall: an upcall carried the wrong cookie");
    }
    if msg.word(2) != point
    {
        return Err("integration::thread_upcall: an upcall arrived at the wrong point");
    }
    Ok(msg.word(3))
}

/// Reply RESUME to the upcall or fault the controller holds.
fn reply_resume(ctx: &TestContext) -> TestResult
{
    // SAFETY: ctx.ipc_buf is the calling thread's IPC buffer.
    unsafe { ipc::ipc_reply(&IpcMessage::new(FAULT_REPLY_RESUME), ctx.ipc_buf) }
        .map_err(|_| "integration::thread_upcall: reply failed")
}

/// The `CAP_INFO_THREAD_UPCALL` word of the thread `th` names.
fn upcall_flags(th: u64) -> Result<u64, &'static str>
{
    syscall::cap_info(th, CAP_INFO_THREAD_UPCALL)
        .map_err(|_| "integration::thread_upcall: cap_info (upcall state) failed")
}

/// Fail with `what` unless `th`'s `CAP_INFO_THREAD_UPCALL` word is `want`.
fn expect_flags(th: u64, want: u64, what: &'static str) -> TestResult
{
    if upcall_flags(th)? == want
    {
        Ok(())
    }
    else
    {
        Err(what)
    }
}

/// Wait, in 1 ms sleeps, until `th`'s `CAP_INFO_THREAD_UPCALL` word is `want`.
fn wait_flags(th: u64, want: u64) -> TestResult
{
    for _ in 0..crate::scaled_polls(PROGRESS_POLLS)
    {
        if upcall_flags(th)? == want
        {
            return Ok(());
        }
        let _ = thread_sleep(1);
    }
    Err("integration::thread_upcall: a calling child never read the expected upcall state")
}

/// Wait, in 1 ms sleeps, until `word` reaches at least `value`.
fn wait_for(word: &AtomicU64, value: u64) -> TestResult
{
    for _ in 0..crate::scaled_polls(PROGRESS_POLLS)
    {
        if word.load(Ordering::Acquire) >= value
        {
            return Ok(());
        }
        let _ = thread_sleep(1);
    }
    Err("integration::thread_upcall: a child made no progress")
}

/// The progress word of a blocking call's result.
fn result_word(result: Result<u64, i64>) -> u64
{
    match result
    {
        Ok(_) => RESULT_OK,
        Err(e) if e == SyscallError::Interrupted as i64 => RESULT_INTERRUPTED,
        Err(_) => RESULT_OTHER,
    }
}

/// Child entry: yield in a loop, counting.
extern "C" fn yield_entry(_arg: u64) -> !
{
    loop
    {
        YIELDS.fetch_add(1, Ordering::Release);
        YIELD_IP.store(crate::arch::yield_reporting_ip(), Ordering::Release);
    }
}

/// Child entry: call the endpoint published for arm `k` of phase 8
/// ([`CALLERS`]) through IPC page `k`, arm 2 first spinning with no syscall
/// until released, recording the result and the reply's first word.
extern "C" fn call_entry(k: u64) -> !
{
    #[expect(
        clippy::cast_possible_truncation,
        reason = "k is 0, 1, or 2, the index start_child passed"
    )]
    let k = k as usize;
    let (Some(page), Some(stage), Some(result), Some(reply), Some(call_ep)) = (
        crate::elem_ptr_mut(core::ptr::addr_of_mut!(CALL_PAGES), k),
        CALL_STAGE.get(k),
        CALL_RESULT.get(k),
        CALL_REPLY.get(k),
        CALL_EP.get(k),
    )
    else
    {
        syscall::thread_exit()
    };
    // Page `k` belongs to this child alone (one calling child per page, each
    // run once), and no reference to it is formed.
    let buf = page.cast::<u64>();
    stage.store(1, Ordering::Release);
    if k == 2
    {
        while CALL_GO.load(Ordering::Acquire) == 0
        {
            core::hint::spin_loop();
        }
    }
    let ep = call_ep.load(Ordering::Acquire);
    // SAFETY: `buf` is the IPC buffer this thread was created with.
    let called = unsafe { ipc::ipc_call(ep, &IpcMessage::new(0), buf) };
    if let Ok(r) = &called
    {
        reply.store(r.word(0), Ordering::Release);
    }
    result.store(result_word(called.map(|_| 0)), Ordering::Release);
    stage.store(2, Ordering::Release);
    loop
    {
        core::hint::spin_loop();
    }
}

/// Child entry: spin with no syscall until released, then wait on the
/// notification that nothing signals.
extern "C" fn refuse_entry(_arg: u64) -> !
{
    REFUSE_STAGE.store(1, Ordering::Release);
    while REFUSE_GO.load(Ordering::Acquire) == 0
    {
        core::hint::spin_loop();
    }
    let waited = result_word(notification_wait(REFUSE_NEVER.load(Ordering::Acquire)));
    REFUSE_RESULT.store(waited, Ordering::Release);
    REFUSE_STAGE.store(2, Ordering::Release);
    loop
    {
        core::hint::spin_loop();
    }
}

/// Child entry: spin with no syscall.
extern "C" fn spin_entry(_arg: u64) -> !
{
    loop
    {
        core::hint::spin_loop();
    }
}

/// Child entry: wait on the notification in slot `never`, which nothing
/// signals.
extern "C" fn wait_entry(never: u64) -> !
{
    WAIT_STAGE.store(1, Ordering::Release);
    let waited = result_word(notification_wait(never));
    WAIT_RESULT.store(waited, Ordering::Release);
    WAIT_STAGE.store(2, Ordering::Release);
    loop
    {
        core::hint::spin_loop();
    }
}

/// Child entry: sleep far past the test's run.
extern "C" fn sleep_entry(_arg: u64) -> !
{
    SLEEP_STAGE.store(1, Ordering::Release);
    let slept = result_word(thread_sleep(LONG_SLEEP_MS).map(|()| 0));
    SLEEP_RESULT.store(slept, Ordering::Release);
    SLEEP_STAGE.store(2, Ordering::Release);
    loop
    {
        core::hint::spin_loop();
    }
}

/// Child entry: store to the reserved VA, which faults; the fault's handler
/// redirects the thread into [`fault_yield_entry`].
extern "C" fn store_entry(_arg: u64) -> !
{
    let p = RESERVED_VA as *mut u64;
    // SAFETY: deliberately faulting — the page is never backed.
    unsafe {
        p.write_volatile(0xDEAD_BEEF);
    }
    loop
    {
        core::hint::spin_loop();
    }
}

/// Child entry a resumed fault is redirected into: yield in a loop, counting.
extern "C" fn fault_yield_entry(_arg: u64) -> !
{
    loop
    {
        FAULT_YIELDS.fetch_add(1, Ordering::Release);
        let _ = thread_yield();
    }
}

/// Recovery routine the any-instruction upcall's handler redirects into:
/// report through the published notification cap.
extern "C" fn recovery_entry(_arg: u64) -> !
{
    let _ = notification_send(RECOVERY_SIG.load(Ordering::Acquire), 1);
    loop
    {
        core::hint::spin_loop();
    }
}
