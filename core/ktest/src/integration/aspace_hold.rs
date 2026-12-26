// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/aspace_hold.rs

//! Integration: `SYS_ASPACE_HOLD` and `SYS_ASPACE_RELEASE` stop, defer and
//! resume the threads of a fresh address space (spec: core/kernel/src/sched/
//! hold.rs; core/kernel/docs/syscalls.md § `SYS_ASPACE_HOLD`).
//!
//! The child threads run syscall programs in a [`ProgramSpace`], which tells a
//! running thread from a stopped one by a counter the program advances. Each
//! result word starts as a sentinel, so a call that has not returned reads so.
//!
//! - Containment (A): after the hold the counter stands still, the thread reads
//!   `THREAD_REGS_STOPPED`, and a start of it is refused with `InvalidArgument`;
//!   after the release the counter advances. A kernel that returns before every
//!   thread is off its CPU, or that never restarts them, fails. The hold and the
//!   release are made again [`HOLD_ROUNDS`] times, each finding the thread at
//!   another point of its loop: the registers read then name an instruction of
//!   the thread's code page.
//! - Deferred start (B): a thread created, configured and started during the
//!   hold does not run until the release.
//! - Reply during the hold (C): a call parked on its reply, answered while the
//!   hold stands, delivers the reply and the result only after the release.
//!   Its registers read `THREAD_REGS_SYSCALL` while it is parked under the
//!   hold and after the reply stopped it, and a register write is refused
//!   once the hold has stopped it.
//! - Fault resumed during the hold (D): a fault-blocked thread, resumed while
//!   the hold stands, does not run until the release; the handler maps the
//!   code page into the held space. Its registers read `THREAD_REGS_FAULT`
//!   before and after the resume, and a register write is refused after it.
//! - Exception ended during the hold (E): a thread parked in the delivery of an
//!   exception whose handler declines it, or goes away, while the hold stands
//!   exits at once with the fault's reason, which the space's death observer
//!   receives, and the space's other thread stays stopped until the release. A
//!   kernel that stops the dying thread too fails.
//! - Deadline during the hold (F): a call whose timeout expires during the
//!   hold reports it only after the release. A call that returned before the
//!   hold, which a loaded host can cause, is set up again.
//! - Own space (G): a thread's hold of its own space, through a capability
//!   with Hold, is refused with `InvalidArgument` and leaves the space
//!   free; a kernel that let it through would wait for its own caller.
//! - Teardown (H): deleting the last cap of a held space kills its thread.

use ipc::IpcMessage;
use syscall::{
    cap_bind_death, cap_create_endpoint, cap_delete, event_queue_create_observed, event_recv_entry,
    thread_read_regs, thread_sleep, thread_start, thread_write_regs,
};
use syscall_abi::{
    EXIT_FAULT_BASE, EXIT_KILLED, FAULT_KIND_EXCEPTION, FAULT_KIND_VM, FAULT_LABEL,
    FAULT_REPLY_KILL, FAULT_REPLY_RESUME, MSG_REGS_DATA_MAX, PAGE_SIZE, SYS_ASPACE_HOLD,
    SYS_IPC_CALL, SyscallError, THREAD_REGS_FAULT, THREAD_REGS_STOPPED, THREAD_REGS_SYSCALL,
    ipc_call_count_arg,
};

use crate::arch::TRAP_FRAME_BYTES;
use crate::arch::code_stub::{illegal_instruction, syscall_program};
use crate::program_space::{MAX_POLLS, ProgramSpace, SENTINEL, STUB_VA, read_word, write_word};
use crate::{TestContext, TestResult};

/// VA of the IPC buffer frame in the child's space.
const CHILD_IBUF_VA: u64 = 0x3E_2A20_0000;
/// Entry PC of the faulting threads: unmapped until the handler maps the stub
/// there (D), or the stub that raises the exception (E).
const FAULT_VA: u64 = 0x3E_2A30_0000;
/// VAs of the data and IPC buffer frames in ktest's own space, scratch VAs
/// (crate docs § Scratch VAs).
const HOST_DATA_VA: u64 = 0x3E_2B00_0000;
const HOST_IBUF_VA: u64 = 0x3E_2B10_0000;

/// Label of the calls, the request and reply words, and the fault badge.
/// The request and the reply carry `BUF_WORDS` data words, word 0 the one
/// checked, so both travel in the IPC buffer, whose frame ktest reads.
const CALL_LABEL: u64 = 0x4801;
const REQUEST_WORD: u64 = 0xCA11_0000_0000_0001;
const REPLY_WORD: u64 = 0x4E91_0000_0000_0002;
const FAULT_BADGE: u64 = 0xA5E7_0000_0000_0010;
/// Correlator of the space's death observer.
const DEATH_CORR: u64 = 0xDEAD_0000_0000_0011;
/// Data words of the request and the reply: one past the message registers.
const BUF_WORDS: usize = MSG_REGS_DATA_MAX + 1;

/// Milliseconds E waits for the post of the space's end, applied through
/// [`crate::scaled_bound`].
const POST_WAIT_MS: u64 = 2000;
/// Milliseconds a "stays unchanged" check sleeps before it compares.
const SETTLE_MS: u64 = 10;
/// Times F sets its timed call up before it gives up on holding the space
/// ahead of the call's deadline.
const DEADLINE_ATTEMPTS: u32 = 16;

/// Holds the containment case makes of its running thread.
const HOLD_ROUNDS: u32 = 50;

const INVALID_ARGUMENT: Result<(), i64> = Err(SyscallError::InvalidArgument as i64);
/// Register-file buffer size; holds the arch `TrapFrame`.
const REGS_BUF: usize = 512;
const _: () = assert!(REGS_BUF as u64 >= TRAP_FRAME_BYTES);

pub fn run(ctx: &TestContext) -> TestResult
{
    containment(ctx)?;
    deferred_start(ctx)?;
    reply_during_hold(ctx)?;
    fault_resumed_during_hold(ctx)?;
    exception_ended_during_hold(ctx, FaultEnd::Declined)?;
    exception_ended_during_hold(ctx, FaultEnd::HandlerGone)?;
    deadline_during_hold(ctx)?;
    own_space_refused(ctx)?;
    teardown_of_held_space(ctx)
}

/// An object ktest keeps for one case, deleted on drop.
struct Owned(u64);

impl Drop for Owned
{
    fn drop(&mut self)
    {
        // Best-effort: a guard has no caller to report to.
        cap_delete(self.0).ok();
    }
}

/// A fresh space whose threads run `syscall_program`.
fn new_space(ctx: &TestContext) -> Result<ProgramSpace, &'static str>
{
    ProgramSpace::new(ctx, HOST_DATA_VA, &syscall_program())
}

/// An endpoint ktest keeps.
fn endpoint(ctx: &TestContext) -> Result<Owned, &'static str>
{
    cap_create_endpoint(ctx.memory_base)
        .map(Owned)
        .map_err(|_| "aspace_hold: cap_create_endpoint failed")
}

/// Sleep, then require thread `t`'s terminator counter to still read `value`.
fn expect_stands_still(
    sp: &ProgramSpace,
    t: usize,
    k: usize,
    value: u64,
    why: &'static str,
) -> TestResult
{
    thread_sleep(SETTLE_MS).ok();
    if sp.counter(t, k) != value
    {
        return Err(why);
    }
    Ok(())
}

/// A: the hold stops the thread, the release runs it again.
fn containment(ctx: &TestContext) -> TestResult
{
    let mut sp = new_space(ctx)?;
    sp.set_program(0, &[])?;
    sp.add_thread(ctx, 0, STUB_VA, 0)?;
    sp.start(0)?;
    sp.wait_past(0, 0, 0, "aspace_hold: the thread never ran")?;
    sp.hold()?;
    let held = sp.counter(0, 0);
    expect_stands_still(&sp, 0, 0, held, "aspace_hold: a thread ran during the hold")?;
    expect_regs(
        &sp,
        THREAD_REGS_STOPPED,
        "aspace_hold: a thread held in user mode does not read as stopped",
    )?;
    if thread_start(sp.thread(0)) != INVALID_ARGUMENT
    {
        return Err("aspace_hold: start of a hold-stopped thread was not InvalidArgument");
    }
    sp.release()?;
    let mut past = held;
    for _ in 0..HOLD_ROUNDS
    {
        sp.wait_past(
            0,
            0,
            past,
            "aspace_hold: the thread did not run after the release",
        )?;
        sp.hold()?;
        past = sp.counter(0, 0);
        let ip = expect_regs(
            &sp,
            THREAD_REGS_STOPPED,
            "aspace_hold: a thread held again does not read as stopped",
        )?;
        if ip
            .checked_sub(STUB_VA)
            .is_none_or(|offset| offset >= PAGE_SIZE)
        {
            return Err("aspace_hold: the held thread's registers name no instruction of it");
        }
        sp.release()?;
    }
    Ok(())
}

/// B: a thread started during the hold runs at the release.
fn deferred_start(ctx: &TestContext) -> TestResult
{
    let mut sp = new_space(ctx)?;
    sp.set_program(0, &[])?;
    sp.set_program(1, &[])?;
    sp.add_thread(ctx, 0, STUB_VA, 0)?;
    sp.start(0)?;
    sp.wait_past(0, 0, 0, "aspace_hold: thread 0 never ran")?;
    sp.hold()?;
    sp.add_thread(ctx, 1, STUB_VA, 0)?;
    sp.start(1)?;
    expect_stands_still(
        &sp,
        1,
        0,
        0,
        "aspace_hold: a thread started during the hold ran",
    )?;
    sp.release()?;
    sp.wait_past(
        1,
        0,
        0,
        "aspace_hold: the deferred thread did not run at the release",
    )
}

/// C: a reply made during the hold reaches the caller only after the release.
fn reply_during_hold(ctx: &TestContext) -> TestResult
{
    let mut sp = new_space(ctx)?;
    sp.share_frame(HOST_IBUF_VA, CHILD_IBUF_VA)?;
    let ep = endpoint(ctx)?;
    let handle = sp.give(ep.0)?;
    sp.set_program(
        0,
        &[[
            SYS_IPC_CALL,
            handle,
            CALL_LABEL,
            ipc_call_count_arg(BUF_WORDS as u64, 0),
            0,
        ]],
    )?;
    write_word(HOST_IBUF_VA, REQUEST_WORD);
    sp.add_thread(ctx, 0, STUB_VA, CHILD_IBUF_VA)?;
    sp.start(0)?;
    receive_request(ctx, ep.0)?;
    sp.hold()?;
    expect_regs(
        &sp,
        THREAD_REGS_SYSCALL,
        "aspace_hold: the held, parked caller does not read as in a syscall",
    )?;
    send_reply(ctx, REPLY_WORD)?;
    thread_sleep(SETTLE_MS).ok();
    expect_regs(
        &sp,
        THREAD_REGS_SYSCALL,
        "aspace_hold: the caller the hold stopped at its reply does not read as in a syscall",
    )?;
    expect_write_refused(
        &sp,
        "aspace_hold: a register write to the caller the hold stopped was not refused",
    )?;
    if read_word(HOST_IBUF_VA) != REQUEST_WORD
    {
        return Err("aspace_hold: the reply reached the held caller's buffer");
    }
    if sp.result(0, 0) != SENTINEL || sp.counter(0, 1) != 0
    {
        return Err("aspace_hold: the held caller returned from its call");
    }
    sp.release()?;
    sp.wait_past(
        0,
        1,
        0,
        "aspace_hold: the caller did not return after the release",
    )?;
    if sp.result(0, 0) != 0
    {
        return Err("aspace_hold: the call did not return success");
    }
    if read_word(HOST_IBUF_VA) != REPLY_WORD
    {
        return Err("aspace_hold: the reply did not reach the caller's buffer");
    }
    Ok(())
}

/// Receive the child's call and check its request.
fn receive_request(ctx: &TestContext, ep: u64) -> TestResult
{
    // SAFETY: ctx.ipc_buf is the calling thread's IPC buffer.
    let msg =
        unsafe { ipc::ipc_recv(ep, ctx.ipc_buf) }.map_err(|_| "aspace_hold: ipc_recv failed")?;
    if msg.label != CALL_LABEL || msg.word_count() != BUF_WORDS || msg.word(0) != REQUEST_WORD
    {
        return Err("aspace_hold: the received call is not the child's request");
    }
    Ok(())
}

/// Reply to the call received last with `BUF_WORDS` data words, `word` the
/// first.
fn send_reply(ctx: &TestContext, word: u64) -> TestResult
{
    let reply = IpcMessage::builder(0)
        .word(0, word)
        .word(BUF_WORDS - 1, 0)
        .build();
    // SAFETY: ctx.ipc_buf is the calling thread's IPC buffer.
    unsafe { ipc::ipc_reply(&reply, ctx.ipc_buf) }.map_err(|_| "aspace_hold: ipc_reply failed")
}

/// D: a fault resumed during the hold leaves the thread stopped until the
/// release.
fn fault_resumed_during_hold(ctx: &TestContext) -> TestResult
{
    let mut sp = new_space(ctx)?;
    let ep = endpoint(ctx)?;
    sp.set_program(0, &[])?;
    sp.add_thread(ctx, 0, FAULT_VA, 0)?;
    crate::bind_fault_handler(sp.thread(0), ep.0, FAULT_BADGE)
        .map_err(|_| "aspace_hold: bind_fault_handler failed")?;
    sp.start(0)?;
    receive_fault(ctx, ep.0, FAULT_KIND_VM)?;
    sp.hold()?;
    expect_regs(
        &sp,
        THREAD_REGS_FAULT,
        "aspace_hold: the held, fault-blocked thread does not read as in a fault",
    )?;
    sp.add_stub(ctx, FAULT_VA, &syscall_program())?;
    // SAFETY: ctx.ipc_buf is the calling thread's IPC buffer.
    unsafe {
        ipc::ipc_reply(
            &IpcMessage::builder(FAULT_REPLY_RESUME).build(),
            ctx.ipc_buf,
        )
    }
    .map_err(|_| "aspace_hold: ipc_reply(RESUME) failed")?;
    thread_sleep(SETTLE_MS).ok();
    expect_regs(
        &sp,
        THREAD_REGS_FAULT,
        "aspace_hold: the thread the hold stopped at its fault reply does not read as in a fault",
    )?;
    expect_write_refused(
        &sp,
        "aspace_hold: a register write to the thread the hold stopped was not refused",
    )?;
    if crate::spawn::is_exited(sp.thread(0))?
    {
        return Err("aspace_hold: the resumed thread exited");
    }
    if sp.counter(0, 0) != 0
    {
        return Err("aspace_hold: a thread resumed during the hold ran");
    }
    sp.release()?;
    sp.wait_past(
        0,
        0,
        0,
        "aspace_hold: the resumed thread did not run after the release",
    )
}

/// Read thread 0's registers and check that they report the hold `want`; the
/// instruction pointer they hold.
fn expect_regs(sp: &ProgramSpace, want: u64, why: &'static str) -> Result<u64, &'static str>
{
    let mut regs = [0u8; REGS_BUF];
    match thread_read_regs(sp.thread(0), 0, &mut regs)
    {
        Ok(read) if read.size >= TRAP_FRAME_BYTES && read.held == want =>
        {
            crate::spawn::reg_word(&regs, crate::arch::IP_OFFSET)
        }
        _ => Err(why),
    }
}

/// Write thread 0's registers back as read, and check that the write is
/// refused with `InvalidState`.
fn expect_write_refused(sp: &ProgramSpace, why: &'static str) -> TestResult
{
    let mut regs = [0u8; REGS_BUF];
    thread_read_regs(sp.thread(0), 0, &mut regs).map_err(|_| why)?;
    let frame = usize::try_from(TRAP_FRAME_BYTES)
        .ok()
        .and_then(|n| regs.get(..n))
        .ok_or(why)?;
    // SAFETY: the thread is bound to the child space, not ktest's, so a write
    // touches none of ktest's memory, and the frame is the one just read.
    let wrote = unsafe { thread_write_regs(sp.thread(0), frame) };
    if wrote == Err(SyscallError::InvalidState as i64)
    {
        Ok(())
    }
    else
    {
        Err(why)
    }
}

/// Receive the fault the child raised at its entry and check that it is of
/// `kind`.
fn receive_fault(ctx: &TestContext, ep: u64, kind: u64) -> TestResult
{
    // SAFETY: ctx.ipc_buf is the calling thread's IPC buffer.
    let msg = unsafe { ipc::ipc_recv(ep, ctx.ipc_buf) }
        .map_err(|_| "aspace_hold: ipc_recv(fault) failed")?;
    if msg.label != FAULT_LABEL
        || msg.badge != FAULT_BADGE
        || msg.word(0) != kind
        || (kind == FAULT_KIND_VM && msg.word(1) != FAULT_VA)
    {
        return Err("aspace_hold: the received message is not the child's fault");
    }
    Ok(())
}

/// How a held thread's exception delivery ends.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FaultEnd
{
    /// The handler has received the fault and declines it.
    Declined,
    /// The handler's endpoint is deleted with the fault still queued on it.
    HandlerGone,
}

/// E: a thread whose exception ends unhandled during the hold exits at once,
/// and the space's other thread stays stopped.
fn exception_ended_during_hold(ctx: &TestContext, end: FaultEnd) -> TestResult
{
    let queue = event_queue_create_observed(ctx.memory_base, 1, 1)
        .map(Owned)
        .map_err(|_| "aspace_hold: event_queue_create_observed failed")?;
    let mut sp = new_space(ctx)?;
    let ep = endpoint(ctx)?;
    sp.add_stub(ctx, FAULT_VA, &illegal_instruction())?;
    cap_bind_death(sp.aspace(), queue.0, DEATH_CORR)
        .map_err(|_| "aspace_hold: cap_bind_death failed")?;
    sp.set_program(1, &[])?;
    sp.add_thread(ctx, 0, FAULT_VA, 0)?;
    sp.add_thread(ctx, 1, STUB_VA, 0)?;
    crate::bind_fault_handler(sp.thread(0), ep.0, FAULT_BADGE)
        .map_err(|_| "aspace_hold: bind_fault_handler failed")?;
    sp.start(1)?;
    sp.wait_past(1, 0, 0, "aspace_hold: the second thread never ran")?;
    sp.start(0)?;
    match end
    {
        FaultEnd::Declined => receive_fault(ctx, ep.0, FAULT_KIND_EXCEPTION)?,
        FaultEnd::HandlerGone => await_fault_blocked(&sp)?,
    }
    sp.hold()?;
    let held = sp.counter(1, 0);
    if end == FaultEnd::Declined
    {
        // SAFETY: ctx.ipc_buf is the calling thread's IPC buffer.
        unsafe { ipc::ipc_reply(&IpcMessage::builder(FAULT_REPLY_KILL).build(), ctx.ipc_buf) }
            .map_err(|_| "aspace_hold: ipc_reply(KILL) failed")?;
    }
    // Under `HandlerGone` this deletes the only Receive right with the fault
    // still queued.
    drop(ep);
    let want = EXIT_FAULT_BASE + crate::arch::ILLEGAL_INSTRUCTION_VECTOR;
    if crate::spawn::wait_until_exited(sp.thread(0), crate::scaled_polls(MAX_POLLS))? != want
    {
        return Err("aspace_hold: the unhandled exception's thread did not exit with its fault");
    }
    // The fault path commits `Exited` before it posts the space's end
    // (core/kernel/docs/thread-lifecycle-and-sleep.md § Lifecycle State
    // Machine), so the post is awaited, bounded, rather than read at once.
    let death = event_recv_entry(queue.0, crate::scaled_bound(POST_WAIT_MS))
        .map_err(|_| "aspace_hold: the held space's end was not posted")?;
    if (death.payload, death.tag) != (want, DEATH_CORR)
    {
        return Err("aspace_hold: the held space's end was posted with another reason");
    }
    expect_stands_still(
        &sp,
        1,
        0,
        held,
        "aspace_hold: another thread ran after the exception ended during the hold",
    )?;
    sp.release()?;
    sp.wait_past(
        1,
        0,
        held,
        "aspace_hold: the other thread did not run after the release",
    )
}

/// Poll until thread 0 reads as parked in a fault delivery.
fn await_fault_blocked(sp: &ProgramSpace) -> TestResult
{
    let mut regs = [0u8; 8];
    for _ in 0..crate::scaled_polls(MAX_POLLS)
    {
        // A running thread is refused, which is not yet the state awaited.
        if thread_read_regs(sp.thread(0), 0, &mut regs)
            .is_ok_and(|read| read.held == THREAD_REGS_FAULT)
        {
            return Ok(());
        }
        thread_sleep(1).ok();
    }
    Err("aspace_hold: the thread never blocked in its fault")
}

/// F: a call timeout that expires during the hold is reported after the
/// release.
fn deadline_during_hold(ctx: &TestContext) -> TestResult
{
    for _ in 0..DEADLINE_ATTEMPTS
    {
        if held_across_deadline(ctx)?
        {
            return Ok(());
        }
    }
    Err("aspace_hold: the timed call returned before the hold on every attempt")
}

/// One attempt at F: hold a fresh space whose thread is in a timed call, and
/// check the call across its deadline. `false` when the call had returned by
/// the hold, which says nothing of the kernel: ktest's sleep before the hold has
/// no upper bound. The held space's records are read once right after the hold,
/// so a return during the hold is told from one before it.
fn held_across_deadline(ctx: &TestContext) -> Result<bool, &'static str>
{
    let mut sp = new_space(ctx)?;
    let ep = endpoint(ctx)?;
    let handle = sp.give(ep.0)?;
    sp.set_program(
        0,
        &[[
            SYS_IPC_CALL,
            handle,
            CALL_LABEL,
            ipc_call_count_arg(0, 20),
            0,
        ]],
    )?;
    sp.add_thread(ctx, 0, STUB_VA, 0)?;
    sp.start(0)?;
    thread_sleep(5).ok();
    sp.hold()?;
    if sp.result(0, 0) != SENTINEL || sp.counter(0, 1) != 0
    {
        sp.release()?;
        return Ok(false);
    }
    thread_sleep(60).ok();
    if sp.result(0, 0) != SENTINEL || sp.counter(0, 1) != 0
    {
        return Err("aspace_hold: the held caller returned from its timed call");
    }
    sp.release()?;
    sp.wait_past(
        0,
        1,
        0,
        "aspace_hold: the caller did not return after the release",
    )?;
    if sp.result(0, 0) != (SyscallError::WouldBlock as i64).cast_unsigned()
    {
        return Err("aspace_hold: the timed call did not report WouldBlock");
    }
    Ok(true)
}

/// G: a thread's hold of its own space is refused, and leaves it free.
fn own_space_refused(ctx: &TestContext) -> TestResult
{
    let mut sp = new_space(ctx)?;
    let handle = sp.give(sp.aspace())?;
    sp.set_program(0, &[[SYS_ASPACE_HOLD, handle, 0, 0, 0]])?;
    sp.add_thread(ctx, 0, STUB_VA, 0)?;
    sp.start(0)?;
    sp.wait_past(
        0,
        1,
        0,
        "aspace_hold: the hold of the caller's own space did not return",
    )?;
    if sp.result(0, 0) != (SyscallError::InvalidArgument as i64).cast_unsigned()
    {
        return Err("aspace_hold: hold of the caller's own space was not InvalidArgument");
    }
    sp.hold()?;
    sp.release()
}

/// H: deleting the last cap of a held space kills its thread.
fn teardown_of_held_space(ctx: &TestContext) -> TestResult
{
    let mut sp = new_space(ctx)?;
    sp.set_program(0, &[])?;
    sp.add_thread(ctx, 0, STUB_VA, 0)?;
    sp.start(0)?;
    sp.wait_past(0, 0, 0, "aspace_hold: the thread never ran")?;
    sp.hold()?;
    sp.delete_aspace()?;
    let reason = crate::spawn::wait_until_exited(sp.thread(0), crate::scaled_polls(MAX_POLLS))?;
    if reason != EXIT_KILLED
    {
        return Err("aspace_hold: the held space's thread did not exit EXIT_KILLED");
    }
    Ok(())
}
