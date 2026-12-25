// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/upcall.rs

//! Upcall receivers for the cells that post upcalls to another thread
//! (docs/fault-handling.md § Asynchronous Upcalls).
//!
//! - [`UpcallHandler`] resumes every thread it serves, for the cells that end
//!   a thread's blocking syscall: the post cancels the park, the syscall
//!   returns `Interrupted`, the upcall is delivered at that return, and the
//!   thread runs on once the handler has replied.
//! - [`Suspender`] leaves the upcall queued, for the cells that need a thread
//!   held still with its registers readable, and answers it only when the cell
//!   says, so that the cell can write the registers in between.

use core::sync::atomic::{AtomicU64, Ordering};

use syscall::{
    cap_copy, cap_create_endpoint, cap_delete, thread_exit, thread_post_upcall, thread_read_regs,
    thread_sleep,
};
use syscall_abi::{
    FAULT_CLASS_UPCALL, FAULT_KIND_UPCALL, FAULT_LABEL, FAULT_REPLY_RESUME, RIGHTS_EP_RECEIVE,
    SyscallError, THREAD_REGS_FAULT, UPCALL_ANY_INSTRUCTION,
};

use crate::{ChildStack, TestContext, TestResult, spawn};

/// Badge every served thread's upcall binding carries.
const BADGE: u64 = 0x0B5E_4A11;

/// Bound on a suspended thread's delivery, in 1 ms polls. Applied through
/// [`crate::scaled_polls`].
const SUSPEND_POLLS: u32 = 2000;

/// The handler's stack: one [`UpcallHandler`] runs at a time, as cells do.
static mut HANDLER_STACK: ChildStack = ChildStack::ZERO;

/// Upcalls the running handler has received and is about to answer.
static DELIVERED: AtomicU64 = AtomicU64::new(0);

/// A handler thread and the endpoint it serves; dropping it ends both. A cell
/// that needs its threads suspended keeps it until they are deleted: an upcall
/// whose handler is gone is dropped, and the thread runs on.
pub struct UpcallHandler
{
    ep: u64,
    /// Its drop ends the handler.
    child: spawn::SpawnedChild,
}

impl UpcallHandler
{
    /// Start a handler pinned to `cpu`, with [`delivered`](Self::delivered)
    /// at 0. Pinned to the CPU of the thread it serves, it runs once that
    /// thread waits for its reply and takes no other CPU's time.
    ///
    /// # Errors
    ///
    /// A fixed message naming the step that failed.
    pub fn start(ctx: &TestContext, cpu: u32) -> Result<Self, &'static str>
    {
        DELIVERED.store(0, Ordering::Release);
        let child = spawn::new_child(ctx)?;
        let ep = cap_create_endpoint(ctx.memory_base)
            .map_err(|_| "upcall: cap_create_endpoint failed")?;
        // Built now, so its drop deletes the endpoint whatever fails below.
        let handler = Self { ep, child };
        let served = cap_copy(ep, handler.child.cs, RIGHTS_EP_RECEIVE)
            .map_err(|_| "upcall: cap_copy of the endpoint failed")?;
        // SAFETY: `HANDLER_STACK` is a static stack, reached only through `addr_of!`.
        let stack = unsafe { ChildStack::top(core::ptr::addr_of!(HANDLER_STACK)) };
        // SAFETY: the stack is `HANDLER_STACK`, on which no other live thread
        // runs: one handler runs at a time.
        unsafe {
            spawn::configure_and_start_pinned(&handler.child, handler_entry, stack, served, cpu)
        }?;
        Ok(handler)
    }

    /// Bind `thread`'s upcall class to this handler.
    ///
    /// # Errors
    ///
    /// A fixed message when the bind is refused.
    pub fn serve(&self, thread: u64) -> TestResult
    {
        crate::bind_fault_handler_classes(thread, self.ep, BADGE, FAULT_CLASS_UPCALL)
            .map_err(|_| "upcall: bind of the upcall handler failed")
    }

    /// Post an upcall to a served `thread`, delivered at a syscall's return.
    ///
    /// # Errors
    ///
    /// The `thread_post_upcall` error code.
    #[expect(
        clippy::unused_self,
        reason = "a post is answered only while the handler it is borrowed from lives"
    )]
    pub fn post(&self, thread: u64) -> Result<(), i64>
    {
        thread_post_upcall(thread, 0, 0)
    }

    /// Upcalls delivered since the handler started. A count that has risen past
    /// a post says that post's upcall is no longer pending; its thread runs on
    /// once the handler's reply, made right after the count, reaches it.
    #[expect(
        clippy::unused_self,
        reason = "the count is that of the handler it is borrowed from"
    )]
    pub fn delivered(&self) -> u64
    {
        DELIVERED.load(Ordering::Acquire)
    }
}

impl Drop for UpcallHandler
{
    fn drop(&mut self)
    {
        // Best-effort: a guard has no caller to report to.
        let _ = cap_delete(self.ep);
    }
}

/// Handler: answer every upcall with `FAULT_REPLY_RESUME`. Any other message
/// is left unanswered, so the thread that sent it stays blocked and its cell's
/// bounded wait reports it. Exits when the receive fails; its cell ends it
/// otherwise.
extern "C" fn handler_entry(ep: u64) -> !
{
    while let Ok(msg) = syscall::raw_ipc_recv(ep)
    {
        if msg.label != FAULT_LABEL || msg.badge != BADGE || msg.regs[0] != FAULT_KIND_UPCALL
        {
            break;
        }
        DELIVERED.fetch_add(1, Ordering::AcqRel);
        if syscall::raw_ipc_reply(FAULT_REPLY_RESUME, 0, 0, &syscall::MsgRegs::default()).is_err()
        {
            break;
        }
    }
    thread_exit()
}

/// An endpoint whose upcalls wait for the cell: a thread it suspends stays
/// fault-blocked in its upcall's delivery until [`resume`](Self::resume). One
/// thread at a time is suspended through one of these. Dropping it deletes the
/// endpoint, which ends a delivery still waiting and lets the thread run on, so
/// a cell deletes its suspended thread first.
pub struct Suspender
{
    ep: u64,
}

impl Suspender
{
    /// Create the endpoint and bind `thread`'s upcall class to it.
    ///
    /// # Errors
    ///
    /// A fixed message naming the step that failed.
    pub fn new(ctx: &TestContext, thread: u64) -> Result<Self, &'static str>
    {
        let ep = cap_create_endpoint(ctx.memory_base)
            .map_err(|_| "upcall: cap_create_endpoint (suspender) failed")?;
        // Built now, so its drop deletes the endpoint when the bind fails.
        let suspender = Self { ep };
        crate::bind_fault_handler_classes(thread, ep, BADGE, FAULT_CLASS_UPCALL)
            .map_err(|_| "upcall: bind of the suspender failed")?;
        Ok(suspender)
    }

    /// Post an upcall to `thread`, delivered at any instruction, and wait
    /// until its registers read as those of a thread in a delivery
    /// (`THREAD_REGS_FAULT`). The delivery waits on the endpoint for
    /// [`receive`](Self::receive).
    ///
    /// # Errors
    ///
    /// A fixed message when the post is refused, the registers cannot be read,
    /// or the delivery does not come within the scaled [`SUSPEND_POLLS`].
    #[expect(
        clippy::unused_self,
        reason = "the thread stays suspended only while its suspender lives"
    )]
    pub fn suspend(&self, thread: u64) -> TestResult
    {
        thread_post_upcall(thread, 0, UPCALL_ANY_INSTRUCTION)
            .map_err(|_| "upcall: post of the suspending upcall failed")?;
        let mut word = [0u8; 8];
        for _ in 0..crate::scaled_polls(SUSPEND_POLLS)
        {
            match thread_read_regs(thread, 0, &mut word)
            {
                Ok(read) if read.held == THREAD_REGS_FAULT => return Ok(()),
                // Still blocked in the syscall the post cancels.
                Ok(_) => (),
                Err(e) if e == SyscallError::InvalidState as i64 => (),
                Err(_) => return Err("upcall: read of the suspended thread's registers failed"),
            }
            // A failed sleep only shortens the bound.
            let _ = thread_sleep(1);
        }
        Err("upcall: the suspending upcall was not delivered")
    }

    /// Receive the suspended thread's upcall, which makes this thread its
    /// handler: its registers can be written from here to
    /// [`resume`](Self::resume). Another receive by this thread in between
    /// ends the delivery, and the suspended thread runs on.
    ///
    /// # Errors
    ///
    /// A fixed message when the receive fails, or the message is not the upcall.
    pub fn receive(&self) -> TestResult
    {
        let msg = syscall::raw_ipc_recv(self.ep)
            .map_err(|_| "upcall: receive of the suspending upcall failed")?;
        if msg.label != FAULT_LABEL || msg.badge != BADGE || msg.regs[0] != FAULT_KIND_UPCALL
        {
            return Err("upcall: the suspender received something else than its upcall");
        }
        Ok(())
    }

    /// Answer the upcall [`receive`](Self::receive) took with
    /// `FAULT_REPLY_RESUME`: the thread runs on at its registers.
    ///
    /// # Errors
    ///
    /// A fixed message when the reply fails.
    #[expect(
        clippy::unused_self,
        reason = "the reply answers the upcall received on this suspender's endpoint"
    )]
    pub fn resume(&self) -> TestResult
    {
        syscall::raw_ipc_reply(FAULT_REPLY_RESUME, 0, 0, &syscall::MsgRegs::default())
            .map_err(|_| "upcall: reply to the suspending upcall failed")
    }
}

impl Drop for Suspender
{
    fn drop(&mut self)
    {
        // Best-effort: a guard has no caller to report to.
        let _ = cap_delete(self.ep);
    }
}
