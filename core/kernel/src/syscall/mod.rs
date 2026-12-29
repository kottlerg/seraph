// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/syscall/mod.rs

//! Kernel syscall dispatch.
//!
//! `dispatch` is called by the architecture's syscall entry stub (x86-64
//! `syscall_entry`, riscv64 `trap_entry` for an `ecall` from U-mode) with a
//! pointer to the current thread's [`TrapFrame`]. It reads the syscall number,
//! calls the appropriate handler, writes the return value back, and does the
//! syscall's exit work up to the frame restore, which the stub does.
//!
//! # Syscall ABI
//! The registers carrying the syscall number, arguments, and return value are
//! defined in core/kernel/docs/syscalls.md § Calling Convention.
//!
//! # Adding new syscalls
//! 1. Add the constant to `abi/syscall/src/lib.rs`, and raise
//!    `SYSCALL_NR_BOUND` there when the new number is at or above it.
//! 2. Add a handler function in the appropriate `syscall/` submodule.
//! 3. Add its line to the `cold` list of `syscall_handlers!` below, or to
//!    the `hot` list when it meets the criterion of
//!    core/kernel/docs/syscalls.md § Dispatch.

pub mod cap;
pub mod create;
pub mod entropy;
pub mod hw;
pub mod ipc;
pub mod klog;
mod long_call;
pub mod mem;
pub mod pmu;
pub mod sbi;
#[cfg(not(test))]
pub mod scratch;
pub mod sleep;
pub mod sysinfo;
pub mod thread;

use crate::arch::current::trap_frame::TrapFrame;
#[cfg(not(test))]
use crate::mm::paging::UserAccess;
#[cfg(not(test))]
use crate::uaccess::{RestartableError, UserCopyFault};
#[cfg(not(test))]
use syscall::SyscallError;

#[cfg(not(test))]
use syscall::{
    SYS_ASPACE_EXIT, SYS_ASPACE_HARVEST, SYS_ASPACE_HOLD, SYS_ASPACE_RELEASE, SYS_CAP_BIND_DEATH,
    SYS_CAP_BIND_SOLE_REFERENCE, SYS_CAP_CREATE, SYS_CAP_CREATE_THREAD, SYS_CAP_DELETE,
    SYS_CAP_DERIVE, SYS_CAP_INFO, SYS_CAP_MOVE, SYS_CAP_REVOKE, SYS_ENDPOINT_BADGE,
    SYS_ENDPOINT_IDENTIFY, SYS_ENTROPY_CONTRIBUTE, SYS_EVENT_POST, SYS_EVENT_RECV, SYS_GETRANDOM,
    SYS_IOPORT_BIND, SYS_IPC_CALL, SYS_IPC_RECV, SYS_IPC_REPLY, SYS_IPC_REPLY_RECV, SYS_IRQ_ACK,
    SYS_IRQ_MSG_ALLOC, SYS_IRQ_REGISTER, SYS_IRQ_REMAP, SYS_IRQ_ROUTE, SYS_KERNEL_LOG_BIND,
    SYS_KERNEL_LOG_READ, SYS_MEM_MAP, SYS_MEM_PROTECT, SYS_MEM_UNMAP, SYS_MEMORY_COPY,
    SYS_MEMORY_MERGE, SYS_MEMORY_SPLIT, SYS_MEMORY_WRITE, SYS_MEMORY_ZERO, SYS_MMIO_MAP,
    SYS_NOTIFICATION_SEND, SYS_NOTIFICATION_WAIT, SYS_PMU_BIND, SYS_PMU_CONFIGURE, SYS_POOL_DONATE,
    SYS_SBI_CALL, SYS_SYSTEM_INFO, SYS_SYSTEM_SLEEP, SYS_THREAD_EXIT, SYS_THREAD_GET_FAULT_HANDLER,
    SYS_THREAD_LIST_PAGES, SYS_THREAD_POST_UPCALL, SYS_THREAD_READ_MEM, SYS_THREAD_READ_REGS,
    SYS_THREAD_SET_AFFINITY, SYS_THREAD_SET_FAULT_HANDLER, SYS_THREAD_SET_PRIORITY,
    SYS_THREAD_SET_RUN_LIMIT, SYS_THREAD_SLEEP, SYS_THREAD_START, SYS_THREAD_WRITE_MEM,
    SYS_THREAD_WRITE_REGS, SYS_THREAD_YIELD, SYS_WAIT_SET_ADD, SYS_WAIT_SET_REMOVE,
    SYS_WAIT_SET_WAIT, SYSCALL_NR_BOUND,
};

// ── Syscall dispatch ──────────────────────────────────────────────────────────

/// Record a syscall's entry: the calling thread's `syscall_nr` stamp, this
/// CPU's stamp for the softlockup watchdog, and the thread's `trap_frame`.
///
/// Every entry from user mode at which the thread can be descheduled
/// publishes its live frame as the thread's `trap_frame` (see
/// core/kernel/docs/arch-interface.md § `trap_frame`); an interrupt or
/// exception taken since the last syscall may have pointed it at a frame
/// lower on the stack.
///
/// # Safety
/// Called from syscall entry with interrupts masked, with `frame` the live
/// frame on the calling thread's kernel stack.
#[cfg(not(test))]
unsafe fn stamp_syscall_entry(nr: u64, frame: *mut TrapFrame)
{
    // Null-guarded like every handler's own check rather than asserted: the
    // diagnostic stamp must never be the thing that faults.
    // SAFETY: kernel context with the scheduler initialised and interrupts
    // masked, so `current_tcb` reads this CPU's current thread.
    let tcb = unsafe { current_tcb() };
    crate::sched::note_cpu_syscall(nr);
    if tcb.is_null()
    {
        return;
    }
    // SAFETY: tcb is the running thread's live TCB (checked non-null above),
    // and the running thread alone writes its own `syscall_nr` after
    // configuration.
    unsafe {
        (*tcb)
            .syscall_nr
            .store(nr, core::sync::atomic::Ordering::Relaxed);
    }
    // SAFETY: tcb is the running thread's live TCB (checked non-null above),
    // and the running thread alone writes its own `trap_frame` after
    // configuration.
    unsafe {
        (*tcb)
            .trap_frame
            .store(frame, core::sync::atomic::Ordering::Relaxed);
    }
}

/// The calling thread's user register frame, as a syscall handler reaches it.
///
/// The frame lives on the thread's kernel stack and is published as its
/// `trap_frame`, through which other CPUs read and write it while the thread
/// is held off-CPU (`SYS_THREAD_READ_REGS` on a `Stopped` or `Blocked`
/// thread, `SYS_THREAD_WRITE_REGS` on a fault-blocked one,
/// `sched::with_held_frame`), including while the thread is blocked inside a
/// syscall. A `&mut TrapFrame` held by the handler across such a block would
/// be live during those foreign accesses. A `UserFrame` instead carries the raw frame pointer, and each
/// accessor derives a reference for that one access, which ends before the
/// accessor returns; no access spans a block, so the thread's own accesses
/// and the foreign ones never overlap (core/kernel/docs/arch-interface.md
/// § `trap_frame`).
#[derive(Clone, Copy)]
#[cfg(not(test))]
pub struct UserFrame(core::ptr::NonNull<TrapFrame>);

#[cfg(not(test))]
impl UserFrame
{
    /// Wrap the frame `dispatch` received.
    ///
    /// # Safety
    /// `frame` must be the running thread's valid frame on its kernel stack,
    /// valid for the whole syscall, and every access to it from this thread
    /// must go through the returned value.
    unsafe fn new(frame: *mut TrapFrame) -> Self
    {
        // SAFETY: frame is non-null and valid (contract).
        Self(unsafe { core::ptr::NonNull::new_unchecked(frame) })
    }

    /// The syscall number.
    fn syscall_nr(self) -> u64
    {
        // SAFETY: the frame is valid for the syscall (`new`'s contract), and
        // the shared reference lives only for this read, which no foreign
        // write overlaps: the thread is running, so no other CPU holds it.
        unsafe { (*self.0.as_ptr()).syscall_nr() }
    }

    /// The instruction pointer ([`TrapFrame::instruction_pointer`]).
    fn instruction_pointer(self) -> u64
    {
        // SAFETY: as for `syscall_nr`.
        unsafe { (*self.0.as_ptr()).instruction_pointer() }
    }

    /// Step the frame of a completed syscall past the syscall instruction,
    /// unless its instruction pointer, `at` at the syscall's entry, was
    /// rewritten since ([`TrapFrame::step_past_syscall`]).
    fn step_past_syscall(self, at: u64)
    {
        // SAFETY: as for `set_return`; the frame is read again after the
        // blocks that may have rewritten it, by this access alone.
        unsafe { (*self.0.as_ptr()).step_past_syscall(at) };
    }

    /// Syscall argument `n`.
    pub fn arg(self, n: usize) -> u64
    {
        // SAFETY: as for `syscall_nr`.
        unsafe { (*self.0.as_ptr()).arg(n) }
    }

    /// Write the primary return value.
    fn set_return(self, val: i64)
    {
        // SAFETY: as for `syscall_nr`; the exclusive reference lives only for
        // this write.
        unsafe { (*self.0.as_ptr()).set_return(val) };
    }

    /// Point the frame at the syscall instruction, so the return re-executes
    /// it, and return that instruction's address
    /// ([`TrapFrame::rewind_syscall`]).
    fn rewind_syscall(self) -> u64
    {
        // SAFETY: as for `set_return`.
        unsafe { (*self.0.as_ptr()).rewind_syscall() }
    }

    /// End the syscall as a continuation (core/kernel/docs/syscalls.md
    /// § Continued Syscalls): write each `(argument index, value)` pair of
    /// `rest` to the argument registers, so that they name what the call has
    /// left to do, and point the frame at the syscall instruction, so that the
    /// return to user mode re-executes it. The registers `rest` does not name,
    /// the syscall number's among them, stay as the thread entered with them.
    pub(crate) fn continue_call(self, rest: &[(usize, u64)]) -> Continuation
    {
        for &(n, value) in rest
        {
            // SAFETY: as for `set_return`.
            unsafe { (*self.0.as_ptr()).set_arg(n, value) };
        }
        self.rewind_syscall();
        Continuation(())
    }

    /// Undo [`rewind_syscall`](Self::rewind_syscall), whose result was `at`,
    /// unless the instruction pointer was rewritten since
    /// ([`TrapFrame::complete_rewound_syscall`]).
    fn complete_rewound_syscall(self, at: u64)
    {
        // SAFETY: as for `set_return`; the frame is read again after the
        // block that may have rewritten it, by this access alone.
        unsafe { (*self.0.as_ptr()).complete_rewound_syscall(at) };
    }

    /// The frame's address, to publish as the thread's `trap_frame`. Forms no
    /// reference to the frame.
    fn as_ptr(self) -> *mut TrapFrame
    {
        self.0.as_ptr()
    }

    /// Write the two-register IPC return (primary, secondary).
    pub fn set_ipc_return(self, primary: u64, label: u64)
    {
        // SAFETY: as for `set_return`.
        unsafe { (*self.0.as_ptr()).set_ipc_return(primary, label) };
    }

    /// Write the three-register return (primary, secondary, tertiary): rax,
    /// rdx, rsi on x86-64; a0, a1, a2 on RISC-V. `SYS_EVENT_RECV` returns an
    /// entry's payload and tag words through it.
    pub fn set_ipc_return_with_badge(self, primary: u64, label: u64, badge: u64)
    {
        // SAFETY: as for `set_return`.
        unsafe { (*self.0.as_ptr()).set_ipc_return_with_badge(primary, label, badge) };
    }

    /// Write the `SYS_IPC_CALL` return registers.
    pub fn set_ipc_call_return(self, primary: u64, reply_label: u64, counts: u64)
    {
        // SAFETY: as for `set_return`.
        unsafe { (*self.0.as_ptr()).set_ipc_call_return(primary, reply_label, counts) };
    }

    /// Write the `SYS_IPC_RECV` return registers.
    pub fn set_ipc_recv_return(self, primary: u64, label: u64, badge: u64, counts: u64)
    {
        // SAFETY: as for `set_return`.
        unsafe {
            (*self.0.as_ptr()).set_ipc_recv_return(primary, label, badge, counts);
        };
    }

    /// The message registers MR0..MR5 ([`TrapFrame::msg_regs`]).
    pub fn msg_regs(self) -> [u64; syscall::MSG_REGS_DATA_MAX]
    {
        // SAFETY: as for `syscall_nr`.
        unsafe { (*self.0.as_ptr()).msg_regs() }
    }

    /// Write `words` to the message registers from MR0 on
    /// ([`TrapFrame::set_msg_regs`]).
    pub fn set_msg_regs(self, words: &[u64])
    {
        // SAFETY: as for `set_return`.
        unsafe { (*self.0.as_ptr()).set_msg_regs(words) };
    }
}

/// What a handler that works in pieces returns: the call is done, or it
/// stopped between two pieces with its rest in the frame
/// ([`UserFrame::continue_call`]).
///
/// One word wide, so that a handler's `Result<Progress, SyscallError>` is
/// returned in two registers, as a plain handler's `Result<u64, _>` is:
/// as a byte-tagged enum it is returned through memory, which every mapping
/// syscall pays.
#[cfg(not(test))]
#[must_use]
#[repr(u64)]
pub(crate) enum Progress
{
    /// The call did all its work; it returns 0.
    Done,
    /// The call stopped between two pieces and is continued.
    Continued(Continuation),
}

/// The proof that a handler wrote its rest to the frame and pointed the frame
/// at the syscall instruction: only [`UserFrame::continue_call`] makes one.
#[cfg(not(test))]
pub(crate) struct Continuation(());

/// How a handler's call ends other than with a return value, as
/// [`dispatch`] reads it.
#[cfg(not(test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HandlerEnd
{
    /// The syscall fails with this error.
    Failed(SyscallError),
    /// A restartable handler's user copy faulted
    /// ([`RestartableError::Faulted`]).
    Faulted(UserCopyFault),
    /// A handler that works in pieces stopped between two of them
    /// ([`Progress::Continued`]).
    Continued,
}

#[cfg(not(test))]
impl From<RestartableError> for HandlerEnd
{
    fn from(e: RestartableError) -> Self
    {
        match e
        {
            RestartableError::Failed(e) => Self::Failed(e),
            RestartableError::Faulted(fault) => Self::Faulted(fault),
        }
    }
}

/// How a syscall leaves its frame, which decides its return work
/// ([`finish_syscall`]) and whether [`dispatch`] steps the frame past the
/// syscall instruction.
#[cfg(not(test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
enum SyscallExit
{
    /// The syscall completed: the frame holds its return value, and the
    /// thread continues past the syscall instruction.
    Complete,
    /// The syscall is re-executed: a fault handler resumed the thread after
    /// the syscall's user copy faulted, the frame's instruction pointer names
    /// the syscall instruction (or the address the handler wrote), and no
    /// return value was written (core/kernel/docs/syscalls.md § Restartable
    /// Syscalls).
    Restart,
    /// The syscall is continued: it stopped between two pieces of its work,
    /// the frame's argument registers name the rest and its instruction
    /// pointer the syscall instruction, and no return value was written
    /// (core/kernel/docs/syscalls.md § Continued Syscalls).
    Continue,
}

/// Syscall dispatcher: called by the architecture's syscall entry stub, with no
/// frame between them (x86-64 `syscall_entry`; riscv64 `trap_entry`, for an
/// `ecall` from U-mode), so a syscall's kernel side is one frame on both.
///
/// Reads the syscall number from `tf`, invokes the handler, and writes the
/// return value (or negative error code) back into `tf`, or, when a
/// restartable handler's user copy faulted and the thread's fault handler
/// resumed it, leaves the frame to re-execute the syscall
/// (`SyscallExit::Restart`), or, when a handler that works in pieces stopped
/// between two, leaves the frame its handler pointed at the rest of the call
/// (`SyscallExit::Continue`). Then the syscall's exit work, all of it but
/// the frame restore the stub makes: the return work (`finish_syscall`),
/// and, for a syscall that completed, the step of the frame past the syscall
/// instruction ([`TrapFrame::step_past_syscall`]; riscv64 `sepc += 4`,
/// nothing on x86-64, whose `rip` already names the next instruction). The
/// step follows the return work, whose delivery points (a run-limit fault, a
/// syscall-point upcall) hand the handler the instruction pointer the syscall
/// entered with (docs/fault-handling.md § Delivery points).
///
/// A number at or past [`SYSCALL_NR_BOUND`] is refused before either match,
/// and both read the number clamped as data (`nospec::mask_index_u64`), so a
/// mispredicted refusal selects the handler of number 0, never a jump-table
/// entry past a table (core/kernel/docs/capability-internals.md
/// § Speculative-Execution Hardening).
///
/// # Safety
/// `tf` must point to a valid, kernel-stack-resident [`TrapFrame`] for the
/// currently running thread. The caller must have already switched to the
/// kernel stack.
#[cfg(not(test))]
pub unsafe extern "C" fn dispatch(tf: *mut TrapFrame)
{
    crate::arch::current::cpu::debug_assert_kernel_entry_flags();
    let frame = tf;
    // SAFETY: caller guarantees tf is the running thread's valid frame for
    // the whole syscall. The handlers reach it only through `UserFrame`,
    // whose accesses each end before the next statement, so no reference to
    // the frame lives across a block, while other paths access the frame
    // through the published `trap_frame` (core/kernel/docs/arch-interface.md
    // § `trap_frame`).
    let tf = unsafe { UserFrame::new(tf) };

    let nr = tf.syscall_nr();
    let entry_ip = tf.instruction_pointer();
    // SAFETY: syscall entry with interrupts masked, on the caller's kernel
    // stack; `frame` is its live frame.
    unsafe { stamp_syscall_entry(nr, frame) };

    let ret = if nr >= SYSCALL_NR_BOUND
    {
        Err(HandlerEnd::Failed(SyscallError::UnknownSyscall))
    }
    else
    {
        dispatch_in_range(
            crate::arch::nospec::mask_index_u64(nr, SYSCALL_NR_BOUND),
            tf,
        )
    };

    let ret = match ret
    {
        Ok(v) => Ok(v),
        Err(HandlerEnd::Failed(e)) => Err(e),
        // SAFETY: `tf` wraps the running thread's live frame, and no lock is
        // held: every handler has returned.
        Err(HandlerEnd::Faulted(fault)) => match unsafe { deliver_copy_fault(tf, fault) }
        {
            SyscallExit::Restart =>
            {
                // SAFETY: syscall context on the caller's kernel stack with
                // interrupts disabled; the frame is left to re-execute.
                unsafe { finish_syscall(SyscallExit::Restart) };
                return;
            }
            SyscallExit::Complete | SyscallExit::Continue => Err(SyscallError::InvalidAddress),
        },
        Err(HandlerEnd::Continued) =>
        {
            // SAFETY: syscall context on the caller's kernel stack with
            // interrupts disabled; the handler left the frame naming the
            // rest of the call and the syscall instruction.
            unsafe { finish_syscall(SyscallExit::Continue) };
            return;
        }
    };

    let ret_val = match ret
    {
        Ok(v) => v.cast_signed(),
        Err(e) => e as i64,
    };

    tf.set_return(ret_val);
    // SAFETY: syscall context on the caller's kernel stack with interrupts
    // disabled; the frame holds the return value.
    unsafe { finish_syscall(SyscallExit::Complete) };
    tf.step_past_syscall(entry_ip);
}

/// Deliver the fault of a restartable syscall's user copy to the calling
/// thread's fault handler, as the fault a user-mode access at `fault.va` would
/// raise from the syscall instruction (docs/fault-handling.md § Kernel Copies).
///
/// Returns [`SyscallExit::Restart`] when the handler resumes the thread: the
/// frame then names the syscall instruction, or the address the handler wrote,
/// and the syscall re-executes with the frame's argument registers, which no
/// restartable handler writes. Returns [`SyscallExit::Complete`] when the fault
/// is unhandled — no handler bound, the handler declined or forwarded, or the
/// delivery was cancelled — and the syscall then fails with `InvalidAddress`, the outcome
/// the copy has with no handler bound.
///
/// # Safety
/// `tf` wraps the running thread's live syscall frame; no lock is held.
#[cfg(not(test))]
unsafe fn deliver_copy_fault(tf: UserFrame, fault: UserCopyFault) -> SyscallExit
{
    // SAFETY: syscall context; current_tcb reads this CPU's running thread.
    let tcb = unsafe { current_tcb() };
    // SAFETY: tcb is the running thread; has_handler only reads its atomic
    // binding.
    if tcb.is_null() || !unsafe { crate::ipc::fault::has_handler(tcb, syscall::FAULT_KIND_VM) }
    {
        return SyscallExit::Complete;
    }
    let syscall_ip = tf.rewind_syscall();
    let mut access = if fault.write
    {
        UserAccess::Store
    }
    else
    {
        UserAccess::Load
    }
    .fault_access_bit();
    // SAFETY: kernel mode in the faulting thread's context, its tables active
    // and interrupts off, as syscall entry left them.
    if unsafe { crate::arch::current::paging::copy_fault_present(fault.va) }
    {
        access |= syscall::FAULT_ACCESS_PRESENT;
    }
    let info = crate::ipc::fault::FaultInfo {
        kind: syscall::FAULT_KIND_VM,
        d1: fault.va,
        d2: access,
        ip: syscall_ip,
    };
    // SAFETY: tcb is the running thread; the frame it publishes is the one the
    // handler's register syscalls act on while it is fault-blocked (the syscall
    // entry published it already; republished as the trap paths do).
    unsafe {
        (*tcb)
            .trap_frame
            .store(tf.as_ptr(), core::sync::atomic::Ordering::Relaxed);
    }
    // SAFETY: a handler is bound (checked; a binding cleared since is the
    // dispatcher's own unhandled outcome), the published frame is live, and no
    // lock is held.
    let outcome = unsafe { crate::ipc::fault::copy_fault_dispatch(tcb, &info) };
    if outcome == crate::ipc::fault::FaultOutcome::Resume
    {
        return SyscallExit::Restart;
    }
    tf.complete_rewound_syscall(syscall_ip);
    SyscallExit::Complete
}

/// The dispatcher's return work, run after the frame holds what the thread
/// resumes with. One load and one branch on this CPU's
/// return-work word for every kind of work a syscall's return owes
/// (`percpu::return_work::AT_SYSCALL`; core/kernel/docs/scheduling-internals.md
/// § Return Work), [`finish_syscall_work`] only when a bit is set, and the
/// store that marks the thread out of its syscall.
///
/// # Safety
/// Syscall context on the caller's kernel stack with interrupts disabled.
#[cfg(not(test))]
unsafe fn finish_syscall(exit: SyscallExit)
{
    use crate::percpu::return_work::AT_SYSCALL;
    // SAFETY: syscall context on a CPU whose per-CPU pointer is installed.
    if unsafe { crate::percpu::return_work_pending() } & AT_SYSCALL != 0
    {
        // SAFETY: the caller's contract.
        unsafe { finish_syscall_work(exit) };
    }
    else
    {
        // SAFETY: syscall context; the caller is this CPU's running thread.
        unsafe { leave_syscall() };
    }
}

/// Mark the running thread out of its syscall: `syscall_nr` reads
/// `u64::MAX` from here until its next syscall entry.
///
/// # Safety
/// Syscall context; the caller is this CPU's running thread.
#[cfg(not(test))]
#[inline]
unsafe fn leave_syscall()
{
    // SAFETY: kernel context with the scheduler initialised.
    let tcb = unsafe { current_tcb() };
    if !tcb.is_null()
    {
        // SAFETY: tcb is the running thread's live TCB (checked non-null),
        // and the running thread alone writes its own `syscall_nr`.
        unsafe {
            (*tcb)
                .syscall_nr
                .store(u64::MAX, core::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// [`finish_syscall`]'s out-of-line path, which a set return-work bit sends
/// the return to: take this CPU's bits, then every check of the syscall's
/// return in full, each deciding from its own state; again on the CPU the
/// thread returns on after a preemption, while its bits are set
/// (`sched::run_return_work`).
///
/// The checks, in order: the self-teardown epilogue, where a live thread
/// drains the sole-reference posts, and a thread found `Exited` (before or
/// after the drain) reschedules away and never returns to userspace
/// (core/kernel/docs/thread-lifecycle-and-sleep.md § Self-teardown); the caller's changed counter-read grant and priority
/// (`perfmon::sync_grant`, `sched::apply_changed_level`); the syscall delivery
/// point of a pending upcall
/// (docs/fault-handling.md § Asynchronous Upcalls); the store that marks the
/// thread out of its syscall; the departure of a thread marked to leave its
/// CPU, for a `STOPPED` that a continued call posted
/// (`sched::leave_if_marked`); and the wake preemption of a thread linked on
/// this CPU above the caller (core/kernel/docs/scheduler.md § Wake
/// Preemption). The delivery of a pending run-limit fault precedes the upcall
/// delivery point (core/kernel/docs/scheduler.md § Run Limit). A restarted
/// syscall is not a delivery point: its frame holds its arguments for the
/// re-execution, whose own return delivers, so the run-limit and upcall bits
/// it took are posted again. A continued syscall is one: its frame names the
/// syscall instruction and the rest of the call, so a handler that resumes
/// the thread resumes the call (docs/fault-handling.md § Delivery points).
///
/// # Safety
/// As for [`finish_syscall`].
#[cfg(not(test))]
#[cold]
#[inline(never)]
unsafe fn finish_syscall_work(exit: SyscallExit)
{
    use crate::percpu::return_work::{
        AT_SYSCALL, LEVEL, PMU_GRANT, RUN_LIMIT, SOLE_REF, STOPPED, UPCALL_ANY, UPCALL_SYSCALL,
    };
    let mut deliveries_taken = 0;
    crate::sched::run_return_work(
        // SAFETY: syscall context with interrupts disabled, on the CPU the
        // thread runs on at each take.
        || unsafe { crate::percpu::take_return_work(AT_SYSCALL) },
        |work| {
            deliveries_taken |= work & (RUN_LIMIT | UPCALL_SYSCALL | UPCALL_ANY);
            // Interrupts are disabled (a teardown in the drain re-enables them
            // only with preemption disabled), so this CPU and its `current` are
            // stable across both checks.
            // SAFETY: the caller is the thread running on this CPU, which it
            // cannot leave with interrupts disabled, and holds no scheduler
            // lock.
            if !unsafe { crate::sched::running_thread_stopped() }
            {
                // SAFETY: the running thread is alive (not stopped, checked
                // above) and on its own kernel stack, with no lock held.
                unsafe { crate::cap::sole_reference::drain() };
            }
            // SAFETY: as for the check above; the drain returns with this CPU
            // and its `current` unchanged.
            if unsafe { crate::sched::running_thread_stopped() }
            {
                // The drain did not run for a stopped thread, and the take
                // cleared the bit that owes it, so post it again for this CPU's
                // next return.
                let owed = work & SOLE_REF;
                if owed != 0
                {
                    // SAFETY: syscall context with interrupts disabled.
                    unsafe { crate::percpu::post_return_work(owed) };
                }
                // SAFETY: syscall context on the caller's valid kernel stack.
                unsafe { crate::sched::schedule(crate::sched::Requeue::IfRunnable) };
                crate::arch::current::cpu::halt_loop();
            }
            if work & PMU_GRANT != 0
            {
                // SAFETY: a return to user mode with interrupts disabled and
                // no lock held.
                unsafe { crate::perfmon::sync_grant() };
            }
            if work & LEVEL != 0
            {
                // SAFETY: a return to user mode with interrupts disabled.
                unsafe { crate::sched::apply_changed_level() };
            }
            if exit != SyscallExit::Restart
            {
                // Only a pass that took RUN_LIMIT looks for a run-limit
                // fault: every producer of a pending fault posts the bit, and
                // a restarted syscall's return posts it again below.
                if work & RUN_LIMIT != 0
                {
                    // SAFETY: syscall context on the caller's kernel stack,
                    // the frame holding the syscall's result or a continued
                    // call's rest, no lock held and interrupts disabled.
                    unsafe { crate::sched::run_limit::deliver_at_syscall() };
                }
                // SAFETY: as for the delivery above.
                unsafe { crate::ipc::upcall::deliver_at_syscall() };
            }
            // SAFETY: syscall context; the caller is the running thread.
            unsafe { leave_syscall() };
            // A live thread with STOPPED taken: a call whose work the caller
            // sizes (a direct-map store or a mapping call, continued) ended
            // for its mark to leave the CPU, which the return makes here.
            // SAFETY: syscall context on the caller's kernel stack, the frame
            // holding what the thread resumes with, no lock held and
            // interrupts disabled.
            if work & STOPPED != 0 && unsafe { crate::sched::leave_if_marked() }
            {
                return true;
            }
            // SAFETY: as for the leave above.
            unsafe { crate::sched::preempt_if_outranked() }
        },
    );
    if exit == SyscallExit::Restart && deliveries_taken != 0
    {
        // SAFETY: syscall context with interrupts disabled.
        unsafe { crate::percpu::post_return_work(deliveries_taken) };
    }
}

/// The result of one handler call in `dispatch_in_range`: a plain handler's
/// error as [`HandlerEnd::Failed`], a restartable handler's as its
/// [`RestartableError`] reads, a continuing handler's [`Progress::Done`] as
/// the return value 0 and [`Progress::Continued`] as
/// [`HandlerEnd::Continued`], and a restartable continuing handler's
/// [`Progress`] as a continuing one's and its error as a restartable one's.
#[cfg(not(test))]
macro_rules! handler_result {
    (restartable $call:expr) => {
        $call.map_err(HandlerEnd::from)
    };
    (plain $call:expr) => {
        $call.map_err(HandlerEnd::Failed)
    };
    (continuing $call:expr) => {
        match $call
        {
            Ok(Progress::Done) => Ok(0),
            Ok(Progress::Continued(_)) => Err(HandlerEnd::Continued),
            Err(e) => Err(HandlerEnd::Failed(e)),
        }
    };
    (restartable_continuing $call:expr) => {
        match $call
        {
            Ok(Progress::Done) => Ok(0),
            Ok(Progress::Continued(_)) => Err(HandlerEnd::Continued),
            Err(e) => Err(HandlerEnd::from(e)),
        }
    };
}

/// The syscall handlers, one `number => kind handler` line each, in two
/// lists (core/kernel/docs/syscalls.md § Dispatch): `hot`, matched in
/// `dispatch_in_range`, and `cold`, matched in `dispatch_cold`, which
/// `dispatch_in_range` calls for every other number. A third list, `vacant`,
/// names the numbers below the bound that no syscall has: `dispatch_cold`
/// refuses them. The three lists together define the build-time check of the
/// numbers ([`check_syscall_numbers`]).
/// The arm of a syscall that [`resets_run_count`] names sets the caller's
/// run-limit count to zero before its handler runs; the test is evaluated at
/// build time, so no other arm carries it.
#[cfg(not(test))]
macro_rules! syscall_handlers {
    (
        hot { $($hnr:ident => $hkind:ident $hhandler:path,)* }
        cold { $($cnr:ident => $ckind:ident $chandler:path,)* }
        vacant { $($vnr:literal,)* }
    ) => {
        /// Call the handler of `nr`, which [`dispatch`] has refused past
        /// [`SYSCALL_NR_BOUND`] and clamped as data: a hot syscall's here, any
        /// other's in [`dispatch_cold`]. Each handler is a direct call, its
        /// result read by its kind ([`handler_result`]).
        ///
        /// The `match` holds the hot arms alone, so its compares and its
        /// blocks depend on the hot numbers, not on how many syscalls exist.
        #[inline(always)]
        fn dispatch_in_range(nr: u64, tf: UserFrame) -> Result<u64, HandlerEnd>
        {
            match nr
            {
                $($hnr => {
                    if const { resets_run_count($hnr) }
                    {
                        // SAFETY: syscall context on a CPU whose per-CPU
                        // pointer is installed (dispatch's contract).
                        unsafe { crate::sched::run_limit::reset_current() };
                    }
                    handler_result!($hkind $hhandler(tf))
                },)*
                _ => dispatch_cold(nr, tf),
            }
        }

        /// Call the handler of cold syscall `nr`, clamped as for
        /// [`dispatch_in_range`]. Out of line, so that the cold arms shape
        /// neither the hot syscalls' compares nor their blocks' layout.
        #[cold]
        #[inline(never)]
        fn dispatch_cold(nr: u64, tf: UserFrame) -> Result<u64, HandlerEnd>
        {
            match nr
            {
                $($cnr => {
                    if const { resets_run_count($cnr) }
                    {
                        // SAFETY: syscall context on a CPU whose per-CPU
                        // pointer is installed (dispatch's contract).
                        unsafe { crate::sched::run_limit::reset_current() };
                    }
                    handler_result!($ckind $chandler(tf))
                },)*
                _ => Err(HandlerEnd::Failed(SyscallError::UnknownSyscall)),
            }
        }

        const _: () =
            check_syscall_numbers(&[$($hnr,)* $($cnr,)* $($vnr),*], SYSCALL_NR_BOUND);
    };
}

#[cfg(not(test))]
syscall_handlers! {
    hot {
        SYS_IPC_CALL => plain ipc::sys_ipc_call,
        SYS_IPC_REPLY => plain ipc::sys_ipc_reply,
        SYS_IPC_RECV => plain ipc::sys_ipc_recv,
        SYS_NOTIFICATION_SEND => plain ipc::sys_notification_send,
        SYS_NOTIFICATION_WAIT => plain ipc::sys_notification_wait,
        SYS_EVENT_POST => plain ipc::sys_event_post,
        SYS_EVENT_RECV => plain ipc::sys_event_recv,
        SYS_THREAD_YIELD => plain sys_yield,
        SYS_WAIT_SET_WAIT => plain ipc::sys_wait_set_wait,
        SYS_SYSTEM_INFO => plain sysinfo::sys_system_info,
        SYS_IPC_REPLY_RECV => plain ipc::sys_ipc_reply_recv,
    }
    cold {
        SYS_CAP_CREATE => plain create::sys_cap_create,
        SYS_POOL_DONATE => plain create::sys_pool_donate,
        SYS_CAP_CREATE_THREAD => plain cap::sys_cap_create_thread,
        SYS_CAP_DERIVE => plain cap::sys_cap_derive,
        SYS_CAP_DELETE => continuing cap::sys_cap_delete,
        SYS_CAP_REVOKE => plain cap::sys_cap_revoke,
        SYS_CAP_MOVE => plain cap::sys_cap_move,
        SYS_MEM_MAP => continuing mem::sys_mem_map,
        SYS_MEM_UNMAP => continuing mem::sys_mem_unmap,
        SYS_MEM_PROTECT => continuing mem::sys_mem_protect,
        SYS_MEMORY_SPLIT => plain mem::sys_memory_split,
        SYS_MEMORY_MERGE => plain mem::sys_memory_merge,
        SYS_THREAD_START => plain thread::sys_thread_start,
        SYS_THREAD_SET_PRIORITY => plain thread::sys_thread_set_priority,
        SYS_THREAD_SET_AFFINITY => plain thread::sys_thread_set_affinity,
        SYS_THREAD_READ_REGS => restartable thread::sys_thread_read_regs,
        SYS_THREAD_WRITE_REGS => restartable thread::sys_thread_write_regs,
        SYS_THREAD_READ_MEM => restartable thread::sys_thread_read_mem,
        SYS_THREAD_WRITE_MEM => restartable thread::sys_thread_write_mem,
        SYS_THREAD_SET_FAULT_HANDLER => plain thread::sys_thread_set_fault_handler,
        SYS_THREAD_GET_FAULT_HANDLER => plain thread::sys_thread_get_fault_handler,
        SYS_THREAD_POST_UPCALL => plain thread::sys_thread_post_upcall,
        SYS_THREAD_EXIT => plain sys_exit,
        SYS_ASPACE_EXIT => plain sys_aspace_exit,
        SYS_GETRANDOM => restartable entropy::sys_getrandom,
        SYS_WAIT_SET_ADD => plain ipc::sys_wait_set_add,
        SYS_WAIT_SET_REMOVE => plain ipc::sys_wait_set_remove,
        SYS_IRQ_ACK => plain hw::sys_irq_ack,
        SYS_IRQ_REGISTER => plain hw::sys_irq_register,
        SYS_MMIO_MAP => continuing hw::sys_mmio_map,
        SYS_IOPORT_BIND => plain hw::sys_ioport_bind,
        SYS_SBI_CALL => plain sbi::sys_sbi_call,
        SYS_THREAD_SLEEP => plain sys_thread_sleep,
        SYS_CAP_INFO => plain cap::sys_cap_info,
        SYS_IRQ_MSG_ALLOC => plain hw::sys_irq_msg_alloc,
        SYS_IRQ_ROUTE => plain hw::sys_irq_route,
        SYS_IRQ_REMAP => plain hw::sys_irq_remap,
        SYS_ENTROPY_CONTRIBUTE => restartable entropy::sys_entropy_contribute,
        SYS_ASPACE_HARVEST => restartable mem::sys_aspace_harvest,
        SYS_THREAD_LIST_PAGES => restartable thread::sys_thread_list_pages,
        SYS_ENDPOINT_BADGE => plain cap::sys_endpoint_badge,
        SYS_ASPACE_HOLD => plain mem::sys_aspace_hold,
        SYS_ASPACE_RELEASE => plain mem::sys_aspace_release,
        SYS_ENDPOINT_IDENTIFY => plain cap::sys_endpoint_identify,
        SYS_CAP_BIND_DEATH => plain sys_cap_bind_death,
        SYS_CAP_BIND_SOLE_REFERENCE => plain cap::sys_cap_bind_sole_reference,
        SYS_KERNEL_LOG_READ => restartable klog::sys_kernel_log_read,
        SYS_KERNEL_LOG_BIND => plain klog::sys_kernel_log_bind,
        SYS_THREAD_SET_RUN_LIMIT => plain thread::sys_thread_set_run_limit,
        SYS_MEMORY_ZERO => continuing mem::sys_memory_zero,
        SYS_PMU_CONFIGURE => plain pmu::sys_pmu_configure,
        SYS_PMU_BIND => plain pmu::sys_pmu_bind,
        SYS_MEMORY_WRITE => restartable_continuing mem::sys_memory_write,
        SYS_MEMORY_COPY => continuing mem::sys_memory_copy,
        SYS_SYSTEM_SLEEP => plain sleep::sys_system_sleep,
    }
    vacant { 9, 11, 12, 13, 20, 23, 24, 41, 42, 45, 48, 49, 51, 52, 53, 57, 59, 68, 70, 80, }
}

/// Whether entry to syscall `nr` sets the caller's run-limit count to zero:
/// every syscall that can block, whether or not it then blocks, and
/// `SYS_THREAD_YIELD` (core/kernel/docs/scheduler.md § Run Limit). A new
/// syscall that can block joins this list.
#[must_use]
pub const fn resets_run_count(nr: u64) -> bool
{
    matches!(
        nr,
        syscall::SYS_IPC_CALL
            | syscall::SYS_IPC_RECV
            | syscall::SYS_IPC_REPLY_RECV
            | syscall::SYS_NOTIFICATION_WAIT
            | syscall::SYS_EVENT_RECV
            | syscall::SYS_WAIT_SET_WAIT
            | syscall::SYS_THREAD_SLEEP
            | syscall::SYS_THREAD_YIELD
    )
}

/// Check the numbers of the syscall handler list against `bound`
/// (`SYSCALL_NR_BOUND`): each is below it, and each number below it appears
/// once, with a handler or as vacant.
///
/// # Panics
/// When a number is at or past `bound`, appears twice, or, below `bound`, is
/// missing; in the `const` item `syscall_handlers!` defines that is a build
/// error.
#[expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "evaluated at build time, where `.get` and iterators are unavailable in a \
              `const fn` and a panic is a build error: `i` stays below `numbers.len()`, and \
              `nr` below `bound`"
)]
const fn check_syscall_numbers(numbers: &[u64], bound: u64)
{
    let mut i = 0;
    while i < numbers.len()
    {
        assert!(numbers[i] < bound, "syscall number at or past its bound");
        i += 1;
    }
    let mut nr = 0;
    while nr < bound
    {
        let mut count = 0;
        let mut i = 0;
        while i < numbers.len()
        {
            if numbers[i] == nr
            {
                count += 1;
            }
            i += 1;
        }
        assert!(
            count != 0,
            "syscall number below its bound neither handled nor vacant"
        );
        assert!(count == 1, "syscall number listed twice");
        nr += 1;
    }
}

// ── Thread syscall handlers ───────────────────────────────────────────────────

/// `SYS_THREAD_YIELD` (21): voluntarily yield the CPU.
#[cfg(not(test))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "all dispatch arms must return Result<u64, SyscallError>; signature is fixed"
)]
fn sys_yield(_tf: UserFrame) -> Result<u64, SyscallError>
{
    // SAFETY: called from syscall handler on a valid kernel stack.
    // Requeue::Always: thread is voluntarily yielding but should remain runnable.
    unsafe {
        crate::sched::schedule(crate::sched::Requeue::Always);
    }
    Ok(0)
}

/// `SYS_THREAD_EXIT` (22): terminate the calling thread.
///
/// Marks the current thread as `Exited` and calls `schedule()` to switch
/// to the next runnable thread. The exited thread is never re-enqueued.
///
/// Its kernel stack and TCB are freed by `dealloc_object(Thread)` when its
/// last capability is deleted (procmgr's cap-revoke teardown, for process
/// threads).
#[cfg(not(test))]
fn sys_exit(_tf: UserFrame) -> Result<u64, SyscallError>
{
    // SAFETY: current_tcb() returns current thread; interrupt context ensures it is set.
    let tcb = unsafe { current_tcb() };
    if !tcb.is_null()
    {
        // Commit Exited under the thread's sched_lock and this CPU's
        // scheduler lock, so a concurrent dealloc on another CPU observes a
        // coherent state and the local schedule() below sees the Exited
        // skip-bit. The reason (0 = clean exit) is written in the same hold. A refusal means the thread was
        // already torn down: an object-teardown stop recorded `EXIT_KILLED`,
        // or a `dealloc_object(Thread)` committed `Exited`. This path still
        // posts its own reason below (no death walk posts `EXIT_KILLED`; see
        // the ABI constant), so after a teardown stop only the retained value
        // says killed.
        // SAFETY: tcb validated non-null.
        let _ = unsafe { crate::sched::exit_current(tcb, 0) };

        // Post death notification if bound (exit_reason 0 = clean exit).
        // SAFETY: tcb is valid; post_death_notification handles null eq check.
        // No lock is held, and a syscall may take interrupts. The walk takes interrupts between batches
        // of observers with preemption disabled, so the thread stays on this
        // CPU until the schedule below.
        unsafe {
            crate::sched::post_death_notification(tcb, 0);
        }
    }
    // Switch to the next runnable thread. The exited thread must not be
    // re-enqueued.
    // SAFETY: called from syscall handler on a valid kernel stack.
    unsafe {
        crate::sched::schedule(crate::sched::Requeue::IfRunnable);
    }
    // schedule() returns here if the same thread is re-selected (shouldn't
    // happen for an Exited thread, but halt as a safety net).
    crate::arch::current::cpu::halt_loop();
}

/// `SYS_ASPACE_EXIT` (54): end the caller's address space with an exit code.
///
/// Encodes `arg0` via [`syscall::encode_exit_code`] into the voluntary range
/// `[0, EXIT_FAULT_BASE)` and makes it the address space's terminal end and
/// the calling thread's exit reason, whichever thread of the space calls it:
/// the reason is recorded on the address space before the thread's `Exited`
/// commit (first end wins, a terminal fault's included), then posted to the
/// calling thread's death observers and, when this is the space's first end,
/// to the address space's death observers — procmgr's, through which it reaps
/// the process with this reason, and a supervisor's. The order is the
/// terminal-fault path's ([`crate::sched::record_aspace_end`]), and like it
/// this schedules away right after the posts, with no further dereference of
/// the thread or its address space: interrupts stay masked from the record to
/// the posts, and the posts take interrupts only between batches of observers
/// with preemption disabled (`sched::post_death_walk`), so the thread stays on
/// its CPU and the address space's teardown, which waits until every bound
/// thread runs on no CPU, cannot take the observer chain the post walks.
///
/// The kernel stops only the calling thread and has no notion of a main
/// thread; sibling threads and the process's resources are torn down by
/// procmgr once it observes the end (docs/process-lifecycle.md § Exit reason
/// and § Process Death).
#[cfg(not(test))]
#[expect(
    clippy::cast_possible_truncation,
    reason = "arg0 carries a u32 exit code zero-extended to u64 by the `process_exit` wrapper; \
              truncating back to u32 is the intended decode"
)]
fn sys_aspace_exit(tf: UserFrame) -> Result<u64, SyscallError>
{
    let reason = syscall::encode_exit_code(tf.arg(0) as u32);
    // SAFETY: current_tcb() returns current thread; interrupt context ensures it is set.
    let tcb = unsafe { current_tcb() };
    if !tcb.is_null()
    {
        // Record the address space's terminal end before the `Exited`
        // commit, so a holder that reads the thread `Exited` also reads the
        // space ended (core/kernel/docs/syscalls.md § `SYS_CAP_INFO`); its
        // observers are posted below.
        // SAFETY: tcb validated non-null.
        let aspace = unsafe { (*tcb).address_space };
        // SAFETY: address_space may be null, which record_aspace_end
        // handles; no death_lock is held.
        let aspace_post = unsafe { crate::sched::record_aspace_end(aspace, reason) };

        // Commit Exited (see sys_exit); the reason is written in the same
        // hold. A refusal means the thread was
        // already torn down: an object-teardown stop recorded `EXIT_KILLED`,
        // or a `dealloc_object(Thread)` committed `Exited`. The posts below
        // still carry this path's own reason (no death walk posts
        // `EXIT_KILLED`).
        // SAFETY: tcb validated non-null.
        let _ = unsafe { crate::sched::exit_current(tcb, reason) };

        // Notify the calling thread's observers (a supervisor that bound the
        // thread; procmgr's per-thread observer of a main thread).
        // SAFETY: tcb is valid; post_death_notification handles null eq check.
        // No lock is held, and a syscall may take interrupts. The walk takes interrupts between batches
        // of observers with preemption disabled, so the thread stays on this
        // CPU until the schedule below.
        unsafe {
            crate::sched::post_death_notification(tcb, reason);
        }

        // Notify the address-space observers recorded above, so procmgr
        // reaps the whole process whichever thread exited.
        // SAFETY: aspace_post comes from this path's record, and the thread
        // has stayed on this CPU since (interrupts masked, then the windows of
        // the post above, with preemption disabled); it is now Exited and no
        // lock is held. Its walk takes interrupts the same way.
        unsafe {
            crate::sched::post_aspace_death_notification(&aspace_post);
        }
    }
    // Switch to the next runnable thread. The exited thread must not be
    // re-enqueued.
    // SAFETY: called from syscall handler on a valid kernel stack.
    unsafe {
        crate::sched::schedule(crate::sched::Requeue::IfRunnable);
    }
    // schedule() returns here if the same thread is re-selected (shouldn't
    // happen for an Exited thread, but halt as a safety net).
    crate::arch::current::cpu::halt_loop();
}

// ── SYS_THREAD_SLEEP ─────────────────────────────────────────────────────────

/// `SYS_THREAD_SLEEP` (46): sleep the calling thread for `arg0` milliseconds.
///
/// The thread is added to its CPU's sleep list and removed from the run queue.
/// The timer tick handler wakes it when `current_tick() >= deadline`.
#[cfg(not(test))]
fn sys_thread_sleep(tf: UserFrame) -> Result<u64, SyscallError>
{
    let ms = tf.arg(0);
    if ms == 0
    {
        return Ok(0);
    }

    let deadline = crate::sched::sleep_deadline_after_ms(ms);

    // SAFETY: current_tcb() returns this CPU's running thread.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }

    // Open the park episode before the thread can become Blocked-claimable.
    // SAFETY: tcb is the running caller, not yet claimable.
    unsafe { crate::sched::thread::open_park_episode(tcb) };

    // Set before the park commit: from the commit on, a cancellation
    // (`cancel_ipc_block` under sched_lock) can clear it, and the add below
    // then refuses.
    // SAFETY: tcb validated non-null; it is this CPU's running thread, not
    // yet claimable.
    unsafe { crate::sched::arm_sleep_deadline(tcb, deadline) };

    // Commit Running→Blocked under the per-TCB sched_lock (the authoritative
    // serializer for the Scheduling field group). A sleep has no IPC source, so
    // ipc_state stays None. A refusal means a concurrent exit won, a pending
    // upcall refused the park, or a wake was deposited (refuse-to-park):
    // abandon the sleep. SAFETY: tcb is this CPU's current (running) thread.
    let committed = unsafe {
        crate::sched::commit_blocked_under_local_lock(
            tcb,
            crate::sched::thread::IpcThreadState::None,
            core::ptr::null_mut(),
        )
    };
    match committed
    {
        crate::sched::ParkCommit::Committed =>
        {}
        crate::sched::ParkCommit::RefusedWake =>
        {
            // Stray coalesced wake; no sleep-list entry was added and the
            // thread stays runnable — report the (zero-length) sleep done.
            // SAFETY: tcb valid; never parked, so no canceller targets it.
            unsafe {
                (*tcb)
                    .sleep_deadline
                    .store(0, core::sync::atomic::Ordering::Relaxed);
            }
            return Ok(0);
        }
        crate::sched::ParkCommit::RefusedCancel =>
        {
            // A teardown won against the park, or a pending upcall refused it.
            // Deschedule in place (the requeue denylist drops an Exited
            // thread; a thread the upcall left Running is requeued). Nothing
            // rewrites the trap frame after the resume, so the direct error
            // return survives to userspace, and the upcall is delivered at
            // that return.
            // SAFETY: tcb valid; no sleep-list entry was added.
            unsafe {
                (*tcb)
                    .sleep_deadline
                    .store(0, core::sync::atomic::Ordering::Relaxed);
            }
            // SAFETY: called from syscall context on a valid kernel stack.
            unsafe { crate::sched::schedule(crate::sched::Requeue::IfRunnable) };
            return Err(SyscallError::Interrupted);
        }
    }

    // A refusal means a teardown cancelled the park between the commit and
    // the add, stamped it INTERRUPTED, and commits Exited, or an upcall's
    // cancel did, whose poster then wakes the thread
    // Ready; schedule() below deschedules the thread (or finds it woken) and
    // the resume takes that stamp. The list has no capacity, so no other
    // refusal exists.
    // SAFETY: tcb is this CPU's running thread.
    let _ = unsafe { crate::sched::sleep_list_add(tcb) };

    // SAFETY: called from syscall handler on valid kernel stack.
    unsafe {
        crate::sched::schedule(crate::sched::Requeue::IfRunnable);
    }

    // On resume, either timer_tick's sleep-list claim woke us (success) or a
    // cancellation claim (`cancel_ipc_block`'s `sleep_list_remove` returning
    // true) stamped the park INTERRUPTED.
    // SAFETY: tcb still valid after resume.
    if unsafe { crate::sched::thread::consume_park_interrupted(tcb) }
    {
        return Err(SyscallError::Interrupted);
    }
    Ok(0)
}

// ── SYS_CAP_BIND_DEATH ───────────────────────────────────────────────────────

/// `SYS_CAP_BIND_DEATH` (47): bind an observer to the end of a thread or of an
/// address space.
///
/// arg0 = Thread or `AddressSpace` cap slot (CONTROL right required).
/// arg1 = `EventQueue` cap slot (POST right required).
/// arg2 = caller-chosen `correlator: u64` (opaque routing tag; every bit kept).
///
/// When the object ends, the kernel posts the two-word entry
/// `(exit reason, correlator)` to each bound `EventQueue`: the reason as the
/// payload word, the correlator as the tag word. A thread ends by its exit, its
/// `SYS_ASPACE_EXIT` or its terminal fault; an address space by the first
/// `SYS_ASPACE_EXIT` or terminal fault of any of its threads
/// (`docs/fault-handling.md` § Delivery, Resume, and Kill). The kernel only
/// notifies; it never enumerates or terminates threads.
///
/// A bind onto an object that has already ended posts the retained reason at
/// once. The bind serialises against the record of the end on the lock that
/// records it, a thread's `sched_lock` ([`crate::sched::bind_or_retained`]) or
/// a space's `death_lock` (`AddressSpace::bind_or_retained`), so an end
/// concurrent with the bind is delivered exactly once.
///
/// A binding holds a reference on the `EventQueue` object, and one
/// death-observer node of its pool, until the observed object's teardown
/// (core/kernel/docs/syscalls.md § `SYS_CAP_BIND_DEATH`). A bind after the end
/// takes neither.
///
/// # Errors
/// - `InvalidCapability`: arg0 names neither a Thread nor an `AddressSpace`, or
///   arg1 no `EventQueue`.
/// - `InsufficientRights`: either cap lacks its right.
/// - `OutOfMemory`: the queue has no free observer node (only before the end).
/// - `QuotaExceeded`: the queue's reference count is at its limit.
#[cfg(not(test))]
fn sys_cap_bind_death(tf: UserFrame) -> Result<u64, SyscallError>
{
    use crate::cap::object::{AddressSpaceObject, EventQueueObject, ThreadObject};
    use crate::cap::slot::{AsRights, CapTag, EqRights, ThreadRights};
    use crate::mm::address_space::AddressSpace;

    /// The observed object's state, which records its end.
    enum Observed
    {
        Thread(*mut crate::sched::thread::ThreadControlBlock),
        Space(*mut AddressSpace),
    }

    let correlator = tf.arg(2);
    let cspace = running_cspace()?;
    // SAFETY: cspace is the running thread's bound CSpace; no lock is held.
    let pin = unsafe { pin_slot(cspace, tf.arg(0)) }?;
    let observed = if pin.tag == CapTag::Thread
    {
        let object = pin.object_with(ThreadRights::CONTROL)?;
        // SAFETY: a Thread cap's object is a ThreadObject, pinned by `pin`.
        Observed::Thread(unsafe { (*object.as_ptr().cast::<ThreadObject>()).tcb })
    }
    else if pin.tag == CapTag::AddressSpace
    {
        let object = pin.object_with(AsRights::CONTROL)?;
        // SAFETY: an AddressSpace cap's object is an AddressSpaceObject,
        // pinned by `pin`.
        Observed::Space(unsafe { (*object.as_ptr().cast::<AddressSpaceObject>()).address_space })
    }
    else
    {
        return Err(SyscallError::InvalidCapability);
    };

    // SAFETY: cspace is the running thread's bound CSpace; no lock is held.
    let eq_slot = unsafe { lookup_cap(cspace, tf.arg(1), EqRights::POST) }?;
    let eq = eq_slot
        .object
        .ok_or(SyscallError::InvalidCapability)?
        .as_ptr()
        .cast::<EventQueueObject>();

    // The node comes from the queue's pool first, under eq.lock alone: eq.lock
    // is never taken under a thread's sched_lock or a space's death_lock. A
    // pool with no free node still lets a bind onto an ended object succeed
    // below, since that bind links nothing.
    // SAFETY: eq is the EventQueueObject `eq_slot` pins for the call.
    let eq_state = unsafe { (*eq).state };
    // SAFETY: eq_state is the state of the queue `eq_slot` pins for the call;
    // no lock is held.
    let node = unsafe { crate::ipc::event_queue::event_queue_take_observer(eq_state) };
    let bound = match observed
    {
        Observed::Thread(tcb) =>
        {
            // SAFETY: tcb is the TCB of the Thread object `pin` holds live; eq
            // is pinned by `eq_slot`; node is null or this queue's, unlinked;
            // no lock is held.
            unsafe { crate::sched::bind_or_retained(tcb, eq, node, correlator) }
        }
        Observed::Space(space) =>
        {
            // SAFETY: space is the AddressSpace of the object `pin` holds
            // live; the rest is as for a thread.
            unsafe { AddressSpace::bind_or_retained(space, eq, node, correlator) }
        }
    };
    if !matches!(bound, Ok(None)) && !node.is_null()
    {
        // SAFETY: the node was not linked; eq is pinned by `eq_slot`.
        unsafe { crate::ipc::event_queue::event_queue_return_observer(eq_state, node) };
    }
    if let Some(reason) = bound?
    {
        // The object had ended: deliver its retained reason, outside the lock,
        // since the post may wake a receiver.
        // SAFETY: eq is the EventQueueObject `eq_slot` pins for the call; no
        // lock is held.
        unsafe { crate::sched::post_one_death_event(eq, correlator, reason) };
    }
    Ok(0)
}

// ── Scheduler / IPC helpers ───────────────────────────────────────────────────

/// Get the current thread's TCB pointer for the executing CPU: null until
/// `sched::init` names one.
///
/// Read through `PerCpuData::current` ([`crate::percpu::current_thread`]),
/// one GS- or `tp`-relative load. Phase 4 (`sched::init_storage`) allocates
/// every CPU's `PerCpuData` before any CPU installs its per-CPU pointer, and
/// `sched::init` names each CPU's idle thread in it, so wherever
/// [`current_cpu`] reads, this reads a pointer this CPU's scheduler also
/// holds, or null.
///
/// [`current_cpu`]: crate::arch::current::cpu::current_cpu
///
/// # Safety
/// Must be called from a kernel context on a CPU whose per-CPU pointer is
/// installed (`percpu::init_bsp` or `percpu::init_ap`).
#[cfg(not(test))]
#[inline]
pub(crate) unsafe fn current_tcb() -> *mut crate::sched::thread::ThreadControlBlock
{
    // SAFETY: the per-CPU pointer is installed (contract).
    unsafe { crate::percpu::current_thread() }
}

/// A capability resolved from a user handle, with the object it names pinned
/// for as long as the value lives.
///
/// [`pin_slot`] reads the slot's tag, generation, rights, badge, and object
/// inside the slot's read section, entered with a compare-and-swap on an
/// occupied, unclosed header word of the handle's generation, and takes a
/// reference on the object before it leaves; a slot too busy for that is
/// entered under the `CSpace` lock. Every path that frees an occupied
/// slot closes it, waits for the readers inside to leave, and clears it
/// before it releases the reference the slot held (the pin invariant of
/// core/kernel/docs/capability-internals.md § Kernel Object Reference
/// Counting and § Lockless Lookup), so a slot entered occupied names an object whose count is not zero, and the
/// increment cannot revive a freed object. The
/// reference is a kernel-internal owner: neither a concurrent delete of the
/// last capability nor a revoke of an ancestor by another holder can free the
/// object while the handler uses it.
///
/// Dropping the value releases the reference
/// ([`release_ref`](crate::cap::object::release_ref)). When it was the last,
/// the object's teardown starts in the dropping context
/// ([`LastRef::teardown`](crate::cap::object::LastRef::teardown)): an object
/// whose teardown is as long as its owner made it, and what a cascade leaves
/// past its in-place limit, goes to the reaper, which tears it down after the
/// drop, and any other is freed before the drop returns
/// (core/kernel/docs/capability-internals.md § Reaper). A `PinnedCap` MUST
/// therefore be dropped with no lock held, and before the thread parks: a
/// thread killed while parked never runs its destructor, so a pin held across
/// a park would keep the object alive for good. Blocking handlers drop it
/// after their park commit and source unlock, before `schedule()`, and a loop
/// that parks re-resolves its handle afterwards (the pin-before-park rule of
/// core/kernel/docs/scheduling-internals.md § Lock Hierarchy).
///
/// The fields are a snapshot: the slot itself may be freed or recycled while
/// the value lives; only the object is pinned.
#[cfg(not(test))]
#[must_use]
pub(crate) struct PinnedCap
{
    /// The slot's tag at resolution (never `Null`).
    pub tag: crate::cap::slot::CapTag,
    /// The slot's rights at resolution.
    pub rights: crate::cap::slot::Rights,
    /// The slot's badge at resolution.
    pub badge: u64,
    /// The object the slot named at resolution, pinned while `self` lives.
    pub object: Option<core::ptr::NonNull<crate::cap::object::KernelObjectHeader>>,
    /// `tag` as a `usize`, passed through `nospec::hide` at resolution, ahead
    /// of every handler branch on `tag`: the value [`Self::tag_mask`] compares,
    /// which no such branch lets the compiler fold.
    hidden_tag: usize,
    /// `rights` as a `usize`, passed through `nospec::hide` at resolution,
    /// ahead of every handler branch on `rights`: the value
    /// [`Self::rights_mask`] compares.
    hidden_rights: usize,
}

#[cfg(not(test))]
impl PinnedCap
{
    /// The pinned object when the slot's tag is `tag`, else null, selected as
    /// data (`nospec::mask_if`).
    ///
    /// For handlers that accept several tags and branch on [`Self::tag`]: the
    /// typed cast in each arm reads this pointer, so an arm reached by a
    /// mispredicted tag test casts null, never an object of another type
    /// (core/kernel/docs/capability-internals.md § Speculative-Execution
    /// Hardening).
    #[must_use]
    pub fn object_of(
        &self,
        tag: crate::cap::slot::CapTag,
    ) -> *mut crate::cap::object::KernelObjectHeader
    {
        let raw = self
            .object
            .map_or(core::ptr::null_mut(), core::ptr::NonNull::as_ptr);
        crate::arch::nospec::select_ptr(self.tag_mask(tag), raw, core::ptr::null_mut())
    }

    /// The pinned object, for a handler that accepts one of several types, each
    /// with a right of its own: checked for `K`'s tag and `required`, and
    /// selected by both as data, as [`Self::object_of`] selects it by its tag.
    ///
    /// # Errors
    /// `InvalidCapability` for another type, `InsufficientRights` without
    /// `required`.
    pub fn object_with<K: crate::cap::slot::CapKind>(
        &self,
        required: crate::cap::slot::TypedRights<K>,
    ) -> Result<core::ptr::NonNull<crate::cap::object::KernelObjectHeader>, SyscallError>
    {
        let required = required.erase();
        if self.tag != K::TAG
        {
            return Err(SyscallError::InvalidCapability);
        }
        if !self.rights.contains(required)
        {
            return Err(SyscallError::InsufficientRights);
        }
        let object = crate::arch::nospec::select_ptr(
            self.rights_mask(required),
            self.object_of(K::TAG),
            core::ptr::null_mut(),
        );
        core::ptr::NonNull::new(object).ok_or(SyscallError::InvalidCapability)
    }

    /// All-ones when the slot's tag is `tag`, else zero, computed from the tag
    /// hidden at resolution, so the comparison stays data inside an arm of a
    /// branch on [`Self::tag`] (`nospec::mask_if`'s input rule).
    #[must_use]
    pub fn tag_mask(&self, tag: crate::cap::slot::CapTag) -> usize
    {
        crate::arch::nospec::mask_if(self.hidden_tag == tag as usize)
    }

    /// The slot's tag as hidden at resolution, for a callee that masks per
    /// tag arm itself (`cap::object::object_for_new_slot`).
    #[must_use]
    pub fn hidden_tag(&self) -> usize
    {
        self.hidden_tag
    }

    /// All-ones when the slot held every right in `rights` at resolution,
    /// else zero, computed from the rights hidden at resolution.
    ///
    /// For a right a handler tests after resolution, beyond those its lookup
    /// required: the handler folds this mask into the pointer its accesses
    /// past the refusal go through (`nospec::select_ptr`), so a path a
    /// mispredicted refusal reaches dereferences null. The comparison stays
    /// data wherever the call sits, a branch on [`Self::rights`] dominating it
    /// included (core/kernel/docs/capability-internals.md
    /// § Speculative-Execution Hardening).
    #[must_use]
    pub fn rights_mask(&self, rights: crate::cap::slot::Rights) -> usize
    {
        held_rights_mask(self.hidden_rights, rights)
    }
}

/// All-ones when `held`, a rights word passed through `nospec::hide`, holds
/// every right in `rights`, else zero (`nospec::mask_if`): the comparison of
/// [`PinnedCap::rights_mask`].
fn held_rights_mask(held: usize, rights: crate::cap::slot::Rights) -> usize
{
    let wanted = usize::from(rights.0);
    crate::arch::nospec::mask_if(held & wanted == wanted)
}

#[cfg(not(test))]
impl PinnedCap
{
    /// Release the pin now, as its drop does, but return the object's
    /// teardown instead of running it when the pin held the last reference
    /// ([`LastRef`](crate::cap::object::LastRef)): the decrement opens no
    /// interrupt window, so a caller can order work before the teardown's
    /// windows. The caller runs the teardown under `release_ref`'s
    /// preconditions.
    #[inline]
    pub fn release(self) -> Option<crate::cap::object::LastRef>
    {
        let pin = core::mem::ManuallyDrop::new(self);
        // SAFETY: `pin_checked` took this reference, and nothing else releases
        // it: the ManuallyDrop keeps the destructor from releasing it again.
        pin.object
            .and_then(|obj| unsafe { crate::cap::object::LastRef::release(obj) })
    }
}

#[cfg(not(test))]
impl Drop for PinnedCap
{
    fn drop(&mut self)
    {
        if let Some(obj) = self.object
        {
            // SAFETY: `pin_checked` took this reference and nothing else
            // releases it; the type's contract has its holder drop it in
            // syscall context with interrupts disabled and no lock held, the
            // preconditions `release_ref` states.
            unsafe { crate::cap::object::release_ref(obj) };
        }
    }
}

/// The `CSpace` bound to the running thread, in which a handler resolves the
/// handles of its caller. Never null, and live for the call: a bound `CSpace`
/// is freed only after every thread bound to it is stopped and off every CPU.
///
/// # Errors
/// `InvalidCapability` when the running thread has none.
#[cfg(not(test))]
pub(crate) fn running_cspace() -> Result<*mut crate::cap::cspace::CSpace, SyscallError>
{
    // SAFETY: a handler runs in syscall context, on a CPU whose per-CPU current
    // thread is installed.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: the running thread's TCB, checked non-null, is live.
    let cspace = unsafe { (*tcb).cspace };
    if cspace.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    Ok(cspace)
}

/// Resolve `handle` in `cspace` to an occupied slot of any tag and pin the
/// object it names (see [`PinnedCap`]).
///
/// `handle` is the encoded value userspace passes: slot index in the low
/// [`syscall::CAP_INDEX_BITS`] bits, per-slot generation in the high bits.
/// Handlers that accept several tags (`SYS_CAP_INFO`, the wait-set source)
/// check the tag and rights themselves and reach a typed object through
/// [`PinnedCap::object_with`], [`PinnedCap::object_of`] or
/// [`PinnedCap::tag_mask`]; a derive passes its source's hidden tag to
/// `cap::object::object_for_new_slot`, which masks per tag arm. Every other
/// handler resolves through [`lookup_cap`].
///
/// # Errors
/// [`SyscallError::InvalidCapability`] for a null `cspace`, a missing or
/// `Null` slot, or a generation mismatch (a stale handle to a recycled
/// slot, #349).
///
/// # Safety
/// `cspace` must be null or the `CSpace` bound to the calling (running)
/// thread, and the caller must be in syscall context with interrupts disabled:
/// the slot's read section is entered here, and the `CSpace` lock is taken when
/// the slot is too busy to enter without it. The caller must hold no lock but
/// the read locks of the `MemoryObject`s its zero, write or copy batch touches,
/// which come before the `CSpace` lock (core/kernel/docs/scheduling-internals.md
/// § Lock Hierarchy). A bound `CSpace` outlives the call, because its refcount-0 teardown first stops every bound
/// thread and waits until it is off every CPU (`sched::stop_bound_batch`).
#[cfg(not(test))]
pub(crate) unsafe fn pin_slot(
    cspace: *mut crate::cap::cspace::CSpace,
    handle: u64,
) -> Result<PinnedCap, SyscallError>
{
    // SAFETY: forwarded caller contract.
    unsafe {
        pin_checked(
            cspace,
            handle,
            None,
            crate::cap::slot::Rights::NONE,
            mark_none,
            pin_alone,
        )
    }
}

/// Resolve `handle` to a capability of the type `required_rights` names,
/// holding those rights, and pin the object it names (see [`PinnedCap`]).
///
/// This is the chokepoint for resolving a user-supplied handle of one
/// expected type; [`pin_slot`] serves the multi-tag handlers and the
/// derive sources, and the capability-tree handlers that act on a
/// slot under the derivation lock decode and generation-check the handle
/// themselves (see core/kernel/docs/capability-internals.md § Per-Slot
/// Generation).
///
/// The expected slot tag is fixed by the required-rights argument's type:
/// `required_rights: TypedRights<K>` selects `K::TAG`, so a rights constant of
/// the wrong capability type cannot compile. Presence-only lookups pass the
/// type's `NONE` (e.g. `SchedRights::NONE`).
///
/// # Errors
/// - Null cspace pointer, missing or `Null` slot, or a generation mismatch
///   (a stale handle to a recycled slot, #349) →
///   [`SyscallError::InvalidCapability`].
/// - Tag mismatch → [`SyscallError::InvalidCapability`].
/// - Insufficient rights → [`SyscallError::InsufficientRights`].
///
/// Every check reads the header word the read section was entered on, a
/// snapshot no writer changes while the lookup is inside, so a slot being
/// cleared concurrently answers `InvalidCapability`, never a rights refusal
/// read from a half-cleared slot.
///
/// # Safety
/// As for [`pin_slot`]; the returned [`PinnedCap`] carries the drop rules.
#[cfg(not(test))]
pub(crate) unsafe fn lookup_cap<K: crate::cap::slot::CapKind>(
    cspace: *mut crate::cap::cspace::CSpace,
    handle: u64,
    required_rights: crate::cap::slot::TypedRights<K>,
) -> Result<PinnedCap, SyscallError>
{
    // SAFETY: forwarded caller contract.
    unsafe {
        pin_checked(
            cspace,
            handle,
            Some(K::TAG),
            required_rights.erase(),
            mark_none,
            pin_alone,
        )
    }
}

/// Resolve `handle` to an endpoint capability with the Receive right, as
/// [`lookup_cap`] does, mark it as received through
/// ([`SlotHeader::mark_used`](crate::cap::slot_header::SlotHeader::mark_used)),
/// and return with the pin the capability itself, for the receive to ask later
/// whether it still covers the receive. The pin does not keep it in its slot.
///
/// The mark costs a receive one test of the word it entered on, and one atomic
/// the first time a receive comes through the capability. A capability that a
/// call has barred is not marked: the receive ends `Interrupted`.
///
/// # Errors
/// As for [`lookup_cap`].
///
/// # Safety
/// As for [`lookup_cap`], and the capability returned must not outlive the
/// syscall, for which alone the `CSpace` its slot is in is known to live.
#[cfg(not(test))]
pub(crate) unsafe fn lookup_receiver<'a>(
    cspace: *mut crate::cap::cspace::CSpace,
    handle: u64,
) -> Result<(PinnedCap, crate::cap::cspace::NamedCap<'a>), SyscallError>
{
    // SAFETY: forwarded caller contract.
    unsafe {
        pin_checked(
            cspace,
            handle,
            Some(crate::cap::slot::CapTag::Endpoint),
            crate::cap::slot::EpRights::RECEIVE.erase(),
            |header, word| {
                if !word.owes_end()
                {
                    header.mark_used();
                }
            },
            |pinned, named| (pinned, named),
        )
    }
}

/// Bar the endpoint capability with the Receive right that `handle` names,
/// which the running thread is about to send in a call, when a receive came
/// through it ([`SlotHeader::bar`](crate::cap::slot_header::SlotHeader::bar)),
/// and pin its endpoint for the drain that ends those receives. `None`, with
/// nothing barred, when none did, or when the handle names no such capability,
/// which the transfer decides on.
///
/// The caller lifts the bar of each pin returned, with
/// [`CSpace::with_header`](crate::cap::cspace::CSpace::with_header).
///
/// # Errors
/// [`SyscallError::InvalidState`] when another call has barred it.
///
/// # Safety
/// As for [`lookup_cap`].
#[cfg(not(test))]
pub(crate) unsafe fn bar_used_receiver(
    cspace: *mut crate::cap::cspace::CSpace,
    handle: u64,
) -> Result<Option<PinnedCap>, SyscallError>
{
    let mut before = None;
    // SAFETY: forwarded caller contract.
    let pinned = unsafe {
        pin_checked(
            cspace,
            handle,
            Some(crate::cap::slot::CapTag::Endpoint),
            crate::cap::slot::EpRights::RECEIVE.erase(),
            |header, word| {
                if word.owes_end()
                {
                    before = Some(header.bar());
                }
            },
            pin_alone,
        )
    };
    match before
    {
        None => Ok(None),
        Some(word) if word.barred() => Err(SyscallError::InvalidState),
        // The mark ran, so the lookup's checks passed.
        Some(_) => pinned.map(Some),
    }
}

/// What [`pin_checked`] returns to a lookup that needs the pin alone. One
/// function, not a closure per caller, so every such lookup runs one instance.
#[cfg(not(test))]
fn pin_alone(pinned: PinnedCap, _named: crate::cap::cspace::NamedCap<'_>) -> PinnedCap
{
    pinned
}

/// What [`pin_checked`] marks in the slot for a lookup that marks nothing; one
/// function for the reason [`pin_alone`] is one.
#[cfg(not(test))]
fn mark_none(
    _header: &crate::cap::slot_header::SlotHeader,
    _word: crate::cap::slot_header::HeaderWord,
)
{
}

/// The resolution [`pin_slot`], [`lookup_cap`] and [`lookup_receiver`] share:
/// read the slot of `handle`, check that it is occupied, of the handle's
/// generation, of tag `tag` when one is given, and holding `required`, and pin
/// its object when every check passes. `mark` runs then, inside the slot's read
/// section, on the slot's header and the word the lookup entered on. `keep`
/// makes the answer of the pin and of the capability by its slot, so a lookup
/// that needs the pin alone carries nothing of the slot.
///
/// The read is lockless: the lookup enters the slot's read section on its
/// header word, reads the badge and the object, pins the object and leaves
/// (core/kernel/docs/capability-internals.md § Lockless Lookup). A free
/// closes the slot and waits until every lookup inside has left before it
/// writes the slot or its caller releases the slot's reference, so an
/// object read inside the section is live while the section's pin lands.
/// A word that names no capability of the handle's generation, or whose slot is
/// closing for a free, answers without entering.
///
/// The checks are folded into the returned object as data: the object pointer
/// is selected through `nospec::mask_if` over all of them, so on a path that
/// a mispredicted check reaches, the object is null, never a slot's object of
/// the wrong type, generation, or rights (core/kernel/docs/capability-internals.md
/// § Speculative-Execution Hardening). The slot read itself is bounded by
/// `CSpace::slot`. The tag is also passed through `nospec::hide` here, ahead
/// of every handler branch on it, for [`PinnedCap::tag_mask`].
///
/// # Errors
/// As for [`lookup_cap`]; with `tag` `None` and `required` empty, as for
/// [`pin_slot`].
///
/// # Safety
/// As for [`pin_slot`]. The read section relies on the caller's masked
/// interrupts: a lookup inside it is never preempted, so a free waits at
/// most one section of each lookup inside it.
#[cfg(not(test))]
unsafe fn pin_checked<'a, T>(
    cspace: *mut crate::cap::cspace::CSpace,
    handle: u64,
    tag: Option<crate::cap::slot::CapTag>,
    required: crate::cap::slot::Rights,
    mark: impl FnOnce(&crate::cap::slot_header::SlotHeader, crate::cap::slot_header::HeaderWord),
    keep: impl FnOnce(PinnedCap, crate::cap::cspace::NamedCap<'a>) -> T,
) -> Result<T, SyscallError>
{
    if cspace.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    debug_assert!(
        !crate::arch::current::interrupts::are_enabled(),
        "pin_checked: a lookup's read section runs with interrupts masked"
    );
    #[cfg(debug_assertions)]
    {
        // SAFETY: syscall context (contract): the per-CPU current thread is
        // installed.
        let tcb = unsafe { current_tcb() };
        debug_assert!(
            // SAFETY: a non-null current TCB is the running thread's, live.
            !tcb.is_null() && cspace == unsafe { (*tcb).cspace },
            "pin_checked: the CSpace is the running thread's"
        );
    }
    let index = syscall::cap_handle_index(handle);
    let generation = syscall::cap_handle_gen(handle);
    // SAFETY: cspace is the running thread's bound CSpace (contract), live for
    // the call.
    let cs: &'a crate::cap::cspace::CSpace = unsafe { &*cspace };
    let Some(slot) = cs.slot(index)
    else
    {
        return Err(SyscallError::InvalidCapability);
    };
    // No capability of the handle's generation: the answer carries no object,
    // so no check of the word needs folding into one.
    let word = cs
        .enter_slot(slot, generation)
        .ok_or(SyscallError::InvalidCapability)?;
    let found = Snapshot::read(slot, word, generation, tag, required);
    found.pin();
    if found.object.is_some()
    {
        mark(slot.header(), word);
    }
    slot.header().exit();
    let pinned = found.into_pinned()?;
    let named = crate::cap::cspace::NamedCap::new(slot.header(), handle);
    Ok(keep(pinned, named))
}

/// One read of a slot for [`pin_checked`]: its checks against the handle,
/// evaluated as values, and the object selected through them.
#[cfg(not(test))]
struct Snapshot
{
    live: bool,
    typed: bool,
    held: bool,
    tag: crate::cap::slot::CapTag,
    rights: crate::cap::slot::Rights,
    badge: u64,
    object: Option<core::ptr::NonNull<crate::cap::object::KernelObjectHeader>>,
    hidden_tag: usize,
    hidden_rights: usize,
}

#[cfg(not(test))]
impl Snapshot
{
    /// Check `word`, the slot's header word as entered, against the handle's
    /// `generation`, `tag` and `required`, and read the slot's badge and
    /// object. The object is masked out unless every check passes.
    fn read(
        slot: &crate::cap::slot::CapabilitySlot,
        word: crate::cap::slot_header::HeaderWord,
        generation: u32,
        tag: Option<crate::cap::slot::CapTag>,
        required: crate::cap::slot::Rights,
    ) -> Self
    {
        use crate::arch::nospec;

        let live = word.live_entered(generation);
        let typed = tag.is_none() | (tag == Some(word.tag()));
        let held = word.rights().contains(required);
        let usable = nospec::mask_if(live & typed & held);
        let raw = slot
            .object()
            .map_or(core::ptr::null_mut(), core::ptr::NonNull::as_ptr);
        Self {
            live,
            typed,
            held,
            tag: word.tag(),
            rights: word.rights(),
            badge: slot.badge(),
            object: core::ptr::NonNull::new(nospec::select_ptr(usable, raw, core::ptr::null_mut())),
            hidden_tag: nospec::hide(word.tag() as usize),
            hidden_rights: nospec::hide(usize::from(word.rights().0)),
        }
    }

    /// Take the caller's reference on the object when every check passed.
    /// Called inside the slot's read section, where the slot's own reference
    /// keeps the object's count above zero until this one lands.
    fn pin(&self)
    {
        // `object` is `Some` only when every check passed: `read` selects it
        // through them.
        if let Some(obj) = self.object
        {
            // SAFETY: the slot was read occupied inside its read section, in
            // which this call still is. A free closes and drains the section
            // before its caller releases the slot's reference, so obj names a
            // live object whose count is at least one, and this inc_ref lands
            // before any release can reach zero.
            unsafe { obj.as_ref() }.inc_ref();
        }
    }

    /// The lookup's answer: the pinned capability, or the error its checks
    /// give.
    fn into_pinned(self) -> Result<PinnedCap, SyscallError>
    {
        if !self.live || !self.typed
        {
            return Err(SyscallError::InvalidCapability);
        }
        if !self.held
        {
            return Err(SyscallError::InsufficientRights);
        }
        Ok(PinnedCap {
            tag: self.tag,
            rights: self.rights,
            badge: self.badge,
            object: self.object,
            hidden_tag: self.hidden_tag,
            hidden_rights: self.hidden_rights,
        })
    }
}

// Host unit tests for the exit-code encoding (`syscall::encode_exit_code`)
// that `sys_aspace_exit` applies to the caller's exit code.
#[cfg(test)]
mod exit_code_tests
{
    use syscall::{EXIT_FAULT_BASE, EXIT_VOLUNTARY, encode_exit_code};

    #[test]
    fn zero_is_voluntary_success()
    {
        assert_eq!(encode_exit_code(0), EXIT_VOLUNTARY);
    }

    #[test]
    fn small_codes_roundtrip_below_fault_base()
    {
        for code in [1u32, 2, 42, 255, 0x0FFE, 0x0FFF]
        {
            assert_eq!(encode_exit_code(code), u64::from(code));
            assert!(encode_exit_code(code) < EXIT_FAULT_BASE);
        }
    }

    #[test]
    fn large_codes_saturate_and_never_alias()
    {
        // Saturates to the top of the voluntary range: never reaches the fault
        // range, and never aliases success (0).
        assert_eq!(encode_exit_code(0x1000), EXIT_FAULT_BASE - 1);
        assert_eq!(encode_exit_code(u32::MAX), EXIT_FAULT_BASE - 1);
        assert_ne!(encode_exit_code(u32::MAX), EXIT_VOLUNTARY);
        assert!(encode_exit_code(u32::MAX) < EXIT_FAULT_BASE);
    }
}

#[cfg(test)]
mod check_syscall_numbers_tests
{
    use super::check_syscall_numbers;

    #[test]
    fn every_number_below_the_bound_once_passes_in_any_order()
    {
        check_syscall_numbers(&[2, 0, 1], 3);
    }

    #[test]
    #[should_panic(expected = "syscall number at or past its bound")]
    fn a_number_at_the_bound_is_refused()
    {
        check_syscall_numbers(&[0, 1, 2, 3], 3);
    }

    #[test]
    #[should_panic(expected = "syscall number listed twice")]
    fn a_number_with_two_handlers_is_refused()
    {
        check_syscall_numbers(&[0, 1, 1, 2], 3);
    }

    #[test]
    #[should_panic(expected = "syscall number below its bound neither handled nor vacant")]
    fn a_number_below_the_bound_with_no_handler_is_refused()
    {
        check_syscall_numbers(&[0, 2], 3);
    }
}

#[cfg(test)]
mod resets_run_count_tests
{
    use super::resets_run_count;

    #[test]
    fn names_the_blocking_syscalls_and_yield()
    {
        let resetting = [
            syscall::SYS_IPC_CALL,
            syscall::SYS_IPC_RECV,
            syscall::SYS_IPC_REPLY_RECV,
            syscall::SYS_NOTIFICATION_WAIT,
            syscall::SYS_EVENT_RECV,
            syscall::SYS_WAIT_SET_WAIT,
            syscall::SYS_THREAD_SLEEP,
            syscall::SYS_THREAD_YIELD,
        ];
        for nr in 0..syscall::SYSCALL_NR_BOUND
        {
            assert_eq!(
                resets_run_count(nr),
                resetting.contains(&nr),
                "syscall {nr}"
            );
        }
    }

    #[test]
    fn non_blocking_syscalls_do_not_reset()
    {
        assert!(!resets_run_count(syscall::SYS_IPC_REPLY));
        assert!(!resets_run_count(syscall::SYS_NOTIFICATION_SEND));
        assert!(!resets_run_count(syscall::SYS_GETRANDOM));
        assert!(!resets_run_count(syscall::SYS_THREAD_SET_RUN_LIMIT));
        assert!(!resets_run_count(syscall::SYS_MEMORY_ZERO));
        assert!(!resets_run_count(syscall::SYS_MEMORY_WRITE));
        assert!(!resets_run_count(syscall::SYS_MEMORY_COPY));
        assert!(!resets_run_count(syscall::SYS_SYSTEM_SLEEP));
        assert!(!resets_run_count(syscall::SYSCALL_NR_BOUND));
    }
}

#[cfg(test)]
mod rights_mask_tests
{
    use super::held_rights_mask;
    use crate::cap::slot::Rights;

    #[test]
    fn rights_mask_is_all_ones_only_when_every_wanted_right_is_held()
    {
        // WRITE | EXECUTE held: either alone, both, and none pass.
        let held = 0b0110;
        assert_eq!(held_rights_mask(held, Rights(0b0010)), usize::MAX);
        assert_eq!(held_rights_mask(held, Rights(0b0110)), usize::MAX);
        assert_eq!(held_rights_mask(held, Rights::NONE), usize::MAX);
        // One wanted right missing fails the whole request, not just that bit.
        assert_eq!(held_rights_mask(held, Rights(0b1010)), 0);
        assert_eq!(held_rights_mask(0, Rights(0b0001)), 0);
    }
}
