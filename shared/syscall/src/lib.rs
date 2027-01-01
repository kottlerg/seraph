// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/syscall/src/lib.rs

//! Raw syscall wrappers for Seraph userspace.
//!
//! Thin `no_std`-compatible functions that issue the architecture-specific
//! syscall instruction (`SYSCALL` on x86-64, `ECALL` on RISC-V) and return
//! the kernel result.
//!
//! IPC calls that transfer more than [`MSG_REGS_DATA_MAX`] data words, or any
//! capability, need the calling thread's IPC buffer page, which its creator
//! named in [`cap_create_thread`]; a message of at most that many words travels
//! in the message registers ([`MsgRegs`]).
//!
//! # ABI
//! Register assignment follows `core/kernel/docs/syscalls.md` § Calling
//! Convention; `arch::current` implements it per architecture. A wrapper's
//! argument widths (`u64` cap handles, narrower `u16` and `u8` fields) are
//! the syscall ABI's, not limits of this crate.

// When pulled into std's dep graph via build-std (feature
// `rustc-dep-of-std` on), `core` isn't yet a conventional crate — we
// import the `rustc-std-workspace-core` facade and alias it so
// `core::arch::asm!` and `core::sync::atomic` resolve. Mirror of the
// libc / hermit-abi pattern. Normal userspace build path is unchanged.
#![cfg_attr(feature = "rustc-dep-of-std", feature(no_core))]
#![cfg_attr(
    feature = "rustc-dep-of-std",
    expect(
        internal_features,
        reason = "`no_core` is an internal feature, needed to build as a dependency of std"
    )
)]
#![cfg_attr(not(feature = "rustc-dep-of-std"), no_std)]
#![cfg_attr(feature = "rustc-dep-of-std", no_core)]

#[cfg(feature = "rustc-dep-of-std")]
extern crate rustc_std_workspace_core as core;

// Cargo records no source file of a `-Z build-std` unit, only the environment variables it
// reads: reading xtask's digest of the sources of every crate std depends on makes a change to
// any of them rebuild this unit (docs/build-system.md § Build Output: the Sysroot).
#[cfg(feature = "rustc-dep-of-std")]
const _: &str = core::env!("SERAPH_STD_DEPS_DIGEST");

// `no_core` disables the automatic prelude; bring it in by hand so
// operator traits, Copy/Clone, etc. resolve for the asm wrappers and
// result types in this crate.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use syscall_abi::{
    MEM_UNMAP_RECLAIM_PTS, MSG_CAP_SLOTS_MAX, MSG_DATA_WORDS_MAX, SYS_ASPACE_EXIT,
    SYS_ASPACE_HARVEST, SYS_ASPACE_HOLD, SYS_ASPACE_RELEASE, SYS_CAP_BIND_DEATH,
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
    SYS_WAIT_SET_WAIT, SyscallError, ipc_delivered_cap_count, ipc_delivered_data_count,
};

pub use syscall_abi::MAP_SHARED_TEXT;
pub use syscall_abi::{
    CAP_INFO_ASPACE_END, CAP_INFO_ASPACE_PT_BUDGET, CAP_INFO_CSPACE_BUDGET,
    CAP_INFO_CSPACE_CAPACITY, CAP_INFO_CSPACE_USED, CAP_INFO_IRQ_MSG_ADDRESS,
    CAP_INFO_IRQ_MSG_DATA, CAP_INFO_MEMORY_AVAILABLE, CAP_INFO_MEMORY_HAS_RETYPE,
    CAP_INFO_MEMORY_MAPPINGS, CAP_INFO_MEMORY_MAPPINGS_MAX_PAGES, CAP_INFO_MEMORY_NODE,
    CAP_INFO_MEMORY_PHYS_BASE, CAP_INFO_MEMORY_SIZE, CAP_INFO_PMU_COUNTERS,
    CAP_INFO_SOLE_REFERENCE, CAP_INFO_TAG_RIGHTS, CAP_INFO_THREAD_PLACEMENT, CAP_TAG_ADDRESS_SPACE,
    CAP_TAG_CSPACE, CAP_TAG_ENDPOINT, CAP_TAG_EVENT_QUEUE, CAP_TAG_MEMORY, CAP_TAG_NOTIFICATION,
    CAP_TAG_WAIT_SET, EXIT_FAULT_BASE, EXIT_KILLED, EXIT_VOLUNTARY, HARVEST_SPLIT,
    IPC_REPLY_TRANSFER_FAILED, IRQ_MODE_ACTIVE_LOW, IRQ_MODE_LEVEL, IRQ_MODE_MASK,
    KLOG_FLAG_TRUNCATED, KLOG_HEADER_BYTES, KLOG_LINE_MAX, KLOG_READ_MAX, KLOG_RECORD_MAX,
    KLOG_STALL_MS, KernelLogRecord, KernelLogRecords, MAP_EXECUTABLE, MAP_FROM_CAP, MAP_READ,
    MAP_WRITABLE, MAX_ENTROPY_CONTRIBUTE_LEN, MAX_GETRANDOM_LEN, MAX_HARVEST_PAGES,
    MSG_REGS_DATA_MAX, RIGHTS_ALL, RIGHTS_AS_CONTROL, RIGHTS_AS_DELEGATE, RIGHTS_AS_HOLD,
    RIGHTS_AS_MAP, RIGHTS_CS_ALL, RIGHTS_CS_DELETE, RIGHTS_CS_DERIVE, RIGHTS_CS_INSERT,
    RIGHTS_CS_REVOKE, RIGHTS_ENTROPY_CONTRIBUTE, RIGHTS_EP_GRANT, RIGHTS_EP_IDENTIFY,
    RIGHTS_EP_RECEIVE, RIGHTS_EP_SEND, RIGHTS_EP_SEND_GRANT, RIGHTS_EQ_POST, RIGHTS_EQ_RECV,
    RIGHTS_IOPORT_USE, RIGHTS_IRQ_MINT, RIGHTS_IRQ_NOTIFY, RIGHTS_KLOG_READ, RIGHTS_MEM_EXECUTE,
    RIGHTS_MEM_MAP, RIGHTS_MEM_MAP_RW, RIGHTS_MEM_MAP_RX, RIGHTS_MEM_PHYS, RIGHTS_MEM_RETYPE,
    RIGHTS_MEM_WRITE, RIGHTS_MMIO_MAP, RIGHTS_MMIO_WRITE, RIGHTS_NTF_NOTIFY, RIGHTS_NTF_WAIT,
    RIGHTS_PMU_CONFIGURE, RIGHTS_SBI_BASE, RIGHTS_SBI_RESET, RIGHTS_SBI_SUSPEND, RIGHTS_THREAD,
    RIGHTS_THREAD_CONTROL, RIGHTS_THREAD_OBSERVE, RIGHTS_THREAD_UPCALL, RIGHTS_WS_MODIFY,
    RIGHTS_WS_WAIT, WAIT_TRY_ONCE,
};
pub use syscall_abi::{
    EXT_REGS_RISCV64_F0_OFFSET, EXT_REGS_RISCV64_FCSR_OFFSET, EXT_REGS_RISCV64_V0_OFFSET,
    EXT_REGS_RISCV64_VCSR_OFFSET, EXT_REGS_RISCV64_VL_OFFSET, EXT_REGS_RISCV64_VSTART_OFFSET,
    EXT_REGS_RISCV64_VTYPE_OFFSET, EXT_REGS_X86_64_XCR0, MAX_PAGE_RUNS, PAGE_RUN_EXECUTE,
    PAGE_RUN_NO_COPY, PAGE_RUN_READ, PAGE_RUN_WRITE, PageRun, kernel_log_records, sleep_operand,
};

// ── Raw syscall entry ─────────────────────────────────────────────────────────

mod arch;

use arch::current::{
    entry_regs, syscall_ipc_call, syscall_ipc_recv, syscall_ipc_reply, syscall_ipc_reply_recv,
    syscall2, syscall2_ret3, syscall3, syscall3_continued, syscall4, syscall4_continued,
    syscall4_ret3, syscall5, syscall5_continued, syscall5_ret2, syscall6, syscall6_any,
    syscall6_continued, syscall6_ret2,
};

/// Issue syscall `nr` with three argument registers exactly as given, bypassing
/// the typed wrappers' argument types; returns the primary return register
/// (negative = error code). Any secondary return values are discarded.
///
/// For harness tests of the kernel's own argument validation, which must hand
/// it register values no typed wrapper can express (a priority above 255, a
/// CPU id above `u32::MAX`). Everything else uses the typed wrappers. No
/// register the kernel can write on return is assumed preserved.
///
/// # Safety
/// The call must leave untouched everything the calling program runs on. Each
/// of these must hold for `nr` and its arguments:
/// - it takes no user-pointer argument and uses no IPC buffer;
/// - it changes none of the caller's mappings;
/// - it changes no thread of the caller's address space that has started,
///   other than the calling thread's registers that `syscall6_any` declares
///   clobbered (its return registers and, on x86-64, the `rcx` / `r11` that
///   `SYSCALL` overwrites);
/// - it changes the caller's `CSpace` only at the slots its capability
///   arguments name and in fresh slots the kernel fills.
///
/// The calls the kernel's validation tests make meet all four:
/// `SYS_THREAD_SET_PRIORITY` and `SYS_THREAD_SET_AFFINITY` on a thread never
/// started, and `SYS_CAP_CREATE` and `SYS_POOL_DONATE` of memory nothing maps. Every argument is then a value
/// the kernel validates, so any value is admissible. `nr` need not be a defined syscall:
/// an undefined number returns `UnknownSyscall` in the primary return register
/// and changes nothing else.
#[inline]
#[must_use]
pub unsafe fn raw_syscall3(nr: u64, a0: u64, a1: u64, a2: u64) -> i64
{
    // SAFETY: the caller contract is raw_syscall4's, with a fourth argument of 0.
    unsafe { raw_syscall4(nr, a0, a1, a2, 0) }
}

/// [`raw_syscall3`] with a fourth argument register, for validation tests of
/// a syscall whose fourth argument the typed wrapper fixes (the reserved
/// `badge` word of `SYS_THREAD_SET_FAULT_HANDLER`, which the wrapper passes as
/// 0, beside its class mask). The fourth argument travels in the register
/// `core/kernel/docs/syscalls.md` § Syscall Entry and Exit assigns it.
///
/// # Safety
/// The `# Safety` contract of [`raw_syscall3`].
#[inline]
#[must_use]
pub unsafe fn raw_syscall4(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64
{
    // SAFETY: the caller contract is raw_syscall6's, with two arguments of 0.
    unsafe { raw_syscall6(nr, a0, a1, a2, a3, 0, 0) }
}

/// [`raw_syscall3`] with every argument register, for validation tests of a
/// combination of arguments no typed wrapper makes (an anchor for an event
/// queue, a range offset with no length).
///
/// # Safety
/// The `# Safety` contract of [`raw_syscall3`].
#[inline]
#[must_use]
pub unsafe fn raw_syscall6(nr: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64
{
    // SAFETY: the caller contract keeps the call's effects off everything this
    // program runs on; `syscall6_any` accepts any `nr` and arguments under this
    // same contract (its `# Safety`) and declares every register the kernel can
    // write on return as clobbered.
    unsafe { syscall6_any(nr, a0, a1, a2, a3, a4, a5) }
}

// ── Public syscall wrappers ───────────────────────────────────────────────────

/// Voluntarily yield the CPU to the next runnable thread.
///
/// # Errors
/// None: the kernel never fails this call, so the result is always `Ok`.
#[inline]
pub fn thread_yield() -> Result<(), i64>
{
    // SAFETY: syscall2 issues raw syscall instruction; no pointer arguments; yield is always safe.
    let ret = unsafe { syscall2(SYS_THREAD_YIELD, 0, 0) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Exit the current thread. Never returns.
#[inline]
pub fn thread_exit() -> !
{
    // SAFETY: syscall2 issues raw syscall instruction; no pointer arguments; never returns.
    unsafe { syscall2(SYS_THREAD_EXIT, 0, 0) };
    // The syscall never returns; loop to satisfy the diverging type.
    loop
    {
        core::hint::spin_loop();
    }
}

/// Exit the whole process with the voluntary exit `code`, from any of its
/// threads. Never returns.
///
/// Issues `SYS_ASPACE_EXIT`: the kernel records
/// `syscall_abi::encode_exit_code(code)` as the address space's terminal end
/// (unless a fault or exit of another thread ended it first) and as the calling
/// thread's exit reason, and posts it to the calling thread's death observers
/// and the address space's, so procmgr reaps the process with it and a
/// waiting parent's `ExitStatus` carries the code. The kernel stops only the
/// calling thread; procmgr's teardown stops the sibling threads once it
/// observes the end.
#[inline]
pub fn process_exit(code: u32) -> !
{
    // SAFETY: syscall2 issues raw syscall instruction; no pointer arguments; never returns.
    unsafe { syscall2(SYS_ASPACE_EXIT, u64::from(code), 0) };
    // The syscall never returns; loop to satisfy the diverging type.
    loop
    {
        core::hint::spin_loop();
    }
}

/// The message registers MR0..MR5 of an IPC syscall: the data words of a
/// message of at most [`MSG_REGS_DATA_MAX`] words. Which machine registers
/// they are is per architecture (`core/kernel/docs/syscalls.md` § Calling
/// Convention).
pub type MsgRegs = [u64; MSG_REGS_DATA_MAX];

/// A message the kernel delivered: a `SYS_IPC_CALL`'s reply or a
/// `SYS_IPC_RECV`'s message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpcDelivery
{
    /// The message label.
    pub label: u64,
    /// The sender's badge for a received message; 0 for a call's reply.
    pub badge: u64,
    /// Data words delivered, at most `MSG_DATA_WORDS_MAX`: in [`regs`](Self::regs)
    /// when at most [`MSG_REGS_DATA_MAX`], in the IPC buffer's data words
    /// otherwise.
    pub data_count: usize,
    /// Capabilities delivered, at most `MSG_CAP_SLOTS_MAX`; their handles are
    /// in the IPC buffer's cap result block, which the kernel writes only when
    /// this is non-zero.
    pub cap_count: usize,
    /// The message registers on return: the data words, when
    /// [`data_count`](Self::data_count) is at most [`MSG_REGS_DATA_MAX`];
    /// unspecified past them, and when the buffer carried the words.
    pub regs: MsgRegs,
}

impl IpcDelivery
{
    /// The delivery a successful return produced, its counts read from the
    /// delivered count word (`syscall_abi::ipc_delivered_counts`) and each
    /// clamped to its ABI bound.
    fn from_return(label: u64, badge: u64, counts: u64, regs: MsgRegs) -> Self
    {
        let bounded = |count: u64, max: usize| usize::try_from(count).map_or(max, |n| n.min(max));
        Self {
            label,
            badge,
            data_count: bounded(ipc_delivered_data_count(counts), MSG_DATA_WORDS_MAX),
            cap_count: bounded(ipc_delivered_cap_count(counts), MSG_CAP_SLOTS_MAX),
            regs,
        }
    }
}

/// Raw `SYS_IPC_CALL` issuing `syscall_ipc_call`. Intended for `shared/ipc`'s
/// `IpcMessage`-snapshot wrapper; other callers should use that higher-level
/// entry point.
///
/// A `data_count` of at most [`MSG_REGS_DATA_MAX`] sends the request's data
/// words from `mr`; a larger one sends them from the IPC buffer's data words,
/// which the caller fills before the call, and `mr` is ignored. The
/// `cap_count` cap handles travel in the IPC buffer's cap block (word
/// `syscall_abi::MSG_CAP_HANDLES_WORD` on), which the caller fills before the
/// call. Returns the reply as an [`IpcDelivery`] on success.
///
/// # Errors
/// Returns a negative `i64` error code, per `SYS_IPC_CALL` in
/// `core/kernel/docs/syscalls.md`: `InvalidCapability` (`ep` is not a live
/// Endpoint cap, or a cap slot is stale or Null), `InsufficientRights` (`ep`
/// lacks Send, or Grant on a cap-bearing call), `InvalidArgument` (the label
/// is `FAULT_LABEL`, which only the kernel sends, a cap slot repeated in one
/// message, or `data_count > MSG_REGS_DATA_MAX` or `cap_count > 0` from a
/// thread with no IPC buffer page), `InvalidAddress` (the
/// IPC buffer page is unmapped), `InvalidState` (another thread's call that
/// carries the same Receive capability is ending its receives), `QuotaExceeded` (a cap's
/// object has its reference count at its 2^30 ceiling), `NoReceiver` (no capability with the
/// Receive right on the endpoint is left, at the call or while it was queued), or `Interrupted`
/// (the call was cancelled while blocked, including by the receiver receiving again
/// before it replied). A `data_count` above `MSG_DATA_WORDS_MAX` or a `cap_count` above
/// `MSG_CAP_SLOTS_MAX` is clamped to the maximum, not rejected. Cap-slot problems are
/// rejected before the caller blocks; a refusal arising only afterwards delivers the
/// message with zero caps.
#[doc(hidden)]
#[inline]
pub fn raw_ipc_call(
    ep: u64,
    label: u64,
    data_count: usize,
    cap_count: usize,
    mr: &MsgRegs,
) -> Result<IpcDelivery, i64>
{
    raw_ipc_call_timeout(ep, label, data_count, cap_count, 0, mr)
}

/// [`raw_ipc_call`] bounded by `timeout_ms` milliseconds over the whole call,
/// its wait for a receiver and its wait for the reply; `0` waits without
/// bound, as [`raw_ipc_call`] does.
///
/// # Errors
/// As [`raw_ipc_call`], and `-6` (`WouldBlock`) when the timeout expired
/// before the reply arrived; a reply the server sends after that fails on the
/// server's side.
#[doc(hidden)]
#[inline]
pub fn raw_ipc_call_timeout(
    ep: u64,
    label: u64,
    data_count: usize,
    cap_count: usize,
    timeout_ms: u32,
    mr: &MsgRegs,
) -> Result<IpcDelivery, i64>
{
    let data_count_u64 = data_count as u64;
    let cap_count_u64 = cap_count as u64;
    let count_arg = syscall_abi::ipc_call_count_arg(data_count_u64, timeout_ms);
    // SAFETY: syscall_ipc_call issues the raw syscall; every argument is a
    // scalar the kernel validates, and the message registers are values. The
    // kernel reads the request words of a message beyond MSG_REGS_DATA_MAX words
    // and the cap handles from, and writes such a reply and delivered handles
    // into, this thread's IPC buffer page; the contract that started
    // this thread dedicates the page to it ([`thread_configure_with_tls`]), so no
    // Rust reference into it is live across this call, which is the raw-wrapper
    // contract's IPC-buffer clause.
    let (ret, reply_label, counts, regs) =
        unsafe { syscall_ipc_call(SYS_IPC_CALL, ep, label, count_arg, cap_count_u64, *mr) };
    if ret < 0
    {
        Err(ret)
    }
    else
    {
        Ok(IpcDelivery::from_return(reply_label, 0, counts, regs))
    }
}

/// Raw `SYS_IPC_RECV`, waiting without bound. Intended for `shared/ipc`'s
/// `IpcMessage`-snapshot wrapper; other callers should use that higher-level
/// entry point.
///
/// Returns the message as an [`IpcDelivery`] on success: its data words in
/// the message registers when at most [`MSG_REGS_DATA_MAX`], in the IPC
/// buffer otherwise.
///
/// # Errors
/// Returns a negative `i64` error code, per `SYS_IPC_RECV` in
/// `core/kernel/docs/syscalls.md`: `InvalidCapability` (`ep` is not a live
/// Endpoint cap), `InsufficientRights` (`ep` lacks Receive), `QuotaExceeded`
/// (this thread's `CSpace` directory is structurally full for an incoming
/// cap transfer), `OutOfMemory` (the `CSpace` slot-page pool is exhausted),
/// `NoReceiver` (every capability with the Receive right on the endpoint,
/// `ep` among them, was freed, before the receive or while it was blocked),
/// or `Interrupted` (an upcall interrupted this thread while the receive was
/// blocked, or a capability with the Receive right on the endpoint that a
/// receive was made through, `ep` or another, left its slot or was sent in a
/// call: `docs/ipc-design.md` § Endpoints; a receiver that still holds the
/// right receives again). The first four refuse the receive before any pending
/// reply is released.
#[doc(hidden)]
#[inline]
pub fn raw_ipc_recv(ep: u64) -> Result<IpcDelivery, i64>
{
    raw_ipc_recv_timeout(ep, 0)
}

/// Raw `SYS_IPC_RECV` under its `timeout_ms` policy: `0` waits without bound
/// (as [`raw_ipc_recv`]), [`WAIT_TRY_ONCE`] (`u64::MAX`) never waits, and
/// any other value waits up to `timeout_ms` milliseconds. A try-once that
/// finds no caller leaves a reply this thread still owes pending.
///
/// # Errors
/// As [`raw_ipc_recv`], and `-6` (`WouldBlock`) on an empty try-once or an
/// expiry.
#[doc(hidden)]
#[inline]
pub fn raw_ipc_recv_timeout(ep: u64, timeout_ms: u64) -> Result<IpcDelivery, i64>
{
    // SAFETY: syscall_ipc_recv issues the raw syscall; `ep` and `timeout_ms`
    // are scalars the kernel validates. The kernel writes a delivered message
    // beyond MSG_REGS_DATA_MAX words and delivered handles into this thread's
    // IPC buffer page; the contract that started this thread
    // dedicates the page to it ([`thread_configure_with_tls`]), so no Rust
    // reference into it is live across this call, which is the raw-wrapper
    // contract's IPC-buffer clause.
    let (ret, label, badge, counts, regs) =
        unsafe { syscall_ipc_recv(SYS_IPC_RECV, ep, timeout_ms) };
    if ret < 0
    {
        Err(ret)
    }
    else
    {
        Ok(IpcDelivery::from_return(label, badge, counts, regs))
    }
}

/// Raw `SYS_IPC_REPLY`. Intended for `shared/ipc`'s `IpcMessage`-snapshot
/// wrapper; other callers should use that higher-level entry point. The data
/// words travel in `mr` or the IPC buffer by `data_count`, and the
/// `cap_count` cap handles in the IPC buffer's cap block, as for
/// [`raw_ipc_call`].
///
/// # Errors
/// Returns a negative `i64` error code, per `SYS_IPC_REPLY` in
/// `core/kernel/docs/syscalls.md`: `InvalidCapability` (no pending reply, or
/// a reply cap slot is stale or Null), `InvalidArgument` (a cap slot
/// repeated in the reply, or `data_count > MSG_REGS_DATA_MAX` or
/// `cap_count > 0` from a thread with no IPC buffer page), `InvalidAddress` (the
/// IPC buffer page is unmapped), `QuotaExceeded` (the caller's `CSpace` directory
/// cannot accept the reply caps, or a reply cap's object has its reference
/// count at its 2^30 ceiling), or `OutOfMemory` (the caller's `CSpace` slot
/// pool cannot back them). The reply never blocks, so it never
/// returns `Interrupted`. A `data_count` above `MSG_DATA_WORDS_MAX` or a
/// `cap_count` above `MSG_CAP_SLOTS_MAX` is clamped to the maximum, not
/// rejected. An error consumes the pending reply: a caller that was pending
/// has already been woken with the `IPC_REPLY_TRANSFER_FAILED` label, so the
/// reply must not be retried.
#[doc(hidden)]
#[inline]
pub fn raw_ipc_reply(
    label: u64,
    data_count: usize,
    cap_count: usize,
    mr: &MsgRegs,
) -> Result<(), i64>
{
    let data_count_u64 = data_count as u64;
    let cap_count_u64 = cap_count as u64;
    // SAFETY: syscall_ipc_reply issues the raw syscall; every argument is a
    // scalar the kernel validates, and the message registers are values. The
    // kernel reads the words of a reply beyond MSG_REGS_DATA_MAX words and the
    // cap handles from this thread's IPC buffer page; the contract that
    // started this thread dedicates the page to it
    // ([`thread_configure_with_tls`]), so no Rust reference into it is live
    // across this call, which is the raw-wrapper contract's IPC-buffer clause.
    let ret =
        unsafe { syscall_ipc_reply(SYS_IPC_REPLY, label, data_count_u64, cap_count_u64, *mr) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Raw `SYS_IPC_REPLY_RECV`: reply to the pending caller as [`raw_ipc_reply`]
/// does, with `label`, `data_count` words in `mr` or the IPC buffer, and
/// `cap_count` cap handles in the IPC buffer's cap block, then receive on
/// `ep` as [`raw_ipc_recv_timeout`] does under its `timeout_ms` policy.
/// Intended for `shared/ipc`'s `IpcMessage`-snapshot wrapper; other callers
/// should use that higher-level entry point.
///
/// Returns the received message as an [`IpcDelivery`] on success.
///
/// # Errors
/// Returns a negative `i64` error code, per `SYS_IPC_REPLY_RECV` in
/// `core/kernel/docs/syscalls.md`: first `InvalidCapability` (`ep` is not a
/// live Endpoint cap), `InsufficientRights` (`ep` lacks Receive),
/// `QuotaExceeded` or `OutOfMemory` (this thread's `CSpace` cannot be
/// pre-allocated for an incoming cap transfer), which refuse the call before
/// the reply, leaving a pending caller bound; then [`raw_ipc_reply`]'s
/// errors, returned without receiving, after which no reply is pending; then
/// [`raw_ipc_recv_timeout`]'s receive errors (`NoReceiver`, `Interrupted`,
/// `WouldBlock`), returned after the reply was made.
#[doc(hidden)]
#[inline]
pub fn raw_ipc_reply_recv(
    ep: u64,
    label: u64,
    data_count: usize,
    cap_count: usize,
    timeout_ms: u64,
    mr: &MsgRegs,
) -> Result<IpcDelivery, i64>
{
    let counts = syscall_abi::ipc_reply_recv_count_arg(data_count as u64, cap_count as u64);
    // SAFETY: syscall_ipc_reply_recv issues the raw syscall; every argument is
    // a scalar the kernel validates, and the message registers are values. The
    // kernel reads a reply beyond MSG_REGS_DATA_MAX words and its cap handles
    // from this thread's IPC buffer page, and writes a received
    // message beyond MSG_REGS_DATA_MAX words and delivered handles there;
    // the contract that started this thread dedicates the page to it
    // ([`thread_configure_with_tls`]), so no Rust reference into it is live
    // across this call, which is the raw-wrapper contract's IPC-buffer clause.
    let (ret, label, badge, counts, regs) =
        unsafe { syscall_ipc_reply_recv(SYS_IPC_REPLY_RECV, ep, label, counts, timeout_ms, *mr) };
    if ret < 0
    {
        Err(ret)
    }
    else
    {
        Ok(IpcDelivery::from_return(label, badge, counts, regs))
    }
}

/// Send `bits` to a notification cap. `bits` must be non-zero.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability` (bad cap),
/// `InsufficientRights` (cap lacks Notify), or `InvalidArgument` (`bits` is
/// zero).
#[inline]
pub fn notification_send(sig: u64, bits: u64) -> Result<(), i64>
{
    // SAFETY: syscall2 issues raw syscall instruction; sig is cap index as u64, bits is bitmask;
    // kernel validates cap and updates notification state.
    let ret = unsafe { syscall2(SYS_NOTIFICATION_SEND, sig, bits) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Block until any bits are set on a notification cap. Returns the acquired bitmask.
///
/// The primary return register holds status (`0` on success, negative
/// `SyscallError` on failure); the bitmask is delivered in the secondary
/// register (rdx / a1). Mirrors `event_recv`; the split avoids aliasing
/// bit-63-set bitmasks with the dispatcher's negative-Err encoding.
///
/// # Errors
/// Returns a negative `i64` error code if the notification cap is invalid or
/// lacks Wait rights; `-16` (`Interrupted`) if the caller is interrupted by an
/// upcall while waiting or the notification is destroyed under it.
#[inline]
pub fn notification_wait(sig: u64) -> Result<u64, i64>
{
    // SAFETY: syscall5_ret2 issues raw syscall instruction; sig is cap
    // index as u64, arg1 = 0 selects indefinite blocking; kernel validates
    // cap and writes the bitmask into the secondary return register.
    let (ret, bits) = unsafe { syscall5_ret2(SYS_NOTIFICATION_WAIT, sig, 0, 0, 0, 0) };
    if ret < 0 { Err(ret) } else { Ok(bits) }
}

/// Block until any bits are set on a notification cap, or until `timeout_ms`
/// elapses. Returns the acquired bitmask (non-zero) on wake, or `Ok(0)`
/// on timeout.
///
/// `timeout_ms == 0` is equivalent to [`notification_wait`] — block
/// indefinitely; `timeout_ms == u64::MAX` ([`WAIT_TRY_ONCE`]) is
/// [`notification_try_wait`], which never blocks.
///
/// Same register layout as [`notification_wait`]: status in the primary register,
/// bitmask in the secondary. Timeout is notified in-band as `bits == 0`
/// (legitimate because `notification_send` rejects zero-bit sends).
///
/// # Errors
/// Returns a negative `i64` error code if the notification cap is invalid or
/// lacks Wait rights; `-16` (`Interrupted`) if the caller is interrupted by an
/// upcall while waiting or the notification is destroyed under it.
#[inline]
pub fn notification_wait_timeout(sig: u64, timeout_ms: u64) -> Result<u64, i64>
{
    // SAFETY: same as `notification_wait`; arg1 carries the timeout sentinel
    // (0 = infinite, matching the single-arg behaviour).
    let (ret, bits) = unsafe { syscall5_ret2(SYS_NOTIFICATION_WAIT, sig, timeout_ms, 0, 0, 0) };
    if ret < 0 { Err(ret) } else { Ok(bits) }
}

/// Take the bits pending on a notification cap without blocking. Returns the
/// bitmask (non-zero), cleared from the notification.
///
/// # Errors
/// Returns `-6` (`WouldBlock`) when no bit is pending, or a negative `i64`
/// error code if the notification cap is invalid or lacks Wait rights.
#[inline]
pub fn notification_try_wait(sig: u64) -> Result<u64, i64>
{
    notification_wait_timeout(sig, WAIT_TRY_ONCE)
}

/// Raw `SYS_CAP_CREATE`: retype `memory_cap` into one new object of
/// `object_type` (a `CAP_TAG_*` value), and return the new capability's handle
/// (slot index plus generation). `core/kernel/docs/syscalls.md`
/// § `SYS_CAP_CREATE` (7) says what `anchor`, `size` and `observers` mean for
/// each type.
///
/// For harness tests of the kernel's own argument validation. Everything else
/// uses the wrapper of the type it creates.
///
/// # Errors
/// Returns a negative `i64` error code, per `SYS_CAP_CREATE`.
#[doc(hidden)]
#[expect(
    clippy::cast_sign_loss,
    reason = "ret is a non-negative cap handle; the kernel keeps bit 63 of every handle clear \
              (syscall_abi::CAP_GEN_BITS)"
)]
#[inline]
pub fn raw_cap_create(
    memory_cap: u64,
    object_type: u64,
    anchor: u64,
    size: u64,
    observers: u64,
) -> Result<u64, i64>
{
    // SAFETY: syscall5 issues the raw syscall; every argument is a cap handle
    // or a scalar the kernel validates, and the call reaches no memory the
    // caller has mapped: the kernel refuses bytes below the retype cursor to
    // every mapping.
    let ret = unsafe {
        syscall5(
            SYS_CAP_CREATE,
            memory_cap,
            object_type,
            anchor,
            size,
            observers,
        )
    };
    if ret < 0 { Err(ret) } else { Ok(ret as u64) }
}

/// Retype a Memory cap into a new Endpoint. Returns the new capability handle
/// (slot index plus generation).
///
/// `memory_cap` is the source Memory-cap slot; it MUST carry `RIGHTS_MEM_RETYPE`
/// and have at least `syscall_abi::retype_class_bytes(d)` of `available_bytes`,
/// `d` being the boot's Endpoint debit (`SystemInfoType::EndpointRetypeBytes`,
/// which the CPU count sizes): 128 B up to 160 CPUs, 512 B up to 1696, a page
/// above. Bytes are debited from the Memory cap and credited back when the
/// Endpoint is destroyed.
///
/// # Errors
/// Returns a negative `i64` error code if `memory_cap` is invalid, lacks
/// `RIGHTS_MEM_RETYPE`, has insufficient `available_bytes`, or the caller's
/// `CSpace`'s slot pool cannot back a fresh slot (`OutOfMemory`; `QuotaExceeded` at the
/// structural ceiling). `QuotaExceeded` also means the Memory object's reference
/// count is at its 2^30 ceiling.
#[inline]
pub fn cap_create_endpoint(memory_cap: u64) -> Result<u64, i64>
{
    raw_cap_create(memory_cap, u64::from(CAP_TAG_ENDPOINT), 0, 0, 0)
}

/// Retype a Memory cap into a new Notification. Returns the new capability
/// handle (slot index plus generation).
///
/// `memory_cap` MUST carry `RIGHTS_MEM_RETYPE` and have at least 128 B of
/// `available_bytes` (the `BIN_128` size class debited). Bytes are debited
/// from the Memory cap and credited back when the Notification is destroyed.
///
/// # Errors
/// As [`cap_create_endpoint`].
#[inline]
pub fn cap_create_notification(memory_cap: u64) -> Result<u64, i64>
{
    raw_cap_create(memory_cap, u64::from(CAP_TAG_NOTIFICATION), 0, 0, 0)
}

/// Retype a Memory cap into a new Endpoint whose capability is linked under
/// `anchor` in the derivation tree. Returns the new capability handle (slot
/// index plus generation).
///
/// As [`cap_create_endpoint`], except that the new capability is not a
/// derivation root: it is the child of `anchor`, an Endpoint capability handle
/// in the caller's `CSpace` (no right required), so a revoke of `anchor` or of
/// any ancestor of it frees the new Endpoint and every capability derived from
/// it, wherever they went. See `core/kernel/docs/syscalls.md`
/// § `SYS_CAP_CREATE` (7).
///
/// # Errors
/// As [`cap_create_endpoint`], and `InvalidCapability` if `anchor` is not a
/// live Endpoint capability (a null handle, 0, is refused here, since the
/// kernel reads it as no anchor and would insert a derivation root). A refused
/// call carves nothing and inserts nothing.
#[inline]
pub fn cap_create_endpoint_anchored(memory_cap: u64, anchor: u64) -> Result<u64, i64>
{
    if anchor == 0
    {
        return Err(SyscallError::InvalidCapability as i64);
    }
    raw_cap_create(memory_cap, u64::from(CAP_TAG_ENDPOINT), anchor, 0, 0)
}

/// Retype a Memory cap into a new Notification whose capability is linked
/// under `anchor` in the derivation tree. Returns the new capability handle
/// (slot index plus generation).
///
/// As [`cap_create_notification`], with `anchor` as for
/// [`cap_create_endpoint_anchored`].
///
/// # Errors
/// As [`cap_create_endpoint_anchored`].
#[inline]
pub fn cap_create_notification_anchored(memory_cap: u64, anchor: u64) -> Result<u64, i64>
{
    if anchor == 0
    {
        return Err(SyscallError::InvalidCapability as i64);
    }
    raw_cap_create(memory_cap, u64::from(CAP_TAG_NOTIFICATION), anchor, 0, 0)
}

/// Retype `pages` pages of a Memory cap into a new `AddressSpace`. Returns the
/// new capability handle (slot index plus generation).
///
/// `memory_cap` must carry `MemRights::RETYPE` and have at least
/// `pages * PAGE_SIZE` of `available_bytes`. The first page is the kernel's
/// wrapper page and the second the root page table; the rest seed the
/// page-table growth pool, which [`pool_donate`] extends. `pages` must be
/// `>= 2`.
///
/// # Errors
/// Returns a negative `i64` error code, per `SYS_CAP_CREATE` in
/// `core/kernel/docs/syscalls.md`: `InvalidArgument` if `pages` is below 2 or
/// `pages * PAGE_SIZE` overflows; `InvalidCapability` if `memory_cap` is
/// invalid, stale, or no Memory cap; `InsufficientRights` if it lacks Retype;
/// `OutOfMemory` if its region or the caller's `CSpace` slot-page pool is
/// exhausted; `QuotaExceeded` if the caller's `CSpace` directory is
/// structurally full or `memory_cap`'s object has its reference count at its
/// 2^30 ceiling.
#[inline]
pub fn cap_create_aspace(memory_cap: u64, pages: u64) -> Result<u64, i64>
{
    raw_cap_create(memory_cap, u64::from(CAP_TAG_ADDRESS_SPACE), 0, pages, 0)
}

/// Retype `pages` pages of a Memory cap into a new `CSpace`. Returns the new
/// capability handle (slot index plus generation).
///
/// `memory_cap` must carry `MemRights::RETYPE` and have at least
/// `pages * PAGE_SIZE` of `available_bytes`. The first page is the kernel's
/// wrapper page; the rest seed the slot-page pool (each backs 56 slots), which
/// [`pool_donate`] extends. `pages` must be `>= 1`.
///
/// A `CSpace` has no slot quota: its capacity is whatever its slot-page
/// pool backs (query via `CAP_INFO_CSPACE_CAPACITY`), bounded only by the
/// directory's structural ceiling.
///
/// # Errors
/// As [`cap_create_aspace`], `pages` being refused only when 0 or
/// overflowing, and `OutOfMemory` also if every id of the kernel's `CSpace`
/// registry is live (the registry holds one id per DRAM page). A later cap
/// insert into the new `CSpace` fails with `OutOfMemory` (-8) when the seeded
/// pool is exhausted (refill it with [`pool_donate`]) and `QuotaExceeded`
/// (-17) at the structural ceiling.
#[inline]
pub fn cap_create_cspace(memory_cap: u64, pages: u64) -> Result<u64, i64>
{
    raw_cap_create(memory_cap, u64::from(CAP_TAG_CSPACE), 0, pages, 0)
}

/// Give `pages` pages of a Memory cap to the growth pool of `target_cap`, an
/// `AddressSpace` capability with Map rights, whose pool backs its page tables,
/// or a `CSpace` capability with Insert rights, whose pool backs its slot pages
/// and capability bodies.
///
/// `memory_cap` must carry `MemRights::RETYPE` and have at least
/// `pages * PAGE_SIZE` of `available_bytes`; the pages return to it when the
/// target is destroyed. Once per record page of the kernel's donation
/// bookkeeping, a donation keeps its first page for that bookkeeping and adds
/// `pages - 1`, so a one-page donation can leave the budget unchanged; read
/// the budget back with `CAP_INFO_ASPACE_PT_BUDGET` or `CAP_INFO_CSPACE_BUDGET`
/// rather than assuming the count.
///
/// # Errors
/// Returns a negative `i64` error code, per `SYS_POOL_DONATE` in
/// `core/kernel/docs/syscalls.md`: `InvalidArgument` if `pages` is 0 or
/// `pages * PAGE_SIZE` overflows; `InvalidCapability` if either handle is
/// invalid, stale, or names another object type; `InsufficientRights` if
/// `memory_cap` lacks Retype or the target its right; `OutOfMemory` if
/// `memory_cap`'s region is exhausted; `QuotaExceeded` if its object has its
/// reference count at its 2^30 ceiling.
#[inline]
pub fn pool_donate(memory_cap: u64, target_cap: u64, pages: u64) -> Result<(), i64>
{
    // SAFETY: syscall3 issues the raw syscall; the arguments are two cap
    // handles and a page count the kernel validates, and the pages it takes
    // are mapped nowhere, as for `raw_cap_create`.
    let ret = unsafe { syscall3(SYS_POOL_DONATE, memory_cap, target_cap, pages) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Retype a Memory cap into a new Thread bound to `aspace_cap` and
/// `cspace_cap`. Returns the new Thread capability handle (slot index plus
/// generation).
///
/// `memory_cap` must carry `MemRights::RETYPE` and have at least
/// `SystemInfoType::ThreadRetypeBytes` of `available_bytes` (1 guard page, 4
/// kstack pages, 1 page for the wrapper and TCB, the FPU/SIMD/V save-area pages the
/// boot CPU sizes, and one shadow-stack page when the kernel runs on shadow stacks; see
/// `cap::retype::dispatch_for(Thread)`).
///
/// Creation priority: with `sched_cap == 0`, `priority` must also be 0 and
/// the thread is created at `PRIORITY_MIN` (floor-only creation needs no
/// scheduling authority). With a `SchedControl` cap, `priority == 0` selects
/// the cap's band floor; a nonzero `priority` must lie within the cap's
/// `[min, max]` band. [`thread_set_priority`] changes it.
///
/// `ipc_buffer` is the user address of the thread's IPC buffer page
/// (`core/kernel/docs/syscalls.md` § IPC Buffer), page-aligned, or 0 for a
/// thread whose messages carry at most [`MSG_REGS_DATA_MAX`] data words and no
/// capability. The kernel checks the address, not that a page is mapped there.
/// The page is dedicated to the thread by the contract that starts it
/// ([`thread_configure_with_tls`]).
///
/// A thread of the caller's own address space starts with the calling thread's
/// fault handlers, every class, and any other thread with none.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability` (a cap is
/// invalid), `InsufficientRights` (a source cap lacks Retype/Map/Insert, or
/// `priority` is outside the `SchedControl` band), `InvalidArgument` (nonzero
/// `priority` without a `SchedControl` cap, or `priority` above
/// `PRIORITY_MAX`), `InvalidAddress` (`ipc_buffer` not page-aligned, or
/// outside the user range), `OutOfMemory` (the Memory cap's `available_bytes` or the
/// caller's `CSpace` slot pool is exhausted), or `QuotaExceeded` (the `CSpace`
/// directory is structurally full, or the reference count of the Memory object
/// or of an endpoint an inherited binding names is at its 2^30 ceiling).
#[inline]
pub fn cap_create_thread(
    memory_cap: u64,
    aspace_cap: u64,
    cspace_cap: u64,
    sched_cap: u64,
    priority: u8,
    ipc_buffer: u64,
) -> Result<u64, i64>
{
    raw_cap_create_thread(
        memory_cap,
        aspace_cap,
        cspace_cap,
        sched_cap,
        u64::from(priority),
        ipc_buffer,
    )
}

/// Raw `SYS_CAP_CREATE_THREAD`: [`cap_create_thread`] with the whole priority
/// register given, for tests of the kernel's check of it.
///
/// # Errors
/// As [`cap_create_thread`].
#[doc(hidden)]
#[expect(
    clippy::cast_sign_loss,
    reason = "ret is a non-negative cap handle; the kernel keeps bit 63 of every handle clear \
              (syscall_abi::CAP_GEN_BITS)"
)]
#[inline]
pub fn raw_cap_create_thread(
    memory_cap: u64,
    aspace_cap: u64,
    cspace_cap: u64,
    sched_cap: u64,
    priority: u64,
    ipc_buffer: u64,
) -> Result<u64, i64>
{
    // SAFETY: syscall6 issues a raw syscall instruction; all arguments are
    // scalars the kernel validates. The new thread reaches `ipc_buffer` only
    // once it runs, under the contract of the call that sets its entry state.
    let ret = unsafe {
        syscall6(
            SYS_CAP_CREATE_THREAD,
            memory_cap,
            aspace_cap,
            cspace_cap,
            sched_cap,
            priority,
            ipc_buffer,
        )
    };
    if ret < 0 { Err(ret) } else { Ok(ret as u64) }
}

/// Map `page_count` pages of a Memory cap into an address space.
///
/// - `memory_cap`: capability handle (slot index plus generation) of the source Memory cap.
/// - `aspace_cap`: capability handle (slot index plus generation) of the target `AddressSpace`.
/// - `virt`: virtual address to map at (page-aligned and below the kernel's
///   `user_va_top`; see `core/kernel/docs/arch-interface.md` § `paging`, `user_va_top`).
/// - `offset_pages`: first page within the memory region to map.
/// - `page_count`: number of pages to map.
/// - `prot_bits`: explicit permission bits (bit 0 = READ, bit 1 = WRITE,
///   bit 2 = EXECUTE; bit 0 grants nothing of its own but makes a read-only
///   request non-zero). Must be a subset of the Memory cap's rights. If no
///   permission bit is set, permissions are derived from the Memory cap's
///   rights directly. `MAP_SHARED_TEXT` (bit 8) may join them: it marks the
///   mapped frames as shared text, so a text write to them is refused until
///   their last mapping goes. Any other bit is refused.
///
/// W^X is enforced: WRITE and EXECUTE may not both be set. A page already
/// mapped in the span is remapped to the new frame. The range may not reach
/// bytes the Memory cap has retyped into kernel objects: it must start at or
/// above the cap's page-rounded retype cursor (`core/kernel/docs/syscalls.md`
/// § `SYS_MEM_MAP`).
///
/// # Safety
/// When `aspace_cap` names the calling program's own address space, no page
/// of the span `[virt, virt + page_count * 4096)` may hold a live Rust object
/// or the IPC buffer page of any of its threads: the call replaces
/// whatever the span maps, changing those bytes outside the compiler's
/// knowledge. A part of a live object counts only when the program reads or
/// writes it after the call or a live reference or `Box` covers it: a part
/// the program reaches only through raw pointers that never touch the span,
/// such as an unused guard field of a static, may lie in it. A call on
/// another address space changes nothing the calling program runs on, and
/// neither does a refusal of the first 2 MiB piece's checks. The kernel maps
/// the span in pieces, checking each piece before it maps a page of it, and
/// an error from a later piece (`InvalidArgument`, `InvalidCapability`) or
/// an `OutOfMemory` leaves the pages before it mapped, so the contract covers
/// the whole span even for a call that fails.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidAddress` (`virt` unaligned,
/// non-canonical, below `USER_VA_FLOOR`, or the range leaves the user half),
/// `InvalidArgument` (`prot_bits` sets an unknown bit, zero page count,
/// overflow, the range runs past the memory region, or `offset_pages` lies
/// below the retype cursor),
/// `InvalidCapability` (also when `memory_cap` is revoked or deleted while
/// the call runs), `InsufficientRights` (requested permissions exceed the
/// cap's rights), `WxViolation`, or `OutOfMemory` (page-table
/// allocation, or a frame already named by 2^31 - 1 user mappings).
#[inline]
pub unsafe fn mem_map(
    memory_cap: u64,
    aspace_cap: u64,
    virt: u64,
    offset_pages: u64,
    page_count: u64,
    prot_bits: u64,
) -> Result<(), i64>
{
    // SAFETY: syscall6_continued issues the raw syscall; every argument is a
    // scalar the kernel validates (cap indices, virtual address, page offset,
    // count, prot bits), and every argument register is declared clobbered, as
    // a continued call rewrites them. The caller's contract keeps the span off
    // live Rust objects and the IPC buffer page, which is the raw-wrapper
    // contract's mapping clause.
    let ret = unsafe {
        syscall6_continued(
            SYS_MEM_MAP,
            memory_cap,
            aspace_cap,
            virt,
            offset_pages,
            page_count,
            prot_bits,
        )
    };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Remove `page_count` mappings starting at `virt` from `aspace_cap`.
///
/// Clears leaf PTEs only; intermediate page tables persist until the address
/// space is destroyed. To also reclaim now-empty intermediate tables to the
/// page-table growth pool, use [`mem_unmap_reclaim`].
///
/// Unmapping a page that is not mapped is a no-op (not an error).
/// `virt` must be page-aligned and in the user address range.
///
/// # Safety
/// When `aspace_cap` names the calling program's own address space, no page
/// of the span `[virt, virt + page_count * 4096)` may hold a live Rust object
/// or the IPC buffer page of any of its threads: an access to an
/// unmapped page faults where the compiler assumes the object valid. A part
/// of a live object counts only when the program reads or writes it after
/// the call or a live reference or `Box` covers it: a part the program
/// reaches only through raw pointers that never touch the span, such as an
/// unused guard field of a static (ktest's `GuardedStack`), may lie in it.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidAddress` (`virt` unaligned,
/// below `USER_VA_FLOOR`, or the range leaves the user half),
/// `InvalidArgument` (zero page count or overflow), `InvalidCapability`, or
/// `InsufficientRights` (cap lacks Map).
#[inline]
pub unsafe fn mem_unmap(aspace_cap: u64, virt: u64, page_count: u64) -> Result<(), i64>
{
    // SAFETY: syscall4_continued issues the raw syscall; every argument is a
    // scalar the kernel validates (cap index, virtual address, page count,
    // flags = 0; arg3 is passed explicitly so it is never an uninitialised
    // register, as the flag path keys on it), and every argument register is
    // declared clobbered, as a continued call rewrites them. The caller's
    // contract keeps the span off live Rust objects and the IPC
    // page, the raw-wrapper mapping clause.
    let ret = unsafe { syscall4_continued(SYS_MEM_UNMAP, aspace_cap, virt, page_count, 0) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Like [`mem_unmap`], but additionally reclaims every intermediate page table
/// the cleared span leaves empty back to `aspace_cap`'s page-table growth pool
/// (crediting `pt_growth_budget_bytes`). The kernel tears the span down in
/// 2 MiB pieces, each closed by a TLB and paging-structure-cache shootdown,
/// plus one invalidation each time the cleared frames overflow the kernel's
/// frame-map release batch.
///
/// Intended for region teardown (memmgr `UNREGISTER_REGION`): a table the
/// span covers only in part is reclaimed by the call that clears its last
/// entry, so a region unmapped in spans gives back every table it emptied.
///
/// # Safety
/// The contract of [`mem_unmap`].
///
/// # Errors
/// The same codes as [`mem_unmap`].
#[inline]
pub unsafe fn mem_unmap_reclaim(aspace_cap: u64, virt: u64, page_count: u64) -> Result<(), i64>
{
    // SAFETY: syscall4_continued issues the raw syscall; every argument is a
    // scalar the kernel validates (cap index, virtual address, page count,
    // reclaim flag), and every argument register is declared clobbered, as a
    // continued call rewrites them. The caller's contract (`mem_unmap`'s)
    // keeps the span off live Rust objects and the IPC buffer page, the
    // raw-wrapper mapping clause.
    let ret = unsafe {
        syscall4_continued(
            SYS_MEM_UNMAP,
            aspace_cap,
            virt,
            page_count,
            MEM_UNMAP_RECLAIM_PTS,
        )
    };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Change permission flags on `page_count` existing mappings in `aspace_cap`.
///
/// `memory_cap` authorises the requested permissions: they must be a subset of
/// the Memory cap's rights. `prot` encoding: bit 1 = WRITE, bit 2 = EXECUTE;
/// bit 0 (READ) grants nothing, and any other bit is refused.
/// Each page is also bounded by the WRITE and EXECUTE rights of the cap that
/// mapped it: a page mapped through a Map-only cap stays read-only, and an
/// `mmio_map` page never becomes executable. W^X is enforced. Returns an
/// error if any page is not currently mapped.
///
/// # Safety
/// When `aspace_cap` names the calling program's own address space, no page
/// of the span `[virt, virt + page_count * 4096)` may hold a live Rust object
/// or the IPC buffer page of any of its threads whose accesses the
/// new permissions would refuse: an access the compiler assumes valid would
/// fault. A part of a live object counts only when the program accesses it
/// after the call or a live reference or `Box` covers it: a part the program
/// reaches only through raw pointers that never touch the span may lie in it.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidAddress` (`virt` unaligned,
/// below `USER_VA_FLOOR`, the range leaves the user half, or a page in it is
/// not mapped),
/// `InvalidArgument` (`prot` sets a bit other than READ, WRITE and EXECUTE,
/// zero page count, overflow, or no free frame during the page-table walk),
/// `WxViolation`, `InvalidCapability`, or
/// `InsufficientRights` (requested permissions exceed the cap's rights or
/// those of the cap that mapped a page; earlier pages stay changed).
#[inline]
pub unsafe fn mem_protect(
    memory_cap: u64,
    aspace_cap: u64,
    virt: u64,
    page_count: u64,
    prot: u64,
) -> Result<(), i64>
{
    // SAFETY: syscall5_continued issues the raw syscall; every argument is a
    // scalar the kernel validates (cap indices, virtual address, page count,
    // protection flags), and every argument register is declared clobbered, as
    // a continued call rewrites them. The caller's contract keeps the span off
    // live Rust objects and the IPC buffer page, the raw-wrapper mapping
    // clause.
    let ret = unsafe {
        syscall5_continued(
            SYS_MEM_PROTECT,
            memory_cap,
            aspace_cap,
            virt,
            page_count,
            prot,
        )
    };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Carve a virgin tail off `memory_cap`.
///
/// `split_offset` is in bytes and must be page-aligned, > 0, < the memory
/// region size, and at or above the next page boundary above the cap's highest
/// live retype offset (a cap that has never been retyped has bump = 0,
/// so any in-range page-aligned offset is acceptable).
///
/// The parent (`memory_cap`) stays in its slot; its `size` shrinks to
/// `split_offset`, and the carved length moves from its `available_bytes` to
/// the tail's whatever rights `memory_cap` has, unless the region was minted
/// without `RETYPE`, where both stay 0. A new
/// child cap covering `[base + split_offset, base + orig_size)` is
/// inserted in the caller's `CSpace` as a derivation root. Returns the tail's capability
/// handle (slot index plus generation). The parent's object must be named by
/// `memory_cap`'s slot alone: no derivation or copy of it, in any `CSpace`, may be live
/// (core/kernel/docs/syscalls.md § `SYS_MEMORY_SPLIT`).
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidArgument` (`split_offset`
/// not page-aligned, out of range, inside the cap's bump region, or another
/// slot names the parent's object), `InvalidCapability` (also a parent a
/// concurrent delete freed before the tail was inserted), `InsufficientRights` (cap lacks Map),
/// `OutOfMemory` (the caller's `CSpace` pool cannot back the tail's slot or its body,
/// which comes from the pool's body arena; `syscall_abi::cspace_topup_pages`), or
/// `QuotaExceeded` (`CSpace` directory structurally full).
#[expect(
    clippy::cast_sign_loss,
    reason = "ret is a non-negative cap handle; the kernel keeps bit 63 of every handle clear \
              (syscall_abi::CAP_GEN_BITS)"
)]
#[inline]
pub fn memory_split(memory_cap: u64, split_offset: u64) -> Result<u64, i64>
{
    // SAFETY: syscall3 issues raw syscall instruction; memory_cap is cap index as u64, split_offset
    // is byte offset; kernel validates cap and offset, returns the tail's cap handle.
    let ret = unsafe { syscall3(SYS_MEMORY_SPLIT, memory_cap, split_offset, 0) };
    if ret < 0 { Err(ret) } else { Ok(ret as u64) }
}

/// Absorb a virgin tail Memory cap back into its parent.
///
/// Inverse of [`memory_split`]. `parent_cap` covers the
/// physically-lower half and `tail_cap` the upper;
/// `parent.base + parent.size == tail.base` is required. Both caps must
/// share the same rights and `owns_memory` state, and
/// each object must be named by its own slot alone (no live derivation or
/// copy of either, in any `CSpace`). The tail must be virgin (no live
/// retypes against it).
///
/// `parent_cap`'s slot stays valid; its `size` and `available_bytes`
/// grow to cover the absorbed tail. `tail_cap`'s slot is freed; the tail
/// `MemoryObject` is dec-ref'd without buddy-freeing the underlying
/// physical region (parent now covers it), and a create call that resolved
/// `tail_cap` before the merge fails with `OutOfMemory`.
///
/// Used by memmgr to merge a run joining its free pool with each adjacent
/// pooled run.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidArgument` (same slot or
/// object, rights or ownership-flag mismatch, not contiguous, tail not
/// virgin, or another slot names either object),
/// `InvalidCapability` (also a cap a concurrent delete freed before the
/// merge took the derivation lock), or `InsufficientRights` (either cap lacks
/// Map).
#[inline]
pub fn memory_merge(parent_cap: u64, tail_cap: u64) -> Result<(), i64>
{
    // SAFETY: syscall3 issues raw syscall instruction; both caps are cap handles;
    // kernel validates contiguity, rights, and derivation invariants.
    let ret = unsafe { syscall3(SYS_MEMORY_MERGE, parent_cap, tail_cap, 0) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Zero `page_count` pages of `memory_cap` from page `offset_pages`,
/// through the kernel's direct map: no mapping of the pages is needed. The cap
/// needs Map and Write, and the range lies at or above the page-rounded retype
/// cursor (`core/kernel/docs/syscalls.md` § `SYS_MEMORY_ZERO` (79)).
///
/// Returns once every page is zeroed. The kernel zeroes 16-page batches and
/// may end an entry between two of them so that the caller can be preempted,
/// held or given an upcall; it then continues the call from the first page
/// not zeroed (`core/kernel/docs/syscalls.md` § Continued Syscalls), which the
/// caller does not see.
///
/// # Safety
/// When a page of the range is mapped in the calling program's own address
/// space, at any address, the call changes the program's memory under
/// whatever the page holds:
/// - the range holds no Rust object a store of zero bytes would make
///   invalid, and no reference to it is live;
/// - the range holds no code the program may execute;
/// - no other access to the range runs concurrently with the call, except a
///   volatile read, which may see any byte of a word before or after its
///   zero.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidArgument` (`page_count`
/// zero, the range past the cap's end or overflowing, or below the retype
/// cursor), `InvalidCapability` (also the handle deleted or revoked while the
/// call runs), `InsufficientRights` (the cap lacks Map or Write), or
/// `OutOfMemory` (a frame's mapping count is saturated). An error after some
/// pages were zeroed leaves the pages before the failing batch zeroed and the
/// rest as they were.
#[inline]
pub unsafe fn memory_zero(memory_cap: u64, offset_pages: u64, page_count: u64) -> Result<(), i64>
{
    // SAFETY: syscall3_continued issues the raw syscall instruction, every
    // argument register declared clobbered, as a continued call rewrites
    // them; the kernel writes only the cap's frames, which the caller's
    // contract covers.
    let ret = unsafe { syscall3_continued(SYS_MEMORY_ZERO, memory_cap, offset_pages, page_count) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Copy `page_count` pages of the calling program's memory, from `src_va`,
/// into `memory_cap` from page `offset_pages`, through the kernel's direct
/// map: no mapping of the cap's pages is needed. The cap needs Map and Write,
/// the range lies at or above the page-rounded retype cursor, and `src_va` is
/// page-aligned (`core/kernel/docs/syscalls.md` § `SYS_MEMORY_WRITE` (83)).
///
/// Returns once every page is written. The kernel writes 16-page batches and
/// may end an entry between two of them, or at a source page that stops it
/// after the entry wrote a page, and then continues the call from the first
/// page not written (`core/kernel/docs/syscalls.md` § Continued Syscalls),
/// which the caller does not see.
///
/// Pages are copied in ascending order, each read from the source as it
/// stands when it is read: a source page that is the destination page of the
/// same index is left unchanged, one that is an earlier destination page
/// reads what the call wrote there, and a later one what it held before.
///
/// # Safety
/// When a page of the destination range is mapped in the calling program's
/// own address space, at any address, the call changes the program's memory
/// under whatever the page holds:
/// - the range holds no Rust object a store of the source's bytes would make
///   invalid, and no reference to it is live;
/// - the range holds no code the program may execute;
/// - no other access to the range runs concurrently with the call, except a
///   volatile read, which may see any byte of a word before or after its
///   store.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidArgument` (`page_count`
/// zero, the range past the cap's end or overflowing, or below the retype
/// cursor), `InvalidAddress` (`src_va` not page-aligned, the source range not
/// wholly in the user range, a source page that faulted with no fault handler
/// to resolve it, or one that is device memory), `InvalidCapability` (also
/// the handle deleted or revoked while the call runs), `InsufficientRights`
/// (the cap lacks Map or Write), or `OutOfMemory` (a frame's mapping count is
/// saturated). An error after some pages were written leaves the pages before
/// the failing one written and the rest as they were.
#[inline]
pub unsafe fn memory_write(
    memory_cap: u64,
    offset_pages: u64,
    page_count: u64,
    src_va: u64,
) -> Result<(), i64>
{
    // SAFETY: syscall4_continued issues the raw syscall instruction, every
    // argument register declared clobbered, as a continued call rewrites
    // them; the kernel writes only the cap's frames, which the caller's
    // contract covers, and reads the source only from pages its tables map
    // readable, as normal memory.
    let ret = unsafe {
        syscall4_continued(
            SYS_MEMORY_WRITE,
            memory_cap,
            offset_pages,
            page_count,
            src_va,
        )
    };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Copy `page_count` pages of `src_cap` from page `src_offset` into
/// `dst_cap` from page `dst_offset`, through the kernel's direct map: no
/// mapping of either cap's pages is needed. The source cap needs Map, the
/// destination Map and Write; each range lies inside its cap and at or above
/// its page-rounded retype cursor, the source below the top of RAM, and the
/// two share no frame (`core/kernel/docs/syscalls.md` § `SYS_MEMORY_COPY`
/// (84)).
///
/// Returns once every page is copied. The kernel copies 16-page batches and
/// may end an entry between two of them so that the caller can be preempted,
/// held or given an upcall; it then continues the call from the first page
/// not copied (`core/kernel/docs/syscalls.md` § Continued Syscalls), which the
/// caller does not see.
///
/// # Safety
/// When a page of the destination range is mapped in the calling program's
/// own address space, at any address, the call changes the program's memory
/// under whatever the page holds, as [`memory_write`] does: its `# Safety`
/// conditions hold for the destination range.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidArgument` (`page_count`
/// zero, a range past its cap's end or overflowing, below its retype cursor,
/// or the two ranges sharing a frame), `InvalidAddress` (the source range not
/// wholly below the top of RAM), `InvalidCapability` (also a handle deleted
/// or revoked while the call runs), `InsufficientRights` (the source cap lacks
/// Map, or the destination cap Map or Write), or `OutOfMemory` (a frame's
/// mapping count is saturated). An error after some pages were copied leaves
/// the destination pages before the failing batch written and the rest as
/// they were.
#[inline]
pub unsafe fn memory_copy(
    dst_cap: u64,
    dst_offset: u64,
    page_count: u64,
    src_cap: u64,
    src_offset: u64,
) -> Result<(), i64>
{
    // SAFETY: syscall5_continued issues the raw syscall instruction, every
    // argument register declared clobbered, as a continued call rewrites
    // them; the kernel writes only the destination cap's frames, which the
    // caller's contract covers, and reads no memory of the caller.
    let ret = unsafe {
        syscall5_continued(
            SYS_MEMORY_COPY,
            dst_cap,
            dst_offset,
            page_count,
            src_cap,
            src_offset,
        )
    };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Set the entry point, stack, and initial argument for a thread cap.
///
/// The thread must be in `Created` state (not yet started). Call
/// [`thread_start`] afterwards to make it runnable. The thread starts with
/// `tls_base == 0` (no TLS); use [`thread_configure_with_tls`] when the
/// thread needs a preset thread-local-storage pointer.
///
/// # Safety
/// The contract of [`thread_configure_with_tls`], with `tls_base` 0.
///
/// # Errors
/// As [`thread_configure_with_tls`].
#[inline]
pub unsafe fn thread_configure(
    thread_cap: u64,
    entry: u64,
    stack_ptr: u64,
    arg: u64,
) -> Result<(), i64>
{
    // SAFETY: the caller's contract is `thread_configure_with_tls`'s with
    // `tls_base` 0, which names no TLS block.
    unsafe { thread_configure_with_tls(thread_cap, entry, stack_ptr, arg, 0) }
}

/// Same as [`thread_configure`] but also sets the initial `tls_base`.
///
/// Writes, with `SYS_THREAD_WRITE_REGS`, a register file whose other registers
/// are zero. `stack_ptr` is rounded down to the stack pointer the entry ABI
/// gives a function at its first instruction. `tls_base` is the thread's
/// `IA32_FS_BASE` (x86-64) or `tp` (RISC-V) when it first runs. Pass `0` for a
/// thread that does not use TLS.
///
/// # Safety
/// When the thread is bound to the calling program's own address space, the
/// thread, once started, runs on what these arguments name, so:
/// - `entry` must be the address of a function with the entry ABI the kernel
///   starts a thread on (`extern "C" fn(u64) -> !`, taking `arg`), which does
///   not return;
/// - `stack_ptr` must be the top of a stack dedicated to this thread from its
///   start until it exits: no live Rust object and no other thread's stack
///   lies in the part the thread uses;
/// - `tls_base` must be 0 or the thread pointer of a TLS block dedicated to
///   this thread in the same way, laid out as the program's TLS model
///   requires;
/// - the IPC buffer page [`cap_create_thread`] gave the thread, if any, is
///   dedicated to it in the same way: it holds no Rust object other than the
///   IPC buffer itself, which is accessed only through raw pointers; no Rust
///   reference into it is live across an IPC syscall the thread makes; and no
///   other thread has the same page.
///
/// A thread bound to another address space touches none of the calling
/// program's memory, and a call the kernel refuses configures nothing.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability` if the thread cap
/// is invalid, `InsufficientRights` if it lacks Control rights,
/// `InvalidState` if the thread has started and is in no fault delivery, or
/// `InvalidArgument` if `entry`, `stack_ptr` or, on x86-64, `tls_base` is not a
/// user address.
#[inline]
pub unsafe fn thread_configure_with_tls(
    thread_cap: u64,
    entry: u64,
    stack_ptr: u64,
    arg: u64,
    tls_base: u64,
) -> Result<(), i64>
{
    let regs = entry_regs(entry, stack_ptr, arg, tls_base);
    // SAFETY: `regs` is a live register file of the size named; the caller's
    // contract dedicates the entry, the stack, the TLS block and the IPC buffer
    // page to the thread, which is this callee's.
    unsafe { thread_write_regs_raw(thread_cap, regs.as_ptr().cast(), size_of_val(&regs)) }
}

/// Start a `Created` thread: move it to `Ready` and enqueue it. A thread
/// starts once.
///
/// Its registers must have been written first, with [`thread_configure`],
/// [`thread_configure_with_tls`] or [`thread_write_regs`].
///
/// A thread of a held address space (`SYS_ASPACE_HOLD`) is not started: the
/// call returns `Ok` and the release starts it (`core/kernel/docs/syscalls.md`
/// § `SYS_ASPACE_HOLD` (71)).
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability` if the thread cap
/// is invalid, `InsufficientRights` if it lacks Control rights, or
/// `InvalidArgument` if the thread's registers were never written or it is not
/// `Created` when the start commits.
#[inline]
pub fn thread_start(thread_cap: u64) -> Result<(), i64>
{
    // SAFETY: syscall2 issues raw syscall instruction; thread_cap is cap index as u64;
    // kernel validates cap and enqueues thread.
    let ret = unsafe { syscall2(SYS_THREAD_START, thread_cap, 0) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Raw `SYS_CAP_DERIVE`: make a child of `source` and return its handle in
/// the `CSpace` that received it. `core/kernel/docs/syscalls.md`
/// § `SYS_CAP_DERIVE` (14) says what each argument means; 0 for the
/// destination, the badge, the offset and the length keeps the caller's
/// `CSpace`, the source's badge, and its whole range.
///
/// [`cap_derive`], [`cap_derive_badge`], [`cap_derive_range`] and
/// [`cap_copy`] each set the arguments their name says.
///
/// # Errors
/// Returns a negative `i64` error code, per `SYS_CAP_DERIVE`.
#[doc(hidden)]
#[expect(
    clippy::cast_sign_loss,
    reason = "ret is a non-negative cap handle; the kernel keeps bit 63 of every handle clear \
              (syscall_abi::CAP_GEN_BITS)"
)]
#[inline]
pub fn raw_cap_derive(
    source: u64,
    rights_mask: u64,
    dest_cspace_cap: u64,
    badge: u64,
    offset: u64,
    length: u64,
) -> Result<u64, i64>
{
    // SAFETY: syscall6 issues the raw syscall; every argument is a cap handle
    // or a scalar the kernel validates, and the call reaches no caller memory.
    let ret = unsafe {
        syscall6(
            SYS_CAP_DERIVE,
            source,
            rights_mask,
            dest_cspace_cap,
            badge,
            offset,
            length,
        )
    };
    if ret < 0 { Err(ret) } else { Ok(ret as u64) }
}

/// Give another `CSpace` a copy of a capability of the caller's
/// (`SYS_CAP_DERIVE` with a destination).
///
/// - `src_slot`: capability handle (slot index plus generation) of the source
///   in the caller's `CSpace`.
/// - `dest_cspace_cap`: capability handle of the destination `CSpace`.
/// - `rights_mask`: bitmask of rights to grant. The effective rights are the
///   intersection of this mask and the source cap's rights — pass `RIGHTS_ALL`
///   to copy with the same rights as the source.
///
/// Returns the new capability's handle in the destination `CSpace` (slot
/// index and generation, per docs/capability-model.md § Capability Handle
/// Format). The copy is a derivation child of the source and inherits its
/// badge. The copy of an `Mmio`, `IoPort`, or `Interrupt` capability
/// references a fresh object over the same range, so mappings, port bindings,
/// and the interrupt binding made through it are withdrawn when it goes
/// (docs/capability-model.md § Interrupt, § Mmio, § `IoPort`).
///
/// # Errors
/// Returns a negative `i64` error code if either cap is invalid,
/// `dest_cspace_cap` lacks Insert, or the destination `CSpace`'s slot pool
/// cannot back a fresh slot (`OutOfMemory`; refill it with [`pool_donate`];
/// `QuotaExceeded` at the structural ceiling). For an `Mmio`,
/// `IoPort`, or `Interrupt` source, `QuotaExceeded` also means its range
/// already has 2^31 - 1 live copies, and `OutOfMemory` that the destination
/// `CSpace`'s pool cannot back the fresh object; for any other source,
/// `QuotaExceeded` also means the object's reference count is at its 2^30
/// ceiling. `InvalidCapability`
/// also covers a source a concurrent delete, move, or revoke freed before the
/// copy was linked. A `dest_cspace_cap` of 0 is
/// refused here with `InvalidCapability`: the kernel reads it as the caller's
/// own `CSpace`.
#[inline]
pub fn cap_copy(src_slot: u64, dest_cspace_cap: u64, rights_mask: u64) -> Result<u64, i64>
{
    if dest_cspace_cap == 0
    {
        return Err(SyscallError::InvalidCapability as i64);
    }
    raw_cap_derive(src_slot, rights_mask, dest_cspace_cap, 0, 0, 0)
}

/// Attenuate a capability within the caller's own `CSpace` (`SYS_CAP_DERIVE`).
///
/// Creates a new slot in the caller's `CSpace` with `rights_mask & src_rights`.
/// The new slot is a derivation child of the source; for an `Mmio`, `IoPort`,
/// or `Interrupt` source it references a fresh object over the same range, as
/// for [`cap_copy`].
///
/// Returns the new capability handle (slot index plus generation).
///
/// # Errors
/// As [`cap_copy`], the caller's own `CSpace` being the destination.
#[inline]
pub fn cap_derive(src_slot: u64, rights_mask: u64) -> Result<u64, i64>
{
    raw_cap_derive(src_slot, rights_mask, 0, 0, 0, 0)
}

/// [`cap_derive`] with a badge attached (`SYS_CAP_DERIVE` with a badge).
///
/// The badge is delivered to the receiver on `ipc_recv`
/// when the capability is used for IPC.
///
/// `badge` must be non-zero. The source capability must have `badge == 0`
/// (no re-badging).
///
/// # Errors
/// As [`cap_derive`], and `InvalidArgument` if the source already has a badge
/// or `badge` is 0 (refused here, since the kernel reads 0 as no badge of its
/// own for the child).
#[inline]
pub fn cap_derive_badge(src_slot: u64, rights_mask: u64, badge: u64) -> Result<u64, i64>
{
    if badge == 0
    {
        return Err(SyscallError::InvalidArgument as i64);
    }
    raw_cap_derive(src_slot, rights_mask, 0, badge, 0, 0)
}

/// [`cap_derive`] over part of the source's range (`SYS_CAP_DERIVE` with a
/// range): `length` units from `offset`, which counts from the start of the
/// source's range.
///
/// The source is an `Mmio` capability (bytes, both page-aligned), an
/// `Interrupt` capability (interrupt ids), an `IoPort` capability (ports), or a
/// `SchedControl` capability (priority levels). It keeps its whole range, and
/// two children of it may overlap, so a caller that hands out ranges as
/// exclusive keeps the account of them itself.
///
/// # Errors
/// As [`cap_derive`], and `InvalidArgument` for a source of another type, a
/// range that does not lie in the source's, one that is not page-aligned for
/// `Mmio`, or a `length` of 0 (refused here, since the kernel reads it as the
/// whole range).
#[inline]
pub fn cap_derive_range(
    src_slot: u64,
    rights_mask: u64,
    offset: u64,
    length: u64,
) -> Result<u64, i64>
{
    if length == 0
    {
        return Err(SyscallError::InvalidArgument as i64);
    }
    raw_cap_derive(src_slot, rights_mask, 0, 0, offset, length)
}

/// [`cap_derive_range`] into another `CSpace` (`SYS_CAP_DERIVE` with a range and
/// a destination): the child's slot and its object are `dest_cspace_cap`'s to
/// fund, and the returned handle is one of that `CSpace`.
///
/// # Errors
/// As [`cap_copy`] for the destination and [`cap_derive_range`] for the range.
#[inline]
pub fn cap_copy_range(
    src_slot: u64,
    dest_cspace_cap: u64,
    rights_mask: u64,
    offset: u64,
    length: u64,
) -> Result<u64, i64>
{
    if dest_cspace_cap == 0
    {
        return Err(SyscallError::InvalidCapability as i64);
    }
    if length == 0
    {
        return Err(SyscallError::InvalidArgument as i64);
    }
    raw_cap_derive(src_slot, rights_mask, dest_cspace_cap, 0, offset, length)
}

/// Read the badge of `cap`, an Endpoint capability the caller holds, proving
/// with `recv_cap`, a capability carrying `RIGHTS_EP_RECEIVE` on the same
/// endpoint, that the caller serves it (`SYS_ENDPOINT_BADGE`). `0` for an
/// un-badged cap.
///
/// A server reads this way the badge of a capability on its own endpoint that
/// a client handed it, which names what the badge names to the server's
/// receive path (`docs/capability-model.md` § Badges).
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability` if either handle
/// is null, stale, empty, or not an Endpoint cap; `InsufficientRights` if
/// `recv_cap` lacks `RIGHTS_EP_RECEIVE`; `InvalidArgument` if the two caps
/// name different endpoints.
#[inline]
pub fn endpoint_badge(recv_cap: u64, cap: u64) -> Result<u64, i64>
{
    // SAFETY: syscall5_ret2 issues raw syscall instruction; both arguments are
    // cap handles the kernel validates; the badge comes back in the secondary
    // register.
    let (ret, badge) = unsafe { syscall5_ret2(SYS_ENDPOINT_BADGE, recv_cap, cap, 0, 0, 0) };
    if ret < 0 { Err(ret) } else { Ok(badge) }
}

/// Ask whether `cap`, any capability the caller holds, names the endpoint of
/// `key`, an Endpoint capability carrying `RIGHTS_EP_IDENTIFY`
/// (`SYS_ENDPOINT_IDENTIFY`). `false` for a capability on another endpoint
/// and for one of another type alike.
///
/// The endpoint's owner hands the right on a capability it wants its holder to
/// recognize, such as a session capability; a holder then finds, among the
/// capabilities it holds, those that reach the same server
/// (`docs/capability-model.md` § IPC Endpoint).
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability` if `key` is
/// null, stale, empty, or not an Endpoint cap, or `cap` is null, stale, or
/// empty; `InsufficientRights` if `key` lacks `RIGHTS_EP_IDENTIFY`.
#[inline]
pub fn endpoint_identify(key: u64, cap: u64) -> Result<bool, i64>
{
    // SAFETY: syscall2 issues raw syscall instruction; both arguments are cap
    // handles the kernel validates; it returns 1 or 0, or an error code.
    let ret = unsafe { syscall2(SYS_ENDPOINT_IDENTIFY, key, cap) };
    if ret < 0 { Err(ret) } else { Ok(ret != 0) }
}

/// Bind `event_queue_cap` to receive `(0, correlator)` once, the first time
/// the kernel finds the object `cap` names at one reference after the bind,
/// or at the object's death (`SYS_CAP_BIND_SOLE_REFERENCE`).
///
/// A reference is what `CAP_INFO_SOLE_REFERENCE` counts: every slot naming
/// the object and every kernel-internal one. A lender that keeps one slot and
/// hands out its copies learns this way that the copies are gone. The binding
/// is one-shot and binds the object, not the slot: the remaining reference
/// may be any holder's, so a binder makes `correlator` name its slot and a
/// generation, and drops a post for a slot it has since reused. Each binding
/// takes one observer node from `event_queue_cap`'s pool
/// ([`event_queue_create_observed`]) until it posts. The post can reach the
/// queue just after the call whose release made it returns, this one
/// included, so a binder waits for it on the queue and does not poll once.
///
/// Requires `POST` on `event_queue_cap`; `cap` may be of any type.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability`,
/// `InsufficientRights` (the event queue lacks Post), `OutOfMemory` (the
/// event queue has no free observer node), or `QuotaExceeded` (the event
/// queue's reference count is at its limit).
#[inline]
pub fn cap_bind_sole_reference(cap: u64, event_queue_cap: u64, correlator: u64) -> Result<(), i64>
{
    // SAFETY: syscall3 issues raw syscall instruction; the cap handles and the
    // correlator are plain scalar values the kernel validates.
    let ret = unsafe {
        syscall3(
            SYS_CAP_BIND_SOLE_REFERENCE,
            cap,
            event_queue_cap,
            correlator,
        )
    };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Delete a capability slot in the caller's `CSpace` (`SYS_CAP_DELETE`).
///
/// Puts the slot's child derivations in its place under its parent (a cost that
/// does not depend on their number), unlinks it from the derivation tree, and
/// dec-refs the kernel object. Idempotent on Null slots.
///
/// Deleting the last capability to the caller's own `CSpace` or
/// `AddressSpace` (directly, or through the teardown cascade) stops the
/// caller: the call never returns (or, when another thread's syscall still
/// pins the object, returns, and the stop follows when that syscall
/// releases it; likewise when an `Mmio` capability's object records a mapping
/// into that `AddressSpace`, the stop following when that object is freed;
/// and when the capability came in a message, below).
///
/// When the capability came in a message, or was derived from one that did and
/// names the same object, the call returns before the object is torn down if
/// its maker chose its size (a `Thread`, `CSpace`, `AddressSpace`, event queue
/// or wait set, or a notification or endpoint with waiters): the kernel's
/// reaper returns its memory, releases its waiters and stops the threads bound
/// to it, the caller among them, later. A caller that needs one of these
/// effects waits for it.
///
/// A delete that tears the object down itself, or wakes threads that waited on
/// it, gives its CPU up between two bounded steps to a thread that is to run
/// there, and goes on when the caller runs again. A second delete the caller
/// makes meanwhile (in an upcall handler) can return with its rest left to the
/// reaper.
///
/// Deleting an `Mmio` or `IoPort` capability unmaps the mappings and withdraws
/// the port bindings made through it. Deleting the caller's own Thread
/// capability is refused instead. A teardown of a Thread left `current` on a
/// CPU that `fatal` halted, or of a `CSpace` or `AddressSpace` with such a
/// thread bound, never completes, so the call does not return
/// (`core/kernel/docs/syscalls.md` § `SYS_CAP_DELETE`).
///
/// Deleting a capability with the Receive right on an endpoint that a receive
/// was made through ends every receive waiting on that endpoint, whichever
/// capability it was made through ([`raw_ipc_recv`]); deleting one that no
/// receive was made through ends none. Deleting the endpoint's last capability
/// with the right also ends every call queued on it, with `NoReceiver`: before
/// the delete returns, or, when that capability came in a message or was
/// derived from one that did, soon after, by the kernel's reaper
/// (`docs/ipc-design.md` § Endpoints).
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability` if the handle
/// is out of range or carries a stale generation (deleting a Null slot
/// succeeds); `InvalidState` if the slot names the caller's own thread.
pub fn cap_delete(slot: u64) -> Result<(), i64>
{
    // SAFETY: syscall2 issues raw syscall instruction; slot is cap index as u64;
    // kernel validates slot, unlinks from derivation tree, dec-refs object.
    let ret = unsafe { syscall2(SYS_CAP_DELETE, slot, 0) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Revoke all capabilities derived from a slot (`SYS_CAP_REVOKE`).
///
/// Frees one batch of the capabilities below the slot (256), which itself
/// stays, and returns `Interrupted` while there is more to do; the caller
/// calls again, at once or between other work, until it gets `Ok`. By then
/// every capability that was below the slot is gone, and so is every mapping
/// and binding made through one. Until then others may still use and derive
/// from the capabilities that are left. Each derive in the system removes more
/// of them than it adds, so the calls end, for the first 16 revokes the
/// caller's `CSpace` has begun and not ended; derives pay nothing towards a
/// further one until one of those ends (`docs/capability-model.md`
/// § Revocation, core/kernel/docs/capability-internals.md § Unfinished
/// Revokes). [`cap_revoke_all`] makes the calls.
///
/// A revoked capability that was an object's last reference tears the object
/// down as [`cap_delete`] describes, including the cases in which the call
/// never returns, and a revoked capability with the Receive right on an
/// endpoint ends the endpoint's receives and queued calls when a delete of it
/// would. The threads can return from them soon after the revoke does.
///
/// # Errors
/// - `InvalidCapability` (-2) — the handle names no live slot, or its
///   generation is stale.
/// - `InvalidState` (-15) — the kernel found a corrupted derivation link (the
///   revoke is incomplete).
/// - `Interrupted` (-16) — there is more to do. What was freed stays freed,
///   and a further call goes on from there.
pub fn cap_revoke(slot: u64) -> Result<(), i64>
{
    // SAFETY: syscall2 issues raw syscall instruction; slot is cap index as u64;
    // kernel validates slot and frees a batch of its descendant subtree.
    let ret = unsafe { syscall2(SYS_CAP_REVOKE, slot, 0) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// [`cap_revoke`], called until the kernel reports that the revoke has ended,
/// with a yield of the CPU before each further call, which also resets the
/// thread's run count, so a caller under a run limit may revoke a subtree of
/// any size.
///
/// While at most 16 revokes of the caller's `CSpace`, this one included, have
/// not ended, the loop ends whatever the holders of the subtree do
/// ([`cap_revoke`]), after a number of calls that grows with the subtree: some
/// 4,000 for a million capabilities. With 16 others unfinished, holders that
/// keep deriving can keep it going, so a caller that leaves revokes unfinished
/// ends those first. A thread that serves others while it revokes a subtree
/// another program sized makes the calls itself, one between two pieces of its
/// work.
///
/// # Errors
/// As for [`cap_revoke`], but never `Interrupted`.
pub fn cap_revoke_all(slot: u64) -> Result<(), i64>
{
    loop
    {
        match cap_revoke(slot)
        {
            Err(e) if e == SyscallError::Interrupted as i64 => thread_yield()?,
            ended => return ended,
        }
    }
}

/// Move a capability to another `CSpace` (`SYS_CAP_MOVE`).
///
/// `src_cap` is a capability handle (generation-checked). The source slot
/// is cleared and every capability derived from it follows the move; the
/// object refcount is unchanged. Moving a capability with the Receive right
/// on an endpoint that a receive was made through ends every receive waiting
/// on that endpoint, whichever capability it was made through
/// ([`raw_ipc_recv`]). The threads can return from those receives soon after
/// the move does.
///
/// Returns the destination capability handle.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability` if either cap is
/// invalid or stale, or a concurrent delete, move, or revoke freed the
/// capability first; `InsufficientRights` if the destination `CSpace` cap
/// lacks Insert; `OutOfMemory` if the destination's slot pool cannot back the
/// slot; `QuotaExceeded` at the structural ceiling, or when the object's
/// reference count is at its 2^30 ceiling, since the destination takes its
/// reference before the source releases its own. The source keeps the
/// capability on an error.
#[expect(
    clippy::cast_sign_loss,
    reason = "ret is a non-negative cap handle; the kernel keeps bit 63 of every handle clear \
              (syscall_abi::CAP_GEN_BITS)"
)]
#[inline]
pub fn cap_move(src_cap: u64, dest_cspace_cap: u64) -> Result<u64, i64>
{
    // SAFETY: syscall2 issues the raw syscall instruction; both arguments are
    // cap handles the kernel validates, and it returns the destination handle.
    let ret = unsafe { syscall2(SYS_CAP_MOVE, src_cap, dest_cspace_cap) };
    if ret < 0 { Err(ret) } else { Ok(ret as u64) }
}

/// Query system information by `SystemInfoType` discriminant.
///
/// `kind` is the `u64` value of the desired [`syscall_abi::SystemInfoType`]
/// variant. Returns the queried value as a `u64` on success.
///
/// # Example
/// ```no_run
/// use syscall::system_info;
/// // KernelVersion = 0; packed (major << 32) | (minor << 16) | patch
/// let ver = system_info(0).unwrap();
/// let major = ver >> 32;
/// let minor = (ver >> 16) & 0xFFFF;
/// let patch = ver & 0xFFFF;
/// ```
///
/// # Errors
/// Returns a negative `i64` error code if `kind` is an unknown variant.
#[expect(
    clippy::cast_sign_loss,
    reason = "ret is proven non-negative in the Ok branch"
)]
#[inline]
pub fn system_info(kind: u64) -> Result<u64, i64>
{
    // The second arg is 0: only `StackHighWater` reads it (its class; see
    // `stack_high_water`), and no syscall1 raw variant exists.
    // SAFETY: syscall2 issues raw syscall instruction; kind is SystemInfoType discriminant as u64;
    // kernel validates kind and returns queried value.
    let ret = unsafe { syscall2(SYS_SYSTEM_INFO, kind, 0) };
    if ret < 0 { Err(ret) } else { Ok(ret as u64) }
}

/// Deepest use, in bytes, of the kernel stack class `class`
/// (`SystemInfoType::StackHighWater`; `syscall_abi::STACK_CLASS_*`).
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidArgument` for an unknown class
/// or from a kernel that predates the selector, and `NotSupported` for the
/// handoff class when the kernel could not locate the handoff stack.
#[expect(
    clippy::cast_sign_loss,
    reason = "a non-negative return is the queried value"
)]
#[inline]
pub fn stack_high_water(class: u64) -> Result<u64, i64>
{
    // SAFETY: syscall2 issues raw syscall instruction; arg0 is the
    // StackHighWater discriminant and arg1 the class, which the kernel
    // validates.
    let ret = unsafe {
        syscall2(
            SYS_SYSTEM_INFO,
            syscall_abi::SystemInfoType::StackHighWater as u64,
            class,
        )
    };
    if ret < 0 { Err(ret) } else { Ok(ret as u64) }
}

/// One word of the x86-64 transient-execution mitigation state
/// (`SystemInfoType::SpeculationControls`): the view `view` names
/// (`syscall_abi::SPECULATION_VIEW_*`), a `SPECULATION_INPUT_*` or
/// `SPECULATION_CONTROL_*` set.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidArgument` for an unknown view,
/// and `NotSupported` on riscv64, which has no such state.
#[expect(
    clippy::cast_sign_loss,
    reason = "a non-negative return is the queried value"
)]
#[inline]
pub fn speculation_controls(view: u64) -> Result<u64, i64>
{
    // SAFETY: syscall2 issues raw syscall instruction; arg0 is the
    // SpeculationControls discriminant and arg1 the view, which the kernel
    // validates.
    let ret = unsafe {
        syscall2(
            SYS_SYSTEM_INFO,
            syscall_abi::SystemInfoType::SpeculationControls as u64,
            view,
        )
    };
    if ret < 0 { Err(ret) } else { Ok(ret as u64) }
}

/// The CPU after `cpu` among the logical CPUs of its core, ascending and
/// wrapping (`SystemInfoType::SmtSibling`): `cpu` itself when its core runs
/// no other CPU.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidArgument` when `cpu` is at
/// or past `SystemInfoType::CpuCount`.
#[expect(
    clippy::cast_sign_loss,
    reason = "a non-negative return is the queried value"
)]
#[inline]
pub fn smt_sibling(cpu: u64) -> Result<u64, i64>
{
    // SAFETY: syscall2 issues raw syscall instruction; arg0 is the SmtSibling
    // discriminant and arg1 the CPU index, which the kernel validates.
    let ret = unsafe {
        syscall2(
            SYS_SYSTEM_INFO,
            syscall_abi::SystemInfoType::SmtSibling as u64,
            cpu,
        )
    };
    if ret < 0 { Err(ret) } else { Ok(ret as u64) }
}

/// The number of NUMA nodes, at least 1 (`SystemInfoType::NodeCount`).
///
/// # Errors
/// Returns a negative `i64` error code from a kernel that predates the
/// query.
#[inline]
pub fn node_count() -> Result<u64, i64>
{
    system_info(syscall_abi::SystemInfoType::NodeCount as u64)
}

/// The NUMA node of logical CPU `cpu` (`SystemInfoType::CpuNode`).
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidArgument` when `cpu` is at
/// or past `SystemInfoType::CpuCount`.
#[expect(
    clippy::cast_sign_loss,
    reason = "a non-negative return is the queried value"
)]
#[inline]
pub fn cpu_node(cpu: u64) -> Result<u64, i64>
{
    // SAFETY: syscall2 issues raw syscall instruction; arg0 is the CpuNode
    // discriminant and arg1 the CPU index, which the kernel validates.
    let ret = unsafe {
        syscall2(
            SYS_SYSTEM_INFO,
            syscall_abi::SystemInfoType::CpuNode as u64,
            cpu,
        )
    };
    if ret < 0 { Err(ret) } else { Ok(ret as u64) }
}

/// The relative distance from NUMA node `from` to node `to`
/// (`SystemInfoType::NodeDistance`): 10 from a node to itself, more between
/// two.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidArgument` when a node is at
/// or past `SystemInfoType::NodeCount`.
#[expect(
    clippy::cast_sign_loss,
    reason = "a non-negative return is the queried value"
)]
#[inline]
pub fn node_distance(from: u64, to: u64) -> Result<u64, i64>
{
    // SAFETY: syscall3 issues raw syscall instruction; arg0 is the
    // NodeDistance discriminant and arg1 and arg2 the nodes, which the kernel
    // validates.
    let ret = unsafe {
        syscall3(
            SYS_SYSTEM_INFO,
            syscall_abi::SystemInfoType::NodeDistance as u64,
            from,
            to,
        )
    };
    if ret < 0 { Err(ret) } else { Ok(ret as u64) }
}

/// The times the idle thread of the CPU this call runs on has halted that CPU
/// since the calling thread's previous call, when that call ran on the same
/// CPU (`SystemInfoType::IdleHalts`). Each call marks its CPU and count in
/// the calling thread, so a thread pinned to one CPU reads the halts between
/// two of its calls; the kernel reports no count since boot.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidState` when the calling
/// thread has made no call, or made its previous one on another CPU (the call
/// marks this CPU, and the next call on it answers), and `InvalidArgument`
/// from a kernel that predates the query.
#[inline]
pub fn idle_halts() -> Result<u64, i64>
{
    system_info(syscall_abi::SystemInfoType::IdleHalts as u64)
}

/// The ticks of the timer of the CPU this call runs on that found a fair
/// thread running there, its fair clock, since the calling thread's previous
/// call, when that call ran on the same CPU (`SystemInfoType::FairTicks`).
/// Each call marks its CPU and fair clock in the calling thread, as
/// [`idle_halts`] does, so a thread pinned to one CPU reads the fair ticks
/// between two of its calls; the kernel reports no count since boot.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidState` when the calling
/// thread has made no call, or made its previous one on another CPU (the call
/// marks this CPU, and the next call on it answers), and `InvalidArgument`
/// from a kernel that predates the query.
#[inline]
pub fn fair_ticks() -> Result<u64, i64>
{
    system_info(syscall_abi::SystemInfoType::FairTicks as u64)
}

/// One word of the late-tick record of the CPU this call runs on
/// (`SystemInfoType::LateTicks`), the word `word` names, through the calling
/// thread's cursor on that CPU: `syscall_abi::LATE_TICKS_NEXT` moves to the
/// next record and returns its deadline in microseconds on the `ElapsedUs`
/// clock, 0 when none follows; `LATE_TICKS_SPAN` returns that record's
/// `(late_us << 32) | host_us`, each saturating at `i32::MAX`, so a record
/// never reads as an error; `LATE_TICKS_LOST` the records the ring
/// overwrote before the cursor reached them. A thread's first call on a CPU
/// sets its cursor there, so a thread pinned to one CPU reads the records
/// written after that call; the kernel reports none from before it.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidState` when the calling
/// thread has made no call, or made its previous one on another CPU (the call
/// sets the cursor at this CPU's next record, and the next call answers), and
/// for `LATE_TICKS_SPAN` with no current record; `InvalidArgument` for an
/// unknown word, and from a kernel that predates the query.
#[expect(
    clippy::cast_sign_loss,
    reason = "a non-negative return is the queried value"
)]
#[inline]
pub fn late_ticks(word: u64) -> Result<u64, i64>
{
    // SAFETY: syscall2 issues raw syscall instruction; arg0 is the LateTicks
    // discriminant and arg1 the word, which the kernel validates.
    let ret = unsafe {
        syscall2(
            SYS_SYSTEM_INFO,
            syscall_abi::SystemInfoType::LateTicks as u64,
            word,
        )
    };
    if ret < 0 { Err(ret) } else { Ok(ret as u64) }
}

/// Stop or start again the application processor `cpu`
/// (`SystemInfoType::CpuStop`), as `word` says (`syscall_abi::CPU_STOP_*`), with
/// the `SchedControl` capability `sched_cap`: a test entry only a kernel built with
/// debug assertions answers.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidArgument` for an unknown word, the
/// boot CPU, or a CPU at or past the CPU count, and from a release kernel;
/// `InvalidCapability` or `InsufficientRights` for a `sched_cap` that does not
/// cover every settable level; `InvalidState` for the caller's own CPU or one that
/// is in the state asked for; `WouldBlock` when another stop or start is under way
/// or the CPU did not stop in time; `NotSupported` when the firmware refused.
#[inline]
pub fn cpu_stop(word: u64, cpu: u64, sched_cap: u64) -> Result<(), i64>
{
    // SAFETY: syscall4 issues raw syscall instruction; arg0 is the CpuStop
    // discriminant, and the kernel validates the word, the CPU and the cap.
    let ret = unsafe {
        syscall4(
            SYS_SYSTEM_INFO,
            syscall_abi::SystemInfoType::CpuStop as u64,
            word,
            cpu,
            sched_cap,
        )
    };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// One word of the `schedule()` stage breakdown of a kernel built with its
/// `sched-stages` feature (`SystemInfoType::SchedStages`): the word `word`
/// names (`syscall_abi::SCHED_STAGE_*`, `SCHED_STAGES_*`). `SCHED_STAGES_ARM`
/// zeroes every sum and count and collects on the calling CPU.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidArgument` for an unknown
/// word, and from a kernel built without the feature.
#[expect(
    clippy::cast_sign_loss,
    reason = "a non-negative return is the queried value"
)]
#[inline]
pub fn sched_stages(word: u64) -> Result<u64, i64>
{
    // SAFETY: syscall2 issues raw syscall instruction; arg0 is the
    // SchedStages discriminant and arg1 the word, which the kernel validates.
    let ret = unsafe {
        syscall2(
            SYS_SYSTEM_INFO,
            syscall_abi::SystemInfoType::SchedStages as u64,
            word,
        )
    };
    if ret < 0 { Err(ret) } else { Ok(ret as u64) }
}

/// Exclusive top of the user half of the caller's address space
/// (`SystemInfoType::UserVaTop`): the first virtual address a mapping syscall
/// refuses, fixed per architecture and boot paging mode.
///
/// # Errors
/// Returns a negative `i64` error code from a kernel that predates the
/// selector (`InvalidArgument`).
#[inline]
pub fn user_va_top() -> Result<u64, i64>
{
    system_info(syscall_abi::SystemInfoType::UserVaTop as u64)
}

/// Inspect a capability slot's runtime state.
///
/// `slot` — capability handle (slot index plus generation) in the caller's
/// `CSpace`; generation-checked.
/// `field` — field selector (one of the `CAP_INFO_*` constants in
/// `syscall_abi`). Each call returns a single `u64`. Userspace assembles
/// a full picture by issuing repeated calls. The pattern mirrors
/// [`system_info`].
///
/// # Field semantics
/// - `CAP_INFO_TAG_RIGHTS` is valid for any non-null slot and returns
///   `((tag as u8 as u64) << 32) | (rights as u32 as u64)`.
/// - `CAP_INFO_TLB_ELIDED` and `CAP_INFO_TLB_PERFORMED` are system-wide
///   counters: they accept any live slot, whatever its tag.
/// - `CAP_INFO_SOLE_REFERENCE` is valid for any non-null slot and returns
///   `1` or `0` (see its rustdoc in `syscall_abi`).
/// - All other selectors are tag-specific:
///   - `CAP_INFO_MEMORY_*` require `CapTag::Memory`. `CAP_INFO_MEMORY_MAPPINGS`
///     is always refused through this wrapper, which passes an empty window;
///     query it with [`cap_info_memory_mappings`].
///   - `CAP_INFO_ASPACE_*` require `CapTag::AddressSpace`.
///   - `CAP_INFO_CSPACE_*` require `CapTag::CSpace`.
///   - `CAP_INFO_THREAD_STATE` requires `CapTag::Thread`.
///   - `CAP_INFO_THREAD_PLACEMENT` requires `CapTag::Thread`; through this
///     wrapper, which passes view 0, it reads `THREAD_PLACEMENT_CPU`. Read the
///     other views with [`cap_info_thread_placement`].
///
/// Calling a tag-specific field on a slot whose tag does not match
/// returns `SyscallError::InvalidArgument` (-5). Unknown selectors return
/// the same error.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability` if the handle is
/// null, out of range, or stale, the slot is empty, or the object the slot
/// references is gone; `InvalidArgument` if the selector is unknown,
/// requires a different capability tag, or is `CAP_INFO_MEMORY_MAPPINGS`;
/// `InsufficientRights` for `CAP_INFO_MEMORY_PHYS_BASE` on a cap without
/// `RIGHTS_MEM_PHYS` (present a credential with [`cap_info_phys_base`]).
#[expect(
    clippy::cast_sign_loss,
    reason = "ret is proven non-negative in the Ok branch"
)]
#[inline]
pub fn cap_info(slot: u64, field: u64) -> Result<u64, i64>
{
    // SAFETY: syscall4 issues raw syscall instruction; slot is a cap handle as u64,
    // field is one of the CAP_INFO_* selectors, and the two window registers are
    // zeroed (`CAP_INFO_MEMORY_MAPPINGS` reads its window from them and refuses an
    // empty one, so it is refused here rather than counting an undefined window).
    // The kernel performs all validation (slot bounds and generation, tag match
    // for tag-specific fields, selector recognition) and returns the requested
    // field value.
    let ret = unsafe { syscall4(SYS_CAP_INFO, slot, field, 0, 0) };
    if ret < 0 { Err(ret) } else { Ok(ret as u64) }
}

/// Read the physical base of `memory_cap` (`CAP_INFO_MEMORY_PHYS_BASE`),
/// presenting `credential`, a Memory cap of the caller's carrying
/// `RIGHTS_MEM_PHYS`, for a `memory_cap` that lacks the right itself
/// (`0` presents none).
///
/// # Errors
/// The kernel's negative error code: `InsufficientRights` when neither cap
/// carries `RIGHTS_MEM_PHYS`, `InvalidCapability` when `credential` is not a
/// live Memory cap, `InvalidArgument` when `memory_cap` is not a Memory cap.
#[expect(
    clippy::cast_sign_loss,
    reason = "ret is checked non-negative before the cast"
)]
#[inline]
pub fn cap_info_phys_base(memory_cap: u64, credential: u64) -> Result<u64, i64>
{
    // SAFETY: syscall4 issues raw syscall instruction; the arguments are two
    // cap handles and the selector, all validated by the kernel.
    let ret = unsafe {
        syscall4(
            SYS_CAP_INFO,
            memory_cap,
            CAP_INFO_MEMORY_PHYS_BASE,
            credential,
            0,
        )
    };
    if ret < 0 { Err(ret) } else { Ok(ret as u64) }
}

/// Count the user leaf mappings, across every address space, of pages
/// `first_page .. first_page + pages` of the Memory region `memory_cap` names
/// (`CAP_INFO_MEMORY_MAPPINGS`). `pages` is `1..=CAP_INFO_MEMORY_MAPPINGS_MAX_PAGES`;
/// a larger region is read window by window.
///
/// # Errors
/// `InvalidCapability` for a null or stale handle; `InvalidArgument` if the
/// slot is not a Memory cap or the window is empty, too long, or runs past
/// the region.
#[expect(
    clippy::cast_sign_loss,
    reason = "ret is checked non-negative before the cast"
)]
#[inline]
pub fn cap_info_memory_mappings(memory_cap: u64, first_page: u64, pages: u64) -> Result<u64, i64>
{
    // SAFETY: syscall4 issues raw syscall instruction; the arguments are a cap
    // handle, the selector, and the window; the kernel validates all of them.
    let ret = unsafe {
        syscall4(
            SYS_CAP_INFO,
            memory_cap,
            CAP_INFO_MEMORY_MAPPINGS,
            first_page,
            pages,
        )
    };
    if ret < 0 { Err(ret) } else { Ok(ret as u64) }
}

/// Read one view of the placement of the thread `thread_cap` names
/// (`CAP_INFO_THREAD_PLACEMENT`): `view` is one of the `THREAD_PLACEMENT_*`
/// constants, the CPU the thread was last on or one of its wrapping placement
/// counts.
///
/// # Errors
/// `InvalidCapability` for a null or stale handle; `InvalidArgument` if the
/// slot is not a Thread cap or `view` is unknown.
#[expect(
    clippy::cast_sign_loss,
    reason = "ret is checked non-negative before the cast"
)]
#[inline]
pub fn cap_info_thread_placement(thread_cap: u64, view: u64) -> Result<u64, i64>
{
    // SAFETY: syscall4 issues raw syscall instruction; the arguments are a cap
    // handle, the selector, and the view; the kernel validates all of them.
    let ret = unsafe { syscall4(SYS_CAP_INFO, thread_cap, CAP_INFO_THREAD_PLACEMENT, view, 0) };
    if ret < 0 { Err(ret) } else { Ok(ret as u64) }
}

/// Read and clear the accessed bit of each mapped page of the `pages` pages
/// from `virt`, at or above `USER_VA_FLOOR`, in an address space, writing one
/// bit per page into `bitmap`:
/// page `i` is bit `i % 8` of `bitmap[i / 8]`, set when the page was accessed
/// (or mapped, or its rights changed) since its previous harvest, and clear
/// when it was not or is unmapped. Bytes past `pages.div_ceil(8)` are left as
/// they are.
///
/// `aspace_cap` — capability handle of the `AddressSpace` (must have MAP).
/// `pages` — `1..=MAX_HARVEST_PAGES`.
///
/// Returns the number of pages reported accessed. See
/// `core/kernel/docs/syscalls.md` § `SYS_ASPACE_HARVEST` (66).
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidArgument` (`pages` zero or
/// above `MAX_HARVEST_PAGES`, the range's end overflows, or `bitmap` shorter
/// than `pages.div_ceil(8)` bytes), `InvalidAddress` (`virt` unaligned or
/// below `USER_VA_FLOOR`, or the range leaves the user half),
/// `InvalidCapability`, or `InsufficientRights` (cap lacks MAP).
#[inline]
pub fn aspace_harvest(aspace_cap: u64, virt: u64, pages: u64, bitmap: &mut [u8])
-> Result<u64, i64>
{
    aspace_harvest_flags(aspace_cap, virt, pages, bitmap, 0)
}

/// [`aspace_harvest`] with `flags`: [`HARVEST_SPLIT`] splits each large leaf
/// the call clears whose accessed bit is set, so the next call reads the bit
/// of each of its pages (`core/kernel/docs/syscalls.md`
/// § `SYS_ASPACE_HARVEST` (66)).
///
/// # Errors
/// As [`aspace_harvest`]; `InvalidArgument` also for a flag bit other than
/// [`HARVEST_SPLIT`].
#[inline]
pub fn aspace_harvest_flags(
    aspace_cap: u64,
    virt: u64,
    pages: u64,
    bitmap: &mut [u8],
    flags: u64,
) -> Result<u64, i64>
{
    if (bitmap.len() as u64) < pages.div_ceil(8)
    {
        return Err(SyscallError::InvalidArgument as i64);
    }
    // SAFETY: `bitmap` is a live, exclusively borrowed slice holding the
    // `pages.div_ceil(8)` bytes the kernel writes, and any byte is a valid `u8`.
    unsafe { aspace_harvest_raw(aspace_cap, virt, pages, bitmap.as_mut_ptr(), flags) }
}

/// Raw `SYS_ASPACE_HARVEST`: the kernel writes `pages.div_ceil(8)` bytes
/// through `bitmap`, with `flags` as [`aspace_harvest_flags`] takes them.
///
/// For harness tests of the kernel's own bitmap validation, which must hand
/// it a pointer no slice can name (a null, unmapped, or kernel-half address).
/// Everything else uses [`aspace_harvest`].
///
/// # Safety
/// The span `[bitmap, bitmap + pages.div_ceil(8))` must be valid for writes
/// and name no memory a live Rust reference covers, or the kernel must refuse
/// the call (a span not wholly in the user range, or one whose fault no bound
/// fault handler resolves, is refused with no accessed bit changed). The call
/// is restartable: with a fault handler bound, a fault on the span is
/// delivered to it and the call re-executes on resume
/// (`core/kernel/docs/syscalls.md` § Restartable Syscalls).
///
/// # Errors
/// As [`aspace_harvest_flags`], without its length check; `InvalidAddress`
/// also if the span is not wholly in the user range, from `USER_VA_FLOOR` to the
/// top of the user half, or a fault on it is unhandled.
#[expect(
    clippy::cast_sign_loss,
    reason = "ret is proven non-negative in the Ok branch; it is a page count"
)]
#[inline]
pub unsafe fn aspace_harvest_raw(
    aspace_cap: u64,
    virt: u64,
    pages: u64,
    bitmap: *mut u8,
    flags: u64,
) -> Result<u64, i64>
{
    // SAFETY: syscall5 issues the raw syscall; the caller's contract makes the
    // bitmap span valid for the kernel's writes or one the kernel refuses; the
    // call changes no mapping's translation, IPC page, or thread entry state
    // (a split rewrites a large leaf as the 4 KiB leaves it stands for).
    let ret = unsafe {
        syscall5(
            SYS_ASPACE_HARVEST,
            aspace_cap,
            virt,
            pages,
            bitmap as u64,
            flags,
        )
    };
    if ret < 0 { Err(ret) } else { Ok(ret as u64) }
}

/// Hold the address space `aspace_cap` names (`SYS_ASPACE_HOLD`): stop every
/// thread of it without cancelling any park, and defer every start of one,
/// until [`aspace_release`]. A thread running when the call is made stops
/// when it next leaves its CPU, which the call waits for; a parked thread
/// stays parked, and the wake that ends its park leaves it stopped with the
/// park's outcome kept for its resume. On return no thread of the space runs,
/// and none runs before the release. See `core/kernel/docs/syscalls.md`
/// § `SYS_ASPACE_HOLD` (71).
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability`,
/// `InsufficientRights` (the capability lacks Hold), `InvalidArgument`
/// (the caller's own address space), `InvalidState` (the space is already
/// held, or a hold or release of it is in progress), or `Interrupted` (the
/// caller's own space was held while the call waited; the hold was undone).
#[inline]
pub fn aspace_hold(aspace_cap: u64) -> Result<(), i64>
{
    // The second argument is unused; no syscall1 raw variant exists.
    // SAFETY: syscall2 issues the raw syscall instruction; the cap index is a
    // plain scalar.
    let ret = unsafe { syscall2(SYS_ASPACE_HOLD, aspace_cap, 0) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Release the held address space `aspace_cap` names
/// (`SYS_ASPACE_RELEASE`): start exactly the threads [`aspace_hold`]
/// stopped, including those started during the hold, and let the wakes of
/// the threads still parked run them as usual. See
/// `core/kernel/docs/syscalls.md` § `SYS_ASPACE_RELEASE` (72).
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability`,
/// `InsufficientRights` (the capability lacks Hold), or `InvalidState`
/// (the space is not held).
#[inline]
pub fn aspace_release(aspace_cap: u64) -> Result<(), i64>
{
    // The second argument is unused; no syscall1 raw variant exists.
    // SAFETY: syscall2 issues the raw syscall instruction; the cap index is a
    // plain scalar.
    let ret = unsafe { syscall2(SYS_ASPACE_RELEASE, aspace_cap, 0) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

// ── Event Queue wrappers ──────────────────────────────────────────────────────

/// Retype a Memory cap into a new `EventQueue` with the given capacity
/// (`1..=EVENT_QUEUE_MAX_CAPACITY`)
/// and no observer nodes; [`event_queue_create_observed`] adds them.
///
/// `memory_cap` MUST carry `RIGHTS_MEM_RETYPE`; the wrapper, state, and ring
/// buffer all live inline in the same retype slot. Sub-page in-place when
/// the total fits in `BIN_512` (capacity ≤ 25), page-aligned split for
/// larger rings.
///
/// # Errors
/// Returns a negative `i64` error code if `memory_cap` is invalid, lacks
/// `RIGHTS_MEM_RETYPE`, has insufficient `available_bytes`, `capacity` is out
/// of range, or the `CSpace`'s slot pool cannot back a fresh slot
/// (`OutOfMemory`; `QuotaExceeded` at the structural ceiling). `QuotaExceeded`
/// also means the Memory object's reference count is at its 2^30 ceiling.
#[inline]
pub fn event_queue_create(memory_cap: u64, capacity: u32) -> Result<u64, i64>
{
    event_queue_create_observed(memory_cap, capacity, 0)
}

/// Retype a Memory cap into a new `EventQueue` with the given capacity and
/// `observers` observer nodes (`0..=EVENT_QUEUE_MAX_CAPACITY`).
///
/// Each node funds one binding of this queue as a death observer
/// ([`cap_bind_death`]); a bind beyond them returns `OutOfMemory` until a bound
/// thread or address space is destroyed and its node returns. The debit is
/// `syscall_abi::event_queue_retype_bytes(capacity, observers)`.
///
/// # Errors
/// As [`event_queue_create`], and `InvalidArgument` if `observers` is out of
/// range.
#[inline]
pub fn event_queue_create_observed(
    memory_cap: u64,
    capacity: u32,
    observers: u32,
) -> Result<u64, i64>
{
    raw_cap_create(
        memory_cap,
        u64::from(CAP_TAG_EVENT_QUEUE),
        0,
        u64::from(capacity),
        u64::from(observers),
    )
}

/// One event-queue entry: the two words `SYS_EVENT_POST` appends and
/// `SYS_EVENT_RECV` returns (core/kernel/docs/syscalls.md § `SYS_EVENT_POST`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventEntry
{
    /// First word (the secondary return register on receive).
    pub payload: u64,
    /// Second word (the tertiary return register on receive).
    pub tag: u64,
}

/// A death event as the kernel posts it to a death observer's queue
/// (`cap_bind_death`): the exit reason
/// in the payload word and the binder's full `u64` correlator in the tag word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeathEvent
{
    /// The thread's exit reason (`encode_exit_code` range, `EXIT_FAULT_BASE +
    /// vector`, `EXIT_RUN_LIMIT`, or the other `EXIT_*` values), every bit kept.
    pub exit_reason: u64,
    /// The correlator the observer was bound with.
    pub correlator: u64,
}

impl DeathEvent
{
    /// Decode a death event from a received entry.
    #[must_use]
    pub const fn from_entry(entry: EventEntry) -> Self
    {
        Self {
            exit_reason: entry.payload,
            correlator: entry.tag,
        }
    }

    /// The entry that carries this event, for a process that posts a death it
    /// made itself to its own queue. [`Self::from_entry`] is its inverse.
    #[must_use]
    pub const fn into_entry(self) -> EventEntry
    {
        EventEntry {
            payload: self.exit_reason,
            tag: self.correlator,
        }
    }
}

/// Append the entry `(payload, 0)` to an event queue (non-blocking).
///
/// Returns `SyscallError::QueueFull` (-13) if the queue is at capacity.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability`,
/// `InsufficientRights` (cap lacks Post), or `QueueFull`.
#[inline]
pub fn event_post(queue_cap: u64, payload: u64) -> Result<(), i64>
{
    event_post_entry(queue_cap, EventEntry { payload, tag: 0 })
}

/// Append a two-word entry to an event queue (non-blocking).
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability`,
/// `InsufficientRights` (cap lacks Post), or `QueueFull` (the queue is at
/// capacity).
#[inline]
pub fn event_post_entry(queue_cap: u64, entry: EventEntry) -> Result<(), i64>
{
    // SAFETY: syscall3 issues raw syscall instruction; queue_cap is cap index as u64, the
    // two words are opaque data; kernel validates cap and enqueues the entry (non-blocking).
    let ret = unsafe { syscall3(SYS_EVENT_POST, queue_cap, entry.payload, entry.tag) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Dequeue one entry, under `SYS_EVENT_RECV`'s `timeout_ms` policy: `0`
/// blocks indefinitely, `u64::MAX` is a non-blocking poll, and any other value
/// blocks for up to `timeout_ms` milliseconds.
///
/// # Errors
/// Returns `-6` (`WouldBlock`) on timeout or empty try-once; `-16`
/// (`Interrupted`) if the caller is interrupted by an upcall while
/// waiting or the queue is destroyed under it; or another negative `i64` error
/// code if the queue cap is invalid or lacks Recv rights.
#[inline]
pub fn event_recv_entry(queue_cap: u64, timeout_ms: u64) -> Result<EventEntry, i64>
{
    // SAFETY: syscall2_ret3 issues raw syscall instruction; arg1 carries the
    // timeout sentinel directly to the kernel, which returns the payload word
    // in the secondary register and the tag word in the tertiary one.
    let (ret, payload, tag) = unsafe { syscall2_ret3(SYS_EVENT_RECV, queue_cap, timeout_ms) };
    if ret < 0
    {
        Err(ret)
    }
    else
    {
        Ok(EventEntry { payload, tag })
    }
}

/// Dequeue the next entry from an event queue, blocking until a post arrives.
///
/// Returns the entry's payload word; [`event_recv_entry`] returns both words.
///
/// # Errors
/// Returns a negative `i64` error code if the queue cap is invalid or lacks
/// Recv rights; `-16` (`Interrupted`) if the caller is interrupted
/// by an upcall while waiting or the queue is destroyed under it.
#[inline]
pub fn event_recv(queue_cap: u64) -> Result<u64, i64>
{
    event_recv_entry(queue_cap, 0).map(|e| e.payload)
}

/// Non-blocking dequeue. Returns `Err(-6)` (`WouldBlock`) when the queue is
/// empty; otherwise returns the entry's payload word.
///
/// # Errors
/// Returns `-6` (`WouldBlock`) if the queue is empty, or `InvalidCapability`
/// or `InsufficientRights` (cap lacks Recv).
#[inline]
pub fn event_try_recv(queue_cap: u64) -> Result<u64, i64>
{
    event_recv_entry(queue_cap, u64::MAX).map(|e| e.payload)
}

/// Non-blocking dequeue of a death event from a death observer's queue.
///
/// # Errors
/// As [`event_try_recv`].
#[inline]
pub fn event_try_recv_death(queue_cap: u64) -> Result<DeathEvent, i64>
{
    event_recv_entry(queue_cap, u64::MAX).map(DeathEvent::from_entry)
}

/// Dequeue with a timeout. `timeout_ms == 0` blocks indefinitely (same as
/// [`event_recv`]); `timeout_ms == u64::MAX` is a non-blocking poll (same as
/// [`event_try_recv`]); any other value blocks for up to `timeout_ms`
/// milliseconds, then returns `Err(-6)` (`WouldBlock`) if no post arrived.
/// Returns the entry's payload word.
///
/// # Errors
/// Returns `-6` (`WouldBlock`) on timeout or empty try-once; `-16`
/// (`Interrupted`) if the caller is interrupted by an upcall while
/// waiting or the queue is destroyed under it; or another negative `i64` error
/// code if the queue cap is invalid or lacks Recv rights.
#[inline]
pub fn event_recv_timeout(queue_cap: u64, timeout_ms: u64) -> Result<u64, i64>
{
    event_recv_entry(queue_cap, timeout_ms).map(|e| e.payload)
}

// ── Wait Set wrappers ─────────────────────────────────────────────────────────

/// Retype a Memory cap into a new `WaitSet` of `capacity` members
/// (`1..=WAIT_SET_MAX_MEMBERS`) with `MODIFY | WAIT` rights.
///
/// `memory_cap` MUST carry `RIGHTS_MEM_RETYPE` and have the
/// `syscall_abi::wait_set_retype_bytes(capacity)` debit, rounded to its size
/// class, in `available_bytes`. An add past `capacity` members is refused.
///
/// # Errors
/// Returns a negative `i64` error code if `memory_cap` is invalid, lacks
/// `RIGHTS_MEM_RETYPE`, `capacity` is out of range (`InvalidArgument`), or
/// the `CSpace`'s slot pool cannot back a fresh slot
/// (`OutOfMemory`; `QuotaExceeded` at the structural ceiling). `QuotaExceeded`
/// also means the Memory object's reference count is at its 2^30 ceiling.
#[inline]
pub fn wait_set_create(memory_cap: u64, capacity: u32) -> Result<u64, i64>
{
    raw_cap_create(
        memory_cap,
        u64::from(CAP_TAG_WAIT_SET),
        0,
        u64::from(capacity),
        0,
    )
}

/// Register `source_cap` (Endpoint/Notification/EventQueue) in `ws_cap` with a
/// caller-chosen opaque `badge`. The badge is returned by `wait_set_wait`
/// when this source fires.
///
/// Returns `SyscallError::InvalidArgument` (-5) if the wait set is full
/// or the source is already in a wait set.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability`,
/// `InsufficientRights` (wait set lacks Modify, or the source lacks its
/// receive right), or `InvalidArgument` (the wait set is full, or the source
/// is already in a wait set).
#[inline]
pub fn wait_set_add(ws_cap: u64, source_cap: u64, badge: u64) -> Result<(), i64>
{
    // SAFETY: syscall3 issues raw syscall instruction; all arguments are scalar u64 values
    // (wait set cap, source cap, opaque badge); kernel validates caps and registers source.
    let ret = unsafe { syscall3(SYS_WAIT_SET_ADD, ws_cap, source_cap, badge) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Remove `source_cap` from `ws_cap`.
///
/// # Errors
/// Returns a negative `i64` error code if either cap is invalid or
/// `source_cap` is not in the wait set.
#[inline]
pub fn wait_set_remove(ws_cap: u64, source_cap: u64) -> Result<(), i64>
{
    // SAFETY: syscall2 issues raw syscall instruction; ws_cap and source_cap are cap indices as u64;
    // kernel validates caps and unregisters source from wait set.
    let ret = unsafe { syscall2(SYS_WAIT_SET_REMOVE, ws_cap, source_cap) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Block until any registered source in `ws_cap` becomes ready.
///
/// Returns the opaque badge chosen at `wait_set_add` time for a source that
/// was ready when the call returned, or when its readiness woke the caller.
/// The badge is delivered in the secondary return register (rdx / a1). If
/// multiple sources are ready, each call returns one badge without
/// re-blocking. Several threads may wait on one set; they queue in arrival
/// order and each readiness notification wakes the longest-waiting one. The
/// source's readiness can lapse before the caller receives on it (a queued
/// sender cancelled or destroyed, or another thread waiting on the set took
/// what made it ready), so that receive can find nothing.
///
/// # Errors
/// Returns a negative `i64` error code if the wait set cap is invalid or lacks
/// Wait rights; `-16` (`Interrupted`) if the caller is
/// interrupted by an upcall while waiting or the wait set is destroyed under
/// it.
#[inline]
pub fn wait_set_wait(ws_cap: u64) -> Result<u64, i64>
{
    // SAFETY: syscall5_ret2 issues raw syscall instruction; ws_cap is cap index as u64;
    // kernel validates cap, blocks until source ready, returns badge in secondary register.
    let (ret, badge) = unsafe { syscall5_ret2(SYS_WAIT_SET_WAIT, ws_cap, 0, 0, 0, 0) };
    if ret < 0 { Err(ret) } else { Ok(badge) }
}

/// [`wait_set_wait`] under `SYS_WAIT_SET_WAIT`'s `timeout_ms` policy: `0`
/// blocks indefinitely, `u64::MAX` ([`WAIT_TRY_ONCE`]) never blocks, and any
/// other value blocks for up to `timeout_ms` milliseconds.
///
/// # Errors
/// As [`wait_set_wait`], and `-6` (`WouldBlock`) when no source was ready by
/// the timeout, or at once for a try-once.
#[inline]
pub fn wait_set_wait_timeout(ws_cap: u64, timeout_ms: u64) -> Result<u64, i64>
{
    // SAFETY: syscall5_ret2 issues raw syscall instruction; ws_cap and
    // timeout_ms are scalars the kernel validates; the badge comes back in
    // the secondary register.
    let (ret, badge) = unsafe { syscall5_ret2(SYS_WAIT_SET_WAIT, ws_cap, timeout_ms, 0, 0, 0) };
    if ret < 0 { Err(ret) } else { Ok(badge) }
}

/// Return the badge of a ready source in `ws_cap` without blocking.
///
/// # Errors
/// As [`wait_set_wait`], and `-6` (`WouldBlock`) when no source is ready.
#[inline]
pub fn wait_set_try_wait(ws_cap: u64) -> Result<u64, i64>
{
    wait_set_wait_timeout(ws_cap, WAIT_TRY_ONCE)
}

// ── Hardware access wrappers ──────────────────────────────────────────────────

/// Bind `notification_cap` to receive notifications when `irq_cap`'s interrupt fires.
///
/// The binding is `irq_cap`'s own: each copy of an Interrupt cap binds on its own,
/// so several drivers sharing a line each register and are each signalled, and
/// registering again through the same cap rebinds it to the new notification.
/// A wired line is bound only once routed ([`irq_route`]). After registration the
/// IRQ is masked until this binding's first `irq_ack`. The driver must call
/// `irq_ack` after servicing each interrupt to re-enable delivery.
///
/// `mode` is the line's trigger and polarity (`IRQ_MODE_LEVEL`,
/// `IRQ_MODE_ACTIVE_LOW`; 0 is edge-triggered, active-high): the mode the line
/// is routed in. A message-signaled target ([`irq_msg_alloc`]) takes one
/// binding, in mode 0.
///
/// # Errors
/// Returns a negative `i64` error code if either cap is invalid or lacks
/// Notify rights, `InvalidArgument` if `irq_cap` covers more than one line or
/// names an id outside the lines the discovered interrupt controllers implement
/// (a GSI above the highest an I/O APIC reports on x86-64, an id above the
/// highest an admitted APLIC domain implements on RISC-V), if `mode` sets a bit
/// outside `IRQ_MODE_MASK`, if it differs from the mode the line is routed in,
/// or if it is not 0 for a message-signaled target, `InvalidState` if the line
/// is not routed (an id within those bounds that no controller implements, a
/// GSI between two I/O APICs' ranges or a RISC-V id between two domains' ranges
/// or of a domain the boot refused, never is), or `QuotaExceeded` when the line
/// already holds 64 bindings, the message-signaled target is already bound, or
/// the notification holds as many references as it may.
#[inline]
pub fn irq_register(irq_cap: u64, notification_cap: u64, mode: u64) -> Result<(), i64>
{
    // SAFETY: syscall3 issues raw syscall instruction; irq_cap and notification_cap are cap
    // indices as u64 and mode a plain word; the kernel validates the caps and the mode and
    // binds the IRQ to the notification for interrupt delivery.
    let ret = unsafe { syscall3(SYS_IRQ_REGISTER, irq_cap, notification_cap, mode) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Acknowledge the interrupt `irq_cap`'s binding was signalled for, after handling it.
///
/// Must be called once the interrupt source in the device has been cleared,
/// otherwise the interrupt will fire again immediately on unmask. Clears the
/// acknowledgement `irq_cap`'s binding owes; the line is unmasked once no binding
/// on it owes one. Through a cap that is not registered it changes nothing.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability`,
/// `InsufficientRights` (cap lacks Notify), or `InvalidArgument` (the cap
/// covers more than one line).
#[inline]
pub fn irq_ack(irq_cap: u64) -> Result<(), i64>
{
    // SAFETY: syscall2 issues raw syscall instruction; irq_cap is cap index as u64;
    // kernel validates cap and acknowledges its binding, unmasking once none owes.
    let ret = unsafe { syscall2(SYS_IRQ_ACK, irq_cap, 0) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Mint one unbound message-signaled Interrupt capability through `authority`,
/// an Interrupt capability carrying `RIGHTS_IRQ_MINT`, and return its handle.
///
/// The kernel assigns the new capability a delivery target of its own (a CPU
/// and a vector on `x86_64`, a hart and an IMSIC identity on riscv64), which
/// is released when the last capability to it is gone. Bind it with
/// [`irq_register`] (mode 0) and read the address and data its device writes
/// with [`cap_info`] (`CAP_INFO_IRQ_MSG_ADDRESS`, `CAP_INFO_IRQ_MSG_DATA`). A
/// caller needing several targets calls once for each.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability`,
/// `InsufficientRights` (`authority` lacks Mint),
/// `QuotaExceeded` (no free target is left), or an error of the caller's `CSpace` (`OutOfMemory`, a
/// full `CSpace`).
#[expect(
    clippy::cast_sign_loss,
    reason = "ret is a non-negative cap handle; the kernel keeps bit 63 of every handle clear \
              (syscall_abi::CAP_GEN_BITS)"
)]
#[inline]
pub fn irq_msg_alloc(authority: u64) -> Result<u64, i64>
{
    // SAFETY: syscall2 issues raw syscall instruction; authority is a cap handle
    // as u64; the kernel validates it and inserts the new cap in the caller's
    // CSpace.
    let ret = unsafe { syscall2(SYS_IRQ_MSG_ALLOC, authority, 0) };
    if ret < 0 { Err(ret) } else { Ok(ret as u64) }
}

/// Route the wired line single-line Interrupt cap `irq_cap` names, in `mode`
/// (`IRQ_MODE_LEVEL`, `IRQ_MODE_ACTIVE_LOW`; 0 is edge-triggered, active-high).
///
/// `irq_cap` carries `RIGHTS_IRQ_MINT`, and its object then holds the route: the
/// line keeps its target, masked until a binding acknowledges, while the object
/// or a binding ([`irq_register`]) remains. Routing again through the same cap,
/// or through another cap of the line in the same mode, succeeds
/// (`core/kernel/docs/syscalls.md` § `SYS_IRQ_ROUTE`).
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability`,
/// `InsufficientRights` (the cap lacks `RIGHTS_IRQ_MINT`), `InvalidArgument` (a
/// range cap, a message-signaled target, a line no controller implements, a
/// mode outside `IRQ_MODE_MASK`, or a mode other than the line's route's), or
/// `QuotaExceeded` (no eligible CPU has a free delivery slot).
#[inline]
pub fn irq_route(irq_cap: u64, mode: u64) -> Result<(), i64>
{
    // SAFETY: syscall2 issues raw syscall instruction; irq_cap is a cap handle as
    // u64 and mode a plain word; the kernel validates both.
    let ret = unsafe { syscall2(SYS_IRQ_ROUTE, irq_cap, mode) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Switch the interrupt formats the kernel hands out to `setting`
/// (`IRQ_REMAP_OFF`, `IRQ_REMAP_ON`, `IRQ_REMAP_ON_EXTENDED`), through
/// `authority`, an Interrupt cap carrying `RIGHTS_IRQ_MINT`; allowed only while
/// no line is routed and no message-signaled target is minted
/// (`core/kernel/docs/syscalls.md` § `SYS_IRQ_REMAP`).
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability`,
/// `InsufficientRights`, `InvalidArgument` (another setting), `InvalidState` (a
/// source exists), or `NotSupported` (no interrupt remapping on the
/// architecture).
#[inline]
pub fn irq_remap(authority: u64, setting: u64) -> Result<(), i64>
{
    // SAFETY: syscall2 issues raw syscall instruction; authority is a cap handle
    // as u64 and setting a plain word; the kernel validates both.
    let ret = unsafe { syscall2(SYS_IRQ_REMAP, authority, setting) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Map `mmio_cap` into `aspace_cap` at virtual address `virt`.
///
/// - `virt` must be page-aligned and in the user address range.
/// - `flags` is reserved and ignored; the mapping is writable iff `mmio_cap`
///   carries the Write right, and never executable.
/// - All pages are mapped uncacheable (PCD|PWT on `x86_64`, Svpbmt
///   PBMT=IO on `riscv64`).
/// - The mapping lasts while `mmio_cap` does: deleting it or revoking an ancestor of it
///   unmaps the mapping
///   (`core/kernel/docs/syscalls.md` § `SYS_MMIO_MAP`).
///
/// # Safety
/// The contract of [`mem_map`], for the span the MMIO region covers at `virt`. Besides, the mapping
/// can be withdrawn at any time: by this program deleting the capability or revoking an ancestor of
/// it, or by any holder of an ancestor capability, in any process, revoking it. When `aspace_cap`
/// names the calling program's own address space, the program therefore reaches the span only
/// through raw-pointer accesses, never through a Rust reference, and puts the span's virtual
/// addresses to no other use while such an access can still run. A withdrawn mapping then reaches
/// no Rust object, which is why [`cap_delete`] and [`cap_revoke`] stay safe functions.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidAddress` (`virt` unaligned,
/// non-canonical or below `USER_VA_FLOOR`, or the range leaves the user
/// half), `InvalidCapability`,
/// `InsufficientRights` (a cap lacks Map), `InvalidArgument` (MMIO region
/// size zero, unaligned, or overflowing), `OutOfMemory` (page-table growth
/// pool exhausted; refill with [`pool_donate`]), or
/// `QuotaExceeded` (the capability's object is mapped at 4 other places, or
/// the address space's reference count is at its 2^30 ceiling, which the
/// mapping's record is checked against; nothing is recorded or mapped). A
/// derived capability for the same range has an object, and 4 places, of its
/// own. An `OutOfMemory` failure keeps the mapping's record
/// and the pages already mapped; a retry at the same `virt` reuses the
/// record.
#[inline]
pub unsafe fn mmio_map(aspace_cap: u64, mmio_cap: u64, virt: u64, flags: u64) -> Result<(), i64>
{
    // SAFETY: syscall5_continued issues the raw syscall; every argument is a
    // scalar the kernel validates (cap indices, virtual address, flags, and
    // the first page, 0, so the call maps the whole region), and every
    // argument register is declared clobbered, as a continued call rewrites
    // them. The caller's contract (`mem_map`'s) keeps the span off live Rust
    // objects and the IPC buffer page, the raw-wrapper mapping clause.
    let ret = unsafe { syscall5_continued(SYS_MMIO_MAP, aspace_cap, mmio_cap, virt, flags, 0) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Bind `ioport_cap` to `thread_cap`, granting it in/out access to the port range.
///
/// On RISC-V this always returns an error (`NotSupported`).
///
/// The binding lasts while `ioport_cap` does: deleting it or revoking an
/// ancestor of it withdraws the binding
/// (`core/kernel/docs/syscalls.md` § `SYS_IOPORT_BIND`).
///
/// # Errors
/// Returns a negative `i64` error code: `NotSupported` (RISC-V),
/// `InvalidCapability`, `InsufficientRights` (a cap lacks Control/Use),
/// `QuotaExceeded` (the capability's object has 4 other threads bound, or the
/// thread already records 252 bindings through other caps), or `OutOfMemory`
/// (the first bind's binding table cannot be taken from the target thread's
/// `CSpace` pool).
#[inline]
pub fn ioport_bind(thread_cap: u64, ioport_cap: u64) -> Result<(), i64>
{
    // SAFETY: syscall2 issues raw syscall instruction; thread_cap and ioport_cap are cap indices as u64;
    // kernel validates caps and grants I/O port access (x86-64 only; returns NotSupported on RISC-V).
    let ret = unsafe { syscall2(SYS_IOPORT_BIND, thread_cap, ioport_cap) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Set a thread's run limit: the timer ticks it may run between two syscalls
/// that reset its count (every syscall that can block, and
/// `SYS_THREAD_YIELD`) before the kernel raises `FAULT_EXC_RUN_LIMIT` on it.
/// `ticks` of 0 removes the limit. Setting a limit sets the thread's count to
/// zero (`core/kernel/docs/syscalls.md` § `SYS_THREAD_SET_RUN_LIMIT`).
///
/// `thread_cap` must carry Control rights; `sched_cap` must be a
/// `SchedControl` cap (presence only).
///
/// # Errors
/// Returns a negative `i64` error code if the thread cap is invalid or lacks
/// Control rights, or `sched_cap` is not a `SchedControl`.
#[inline]
pub fn thread_set_run_limit(thread_cap: u64, sched_cap: u64, ticks: u32) -> Result<(), i64>
{
    // SAFETY: syscall3 issues raw syscall instruction; all arguments are scalar u64 values
    // (thread cap, sched cap, tick count); kernel validates caps.
    let ret = unsafe {
        syscall3(
            SYS_THREAD_SET_RUN_LIMIT,
            thread_cap,
            sched_cap,
            u64::from(ticks),
        )
    };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Change a thread's scheduling priority.
///
/// `priority` must be in `[PRIORITY_MIN, PRIORITY_MAX]`, and `sched_cap` a
/// `SchedControl` cap whose `[min, max]` band covers it: no thread sets a
/// priority without one, its own included. `thread_cap` must carry Control
/// rights. The call succeeds whatever the thread's state.
///
/// See `core/kernel/docs/syscalls.md` § `SYS_THREAD_SET_PRIORITY` for when a
/// running thread takes the new priority.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidArgument` if `priority` is out
/// of range, `InvalidCapability` if `sched_cap` names no `SchedControl` cap or
/// `thread_cap` no Thread cap, or `InsufficientRights` if the band does not
/// cover `priority` or the thread cap lacks Control rights.
#[inline]
pub fn thread_set_priority(thread_cap: u64, priority: u8, sched_cap: u64) -> Result<(), i64>
{
    // SAFETY: syscall3 issues the raw syscall; the arguments are two cap handles
    // and a level, which the kernel validates.
    let ret = unsafe {
        syscall3(
            SYS_THREAD_SET_PRIORITY,
            thread_cap,
            u64::from(priority),
            sched_cap,
        )
    };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Set a thread's CPU affinity.
///
/// `cpu_id` must be a valid CPU ID or `u32::MAX` (clear affinity / any CPU).
/// `thread_cap` must carry Control rights. Takes effect immediately: a Ready
/// thread queued on another CPU is migrated to the target CPU's run queue; a
/// Running thread on another CPU is sent a reschedule IPI and moves at its
/// next `schedule()` entry (worst case one time slice later); a blocked,
/// held, or not-yet-started thread observes the new affinity on its next
/// enqueue (a wake, a release, or `SYS_THREAD_START`).
///
/// See `core/kernel/docs/syscalls.md` § `SYS_THREAD_SET_AFFINITY` for the
/// call's full contract.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability` if the thread cap
/// is invalid, `InsufficientRights` if it lacks Control rights, or
/// `InvalidArgument` if `cpu_id` is neither below the CPU count nor `u32::MAX`.
/// A stopped CPU is accepted: a thread pinned to one runs when that CPU is
/// started again.
#[inline]
pub fn thread_set_affinity(thread_cap: u64, cpu_id: u32) -> Result<(), i64>
{
    // SAFETY: syscall2 issues raw syscall instruction; thread_cap and cpu_id are scalar u64 values;
    // kernel validates cap and CPU ID, sets thread affinity.
    let ret = unsafe { syscall2(SYS_THREAD_SET_AFFINITY, thread_cap, u64::from(cpu_id)) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Bind (or clear) a thread's per-thread fault-handler endpoint.
///
/// `endpoint_cap` is the `Endpoint` whose receiver services this thread's
/// kernel-unresolvable faults, or `0` to unbind. The fault message badge is
/// the derivation badge of `endpoint_cap`, so a handler attributes a fault by
/// which of its badged caps the binder bound (see [`syscall_abi::FAULT_LABEL`]
/// and `docs/fault-handling.md` § Security). `fault_class_mask` selects the
/// covered fault classes: [`syscall_abi::FAULT_CLASS_ALL`], or a nonzero
/// combination of [`syscall_abi::FAULT_CLASS_VM`],
/// [`syscall_abi::FAULT_CLASS_EXCEPTION`], and
/// [`syscall_abi::FAULT_CLASS_UPCALL`]; the classes it leaves out keep their
/// bindings.
///
/// Requires `CONTROL` on `thread_cap`. See `docs/fault-handling.md`.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability` (bad thread cap,
/// or `endpoint_cap` non-zero but not an `Endpoint`), `InsufficientRights`
/// (the thread cap lacks `CONTROL`), or `InvalidArgument` (`fault_class_mask`
/// zero or with a bit no class defines).
#[inline]
pub fn thread_set_fault_handler(
    thread_cap: u64,
    endpoint_cap: u64,
    fault_class_mask: u64,
) -> Result<(), i64>
{
    // SAFETY: syscall4 issues a raw syscall; all arguments are scalar values.
    // The kernel validates the caps and rebinds (or clears) the handler. arg2
    // is reserved and must be 0.
    let ret = unsafe {
        syscall4(
            SYS_THREAD_SET_FAULT_HANDLER,
            thread_cap,
            endpoint_cap,
            0,
            fault_class_mask,
        )
    };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Read `thread_cap`'s fault-handler binding for one fault class
/// (`SYS_THREAD_GET_FAULT_HANDLER`): `Some(badge)` when the class is bound,
/// with the badge bound with it, `None` when it is not.
///
/// `class` is exactly one class bit, [`syscall_abi::FAULT_CLASS_VM`],
/// [`syscall_abi::FAULT_CLASS_EXCEPTION`], or
/// [`syscall_abi::FAULT_CLASS_UPCALL`]. Requires `CONTROL` on `thread_cap`.
/// See `docs/fault-handling.md` § Fault-Handler Binding.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidArgument` (`class` not one
/// class bit), `InvalidCapability` (bad thread cap), or `InsufficientRights`
/// (the thread cap lacks `CONTROL`).
#[inline]
pub fn thread_get_fault_handler(thread_cap: u64, class: u64) -> Result<Option<u64>, i64>
{
    // SAFETY: syscall5_ret2 issues a raw syscall; both arguments are scalars
    // the kernel validates, and it writes the badge to the secondary return
    // register.
    let (ret, badge) =
        unsafe { syscall5_ret2(SYS_THREAD_GET_FAULT_HANDLER, thread_cap, class, 0, 0, 0) };
    match ret.cmp(&0)
    {
        core::cmp::Ordering::Less => Err(ret),
        core::cmp::Ordering::Equal => Ok(None),
        core::cmp::Ordering::Greater => Ok(Some(badge)),
    }
}

/// Post an asynchronous upcall carrying `cookie` to `thread`
/// (`SYS_THREAD_POST_UPCALL`). The thread's `FAULT_CLASS_UPCALL` handler
/// receives a `FAULT_KIND_UPCALL` message at the thread's next syscall return,
/// or, with `flags` = `UPCALL_ANY_INSTRUCTION`, at any return to user mode.
///
/// A block of the thread in one of the blocking
/// syscalls (`SYS_IPC_RECV`, `SYS_IPC_REPLY_RECV`, `SYS_NOTIFICATION_WAIT`,
/// `SYS_EVENT_RECV`, `SYS_WAIT_SET_WAIT`, `SYS_THREAD_SLEEP`) returns
/// `Interrupted`, unless its wake (a delivery, or the elapsed deadline of a
/// sleep or a timed wait) was claimed first, and the upcall is delivered at that return; such a
/// syscall it enters with the upcall pending returns `Interrupted` at once
/// instead of blocking, while a try-once (`WAIT_TRY_ONCE`), or a syscall
/// whose result is already available, returns its own result. A call
/// (`SYS_IPC_CALL`) is atomic with respect to the upcall: it ends with its
/// own result, and the upcall is delivered there. A fault or upcall delivery
/// in progress is left to resolve, never cancelled for the post. See `docs/fault-handling.md`
/// § Asynchronous Upcalls and `core/kernel/docs/syscalls.md`
/// § Atomicity and Preemption Guarantees.
///
/// Requires `UPCALL` on the thread cap, and `CONTROL` beside it for
/// `UPCALL_ANY_INSTRUCTION`.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidArgument` (an undefined flag
/// bit), `InvalidCapability` (a bad thread cap), `InsufficientRights` (a
/// right missing), `InvalidState` (the thread is not yet started or has
/// exited, or has no upcall handler bound), or `QueueFull` (an upcall is
/// already pending on the thread).
#[inline]
pub fn thread_post_upcall(thread: u64, cookie: u64, flags: u64) -> Result<(), i64>
{
    // SAFETY: syscall3 issues a raw syscall; all arguments are scalars the
    // kernel validates.
    let ret = unsafe { syscall3(SYS_THREAD_POST_UPCALL, thread, cookie, flags) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// What [`thread_read_regs`] read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegsRead
{
    /// Bytes copied: the window's length, less where the image ends inside it,
    /// 0 for an offset at or past the end.
    pub copied: u64,
    /// The image's size in bytes.
    pub size: u64,
    /// The state the thread was read in: `THREAD_REGS_STOPPED`,
    /// `THREAD_REGS_FAULT`, or `THREAD_REGS_SYSCALL`, whose result registers
    /// the syscall's return has not yet written.
    pub held: u64,
}

/// Copy the bytes from `offset` of the register image of `thread_cap`'s thread
/// into `buf` (`SYS_THREAD_READ_REGS`). `buf.len()` must be in
/// `1..=MAX_THREAD_MEM_COPY`.
///
/// The image is the general registers, `REGS_X86_64_SIZE` or
/// `REGS_RISCV64_SIZE` bytes, then the extended state (floating point, SIMD,
/// vector) the `EXT_REGS_*` offsets describe.
///
/// The thread must be stopped by a hold of its address space, or `Blocked`: in
/// a fault or an upcall delivery, awaiting a fault-handler reply or queued for
/// its receive, or in a syscall. A caller that looks for the thread held at a
/// fault or a hold checks [`RegsRead::held`]: a thread blocked in a syscall
/// reads too, and one a hold stopped inside a delivery or a syscall reads as
/// that delivery or syscall.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability` (the thread cap
/// is invalid), `InsufficientRights` (it lacks Observe), `InvalidState` (the
/// thread is neither stopped by a hold nor blocked), `InvalidArgument` (a
/// length of 0 or above `MAX_THREAD_MEM_COPY`), or `InvalidAddress` (`buf` is
/// not wholly in the user range, or a fault on it is unhandled: the call is
/// restartable, and with a fault handler bound a fault on `buf` is delivered to
/// it and the call re-executes on resume, `core/kernel/docs/syscalls.md`
/// § Restartable Syscalls).
#[inline]
pub fn thread_read_regs(thread_cap: u64, offset: u64, buf: &mut [u8]) -> Result<RegsRead, i64>
{
    // SAFETY: `buf` is a live, exclusively borrowed slice, so the kernel's
    // writes of at most `buf.len()` bytes land in memory no other Rust
    // reference names, and any byte value is a valid `u8`.
    unsafe { thread_read_regs_raw(thread_cap, offset, buf.as_mut_ptr(), buf.len()) }
}

/// Raw `SYS_THREAD_READ_REGS`: the kernel writes the bytes from `offset` of the
/// thread's register image, at most `len`, through `buf`, as
/// [`thread_read_regs`].
///
/// The call is restartable: a fault on the span is delivered to the calling
/// thread's fault handler, when one is bound, and the call re-executes on its
/// resume (`core/kernel/docs/syscalls.md` § Restartable Syscalls).
///
/// # Safety
/// The span at `buf` holds no Rust object the kernel's writes could disturb,
/// and any byte value is valid wherever the caller later reads it. It need not
/// be mapped: an unmapped span is backed by the caller's fault handler or
/// refused.
///
/// # Errors
/// As [`thread_read_regs`].
#[inline]
pub unsafe fn thread_read_regs_raw(
    thread_cap: u64,
    offset: u64,
    buf: *mut u8,
    len: usize,
) -> Result<RegsRead, i64>
{
    // SAFETY: syscall4_ret3 issues the raw syscall; the caller's contract makes
    // the span one the kernel's writes cannot disturb; the call changes no
    // mapping, IPC page, or thread entry state.
    let (ret, size, held) = unsafe {
        syscall4_ret3(
            SYS_THREAD_READ_REGS,
            thread_cap,
            offset,
            buf as u64,
            len as u64,
        )
    };
    // A non-negative count converts; a negative one is the error code.
    u64::try_from(ret).map_or(Err(ret), |copied| Ok(RegsRead { copied, size, held }))
}

/// Write the general registers in `buf` to a thread that has not started, or
/// to one in a fault or an upcall delivery (`SYS_THREAD_WRITE_REGS`).
///
/// For a `Created` thread they are the registers it enters user mode with at
/// its start ([`thread_configure`] writes the usual ones). Otherwise the thread
/// must be awaiting its fault handler's reply.
/// `buf` must hold the architecture's register file (`REGS_X86_64_SIZE` or
/// `REGS_RISCV64_SIZE` bytes at least). The kernel sanitizes the file per
/// architecture before applying it (`core/kernel/docs/arch-interface.md`
/// § `trap_frame` — `arch::current::trap_frame`): on x86-64 it requires a
/// user instruction pointer, stack pointer and TLS base, forces the ring-3
/// segment selectors, and clears the privilege bits of `rflags`; on RISC-V it
/// requires a user `sepc`, clears the trap-cause fields, and replaces the
/// supplied `sstatus` with the user-resume value.
///
/// # Safety
/// When the thread is bound to the calling program's own address space, the
/// file starts or resumes it where the file says. For a `Created` thread the
/// contract of [`thread_configure_with_tls`] holds for the values in the file.
/// For a delivery's thread the instruction pointer must be
/// code the thread may run at that point and the stack pointer must lie in
/// the stack dedicated to that thread: a file read with
/// [`thread_read_regs`] and changed only in registers the resumed code
/// expects to be changed meets this. A thread bound to another address space
/// touches none of the calling program's memory, and a call the kernel
/// refuses changes nothing.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability` (the thread cap
/// is invalid), `InsufficientRights` (it lacks Control), `InvalidState` (the
/// thread is neither `Created` nor awaiting a fault reply, or an
/// address-space hold stopped it),
/// `InvalidArgument` (`buf` is shorter than the file, or the instruction
/// pointer, on x86-64 also the stack pointer or `fs_base`, is not a user
/// address), or `InvalidAddress` (`buf` is not wholly
/// in the user range, or a fault on it is unhandled; restartable, as
/// [`thread_read_regs`] states).
#[inline]
pub unsafe fn thread_write_regs(thread_cap: u64, buf: &[u8]) -> Result<(), i64>
{
    // SAFETY: `buf` is a live slice, valid for `buf.len()` bytes of reads;
    // the frame contract is the caller's (forwarded).
    unsafe { thread_write_regs_raw(thread_cap, buf.as_ptr(), buf.len()) }
}

/// Raw `SYS_THREAD_WRITE_REGS`: the kernel reads the `len`-byte register file
/// it writes to the thread through `buf`.
///
/// The call is restartable: a fault on the span is delivered to the calling
/// thread's fault handler, when one is bound, and the call re-executes on its
/// resume (`core/kernel/docs/syscalls.md` § Restartable Syscalls).
///
/// # Safety
/// As [`thread_write_regs`], for the file the kernel reads; and the span at
/// `buf` holds no Rust object a write could disturb (the kernel only reads it).
/// It need not be mapped: an unmapped span is backed by the caller's fault
/// handler or refused.
///
/// # Errors
/// As [`thread_write_regs`].
#[inline]
pub unsafe fn thread_write_regs_raw(thread_cap: u64, buf: *const u8, len: usize)
-> Result<(), i64>
{
    // SAFETY: syscall3 issues the raw syscall; the kernel only reads the span,
    // and the caller's contract keeps the installed file on code and a stack
    // dedicated to the thread, the raw-wrapper contract's thread-entry clause.
    let ret = unsafe { syscall3(SYS_THREAD_WRITE_REGS, thread_cap, buf as u64, len as u64) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Copy `buf.len()` bytes at `va` in the address space `thread_cap`'s thread
/// executes in into `buf` (`SYS_THREAD_READ_MEM`). `buf.len()` must be in
/// `1..=MAX_THREAD_MEM_COPY`; every page of the range must be mapped (the
/// kernel does not fault a page in for the read), normal memory, and below
/// the top of RAM. The thread need not be held, but a debugger holds its address
/// space for a coherent view (`docs/fault-handling.md` § Debugging). Returns the
/// byte count.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability` (the thread cap
/// is invalid), `InsufficientRights` (it lacks Control), `InvalidState` (the
/// thread has exited, has no address space, or its address space's teardown
/// has begun), `InvalidArgument` (a length of 0 or above
/// `MAX_THREAD_MEM_COPY`), or `InvalidAddress` (either range is not wholly in
/// the user range, a page of the target range is unmapped, device memory, or
/// above the top of RAM, or a fault on `buf` is unhandled: the call is
/// restartable, as [`thread_read_regs`] states).
#[inline]
pub fn thread_read_mem(thread_cap: u64, va: u64, buf: &mut [u8]) -> Result<u64, i64>
{
    // SAFETY: `buf` is a live, exclusively borrowed slice, so the kernel's
    // writes of `buf.len()` bytes land in memory no other Rust reference
    // names, and any byte value is a valid `u8`.
    unsafe { thread_read_mem_raw(thread_cap, va, buf.as_mut_ptr(), buf.len()) }
}

/// Raw `SYS_THREAD_READ_MEM`: the kernel writes `len` bytes read at `va` in
/// the thread's address space through `buf`.
///
/// The call is restartable: a fault on the span at `buf` is delivered to the
/// calling thread's fault handler, when one is bound, and the call
/// re-executes on its resume (`core/kernel/docs/syscalls.md` § Restartable
/// Syscalls).
///
/// # Safety
/// The span at `buf` holds no Rust object the kernel's writes could disturb,
/// and any byte value is valid wherever the caller later reads it. It need not
/// be mapped: an unmapped span is backed by the caller's fault handler or
/// refused.
///
/// # Errors
/// As [`thread_read_mem`].
#[expect(
    clippy::cast_sign_loss,
    reason = "ret is proven non-negative in the Ok branch; it is a byte count"
)]
#[inline]
pub unsafe fn thread_read_mem_raw(
    thread_cap: u64,
    va: u64,
    buf: *mut u8,
    len: usize,
) -> Result<u64, i64>
{
    // SAFETY: syscall4 issues the raw syscall; the caller's contract covers
    // the kernel's writes through `buf`. The call changes no mapping, IPC
    // page, or thread entry state.
    let ret = unsafe { syscall4(SYS_THREAD_READ_MEM, thread_cap, va, buf as u64, len as u64) };
    if ret < 0 { Err(ret) } else { Ok(ret as u64) }
}

/// List the mapped user pages of the address space `thread_cap`'s thread
/// executes in, from the page-aligned `start`, into `runs` as runs of pages
/// of one protection (`SYS_THREAD_LIST_PAGES`). `runs.len()` must be in
/// `1..=MAX_PAGE_RUNS`. The thread need not be held, but a core writer
/// holds the address space for a coherent view (`docs/fault-handling.md`
/// § Debugging). Returns the runs written and the first VA not listed, from
/// which the next call continues: the top of the user half once the listing
/// is complete. A call that writes no run below the top has only spent its
/// kernel bound on unmapped space; the caller continues from the VA returned.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability` (the thread cap
/// is invalid), `InsufficientRights` (it lacks Control), `InvalidState` (the
/// thread has exited, has no address space, or its address space's teardown
/// has begun), `InvalidArgument` (no runs, or more than `MAX_PAGE_RUNS`), or
/// `InvalidAddress` (`start` is unaligned or above the top of the user half,
/// `runs` is not wholly in the user range, or a fault on it is unhandled: the
/// call is restartable, as [`thread_read_regs`] states).
#[inline]
pub fn thread_list_pages(
    thread_cap: u64,
    start: u64,
    runs: &mut [PageRun],
) -> Result<(usize, u64), i64>
{
    // SAFETY: syscall5_ret2 issues the raw syscall; `runs` is a live,
    // exclusively borrowed slice, so the kernel's writes of at most
    // `runs.len()` runs land in memory no other Rust reference names, and
    // any bit pattern is a valid `PageRun`. The call changes no mapping, IPC
    // page, or thread entry state.
    let (ret, resume) = unsafe {
        syscall5_ret2(
            SYS_THREAD_LIST_PAGES,
            thread_cap,
            start,
            runs.as_mut_ptr() as u64,
            runs.len() as u64,
            0,
        )
    };
    // A non-negative count converts; a negative one is the error code.
    usize::try_from(ret).map_or(Err(ret), |count| Ok((count, resume)))
}

/// Copy `buf` to `va` in the address space `thread_cap`'s thread executes in
/// (`SYS_THREAD_WRITE_MEM`), all or nothing. `buf.len()` must be in
/// `1..=MAX_THREAD_MEM_COPY`, and every page of the range mapped, normal
/// memory, and below the top of RAM. A page the thread's mapping makes read-only, such as its text,
/// takes the write only with `flags` = `THREAD_MEM_TEXT`, and only when the page
/// was mapped through a cap carrying WRITE or EXECUTE and its
/// frame is mapped nowhere else and does not carry the shared-text mark
/// (`MAP_SHARED_TEXT`). The written bytes are visible to instruction
/// fetch on every CPU when the call returns; another thread of the space that
/// runs during the write may run old or new bytes, so a debugger stops the
/// space's threads around it (`docs/fault-handling.md` § Debugging).
///
/// # Safety
/// When the thread executes in the calling program's own address space, the
/// write changes the program's memory under whatever the range holds:
/// - the range holds no Rust object a store of these bytes would make
///   invalid, and no reference to it is live;
/// - the range holds no code the program may execute, unless the bytes are
///   code the program is entitled to run there and no thread executes the
///   range during the write;
/// - no other access to the range, through any pointer or atomic, runs
///   concurrently with the call.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability`,
/// `InsufficientRights`, `InvalidArgument` (also an undefined `flags` bit),
/// `InvalidState`, and `InvalidAddress` as [`thread_read_mem`];
/// `InsufficientRights` also for a read-only page without `THREAD_MEM_TEXT`
/// or one mapped through a Map-only cap;
/// `InvalidState` also when a read-only page's frame is mapped more than
/// once or carries the shared-text mark.
#[inline]
pub unsafe fn thread_write_mem(thread_cap: u64, va: u64, buf: &[u8], flags: u64)
-> Result<(), i64>
{
    // SAFETY: the kernel only reads `buf`, a live slice; the caller's contract
    // covers a write into its own space.
    unsafe { thread_write_mem_raw(thread_cap, va, buf.as_ptr(), buf.len(), flags) }
}

/// Raw `SYS_THREAD_WRITE_MEM`: the kernel reads `len` bytes through `buf` and
/// writes them at `va` in the thread's address space.
///
/// The call is restartable: a fault on the span at `buf` is delivered to the
/// calling thread's fault handler, when one is bound, and the call
/// re-executes on its resume (`core/kernel/docs/syscalls.md` § Restartable
/// Syscalls).
///
/// # Safety
/// The contract of [`thread_write_mem`]. The span at `buf` need not be
/// mapped: an unmapped span is backed by the caller's fault handler or
/// refused.
///
/// # Errors
/// As [`thread_write_mem`].
#[inline]
pub unsafe fn thread_write_mem_raw(
    thread_cap: u64,
    va: u64,
    buf: *const u8,
    len: usize,
    flags: u64,
) -> Result<(), i64>
{
    // SAFETY: syscall5 issues the raw syscall; the kernel only reads through
    // `buf`, and the caller's contract covers the write into the target.
    let ret = unsafe {
        syscall5(
            SYS_THREAD_WRITE_MEM,
            thread_cap,
            va,
            buf as u64,
            len as u64,
            flags,
        )
    };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

// ── Randomness ─────────────────────────────────────────────────────────────────

/// Fill `buf` with cryptographically-secure random bytes from the kernel
/// entropy pool (`SYS_GETRANDOM`).
///
/// `buf.len()` must be `<= MAX_GETRANDOM_LEN`; callers fill larger buffers by
/// looping. On success the whole buffer is written — the kernel never blocks
/// for entropy (the pool is seeded before any userspace process runs) — and
/// the byte count is returned. Each call draws fresh from the kernel's
/// per-CPU CSPRNG; userspace holds no generator state. An empty `buf` is a
/// no-op returning 0.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidArgument` if `buf.len() >
/// MAX_GETRANDOM_LEN`, or `WouldBlock` if the pool is not yet seeded
/// (unreachable in practice). `InvalidAddress` is unreachable: a live
/// writable slice lies in the user range and is mapped writable.
#[inline]
pub fn getrandom(buf: &mut [u8]) -> Result<u64, i64>
{
    // SAFETY: `buf` is a live, exclusively borrowed slice, valid for
    // `buf.len()` bytes of writes, and any byte value is a valid `u8`.
    unsafe { getrandom_raw(buf.as_mut_ptr(), buf.len()) }
}

/// Raw `SYS_GETRANDOM`: the kernel writes `len` random bytes through `buf`.
///
/// For harness tests of the kernel's own buffer validation, which must hand
/// it a pointer no slice can name (an unmapped, read-only, or kernel-half
/// address). Everything else uses [`getrandom`].
///
/// # Safety
/// The span `[buf, buf + len)` must be valid for `len` bytes of writes and
/// name no memory a live Rust reference covers, or the kernel must refuse the
/// call (a `len` above `MAX_GETRANDOM_LEN`, or a span not wholly in the user
/// range, or one whose fault no bound fault handler resolves, is refused with
/// nothing written). The call is restartable: with a fault handler bound, a
/// fault on the span is delivered to it and the call re-executes on resume
/// (`core/kernel/docs/syscalls.md` § Restartable Syscalls).
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidArgument` if `len >
/// MAX_GETRANDOM_LEN`, `InvalidAddress` if the span is not wholly in the
/// user range, from `USER_VA_FLOOR` to the top of the user half, or a fault on
/// it is unhandled, or `WouldBlock` if
/// the pool is not yet seeded (unreachable in practice).
#[expect(
    clippy::cast_sign_loss,
    reason = "ret is proven non-negative in the Ok branch; it is a byte count"
)]
#[inline]
pub unsafe fn getrandom_raw(buf: *mut u8, len: usize) -> Result<u64, i64>
{
    // SAFETY: syscall2 issues the raw syscall; the caller's contract makes the
    // span valid for the kernel's writes or one the kernel refuses; the call
    // changes no mapping, IPC page, or thread entry state.
    let ret = unsafe { syscall2(SYS_GETRANDOM, buf as u64, len as u64) };
    if ret < 0 { Err(ret) } else { Ok(ret as u64) }
}

/// Draw a single cryptographically-secure random `u64` from the kernel
/// entropy pool.
///
/// Convenience over [`getrandom`] for the common "I need one random integer"
/// case (badge/correlator minting): fills a fixed 8-byte buffer and assembles
/// it native-endian. The value is raw — callers apply their own non-zero or
/// reserved-value filters.
///
/// # Errors
/// Returns the same negative `i64` codes as [`getrandom`]. For this fixed
/// 8-byte in-bounds draw the only reachable failure is a kernel-contract
/// violation (the pool is seeded before any userspace runs and the length is
/// well under `MAX_GETRANDOM_LEN`); it is surfaced as `Err` rather than
/// panicking so callers handle it on their own fallible path.
#[inline]
pub fn random_u64() -> Result<u64, i64>
{
    let mut b = [0u8; 8];
    let n = getrandom(&mut b)?;
    if n == b.len() as u64
    {
        Ok(u64::from_ne_bytes(b))
    }
    else
    {
        // Unreachable: the kernel fills a valid in-bounds buffer completely or
        // errors (it never returns a short count). Surface the contract
        // violation as `Err` rather than panic.
        Err(SyscallError::InvalidState as i64)
    }
}

/// Mix `buf` into the kernel entropy pool (`SYS_ENTROPY_CONTRIBUTE`), through
/// `entropy_cap`, an `EntropyControl` capability carrying
/// `RIGHTS_ENTROPY_CONTRIBUTE`.
///
/// `buf.len()` must be `<= MAX_ENTROPY_CONTRIBUTE_LEN`; callers contribute
/// larger buffers by looping. The kernel gives the bytes no entropy credit:
/// they can only add to the pool, never stand in for its own sources. An
/// empty `buf` is a no-op.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability` if
/// `entropy_cap` names no `EntropyControl` capability, `InsufficientRights`
/// if it lacks `RIGHTS_ENTROPY_CONTRIBUTE`, `InvalidArgument` if `buf.len() >
/// MAX_ENTROPY_CONTRIBUTE_LEN`, or `WouldBlock` if the pool is not yet seeded
/// (unreachable in practice). `InvalidAddress` is unreachable: a live slice
/// lies in the user range and is mapped readable.
#[inline]
pub fn entropy_contribute(entropy_cap: u64, buf: &[u8]) -> Result<(), i64>
{
    // SAFETY: `buf` is a live slice, valid for `buf.len()` bytes of reads, and
    // the kernel only reads it.
    unsafe { entropy_contribute_raw(entropy_cap, buf.as_ptr(), buf.len()) }
}

/// Raw `SYS_ENTROPY_CONTRIBUTE`: the kernel reads `len` bytes through `buf`.
///
/// For harness tests of the kernel's own buffer validation, which must hand
/// it a pointer no slice can name (a null or kernel-half address).
/// Everything else uses [`entropy_contribute`].
///
/// # Safety
/// The span `[buf, buf + len)` must be valid for `len` bytes of reads, or the
/// kernel must refuse the call (a `len` above `MAX_ENTROPY_CONTRIBUTE_LEN`,
/// or a span not wholly in the user range, or one whose fault no bound fault
/// handler resolves, is refused with nothing absorbed). The call is
/// restartable: with a fault handler bound, a fault on the span is delivered
/// to it and the call re-executes on resume (`core/kernel/docs/syscalls.md`
/// § Restartable Syscalls).
///
/// # Errors
/// As [`entropy_contribute`]; `InvalidAddress` also if the span is not wholly
/// in the user range, as for [`getrandom_raw`], or a fault on it is unhandled.
#[inline]
pub unsafe fn entropy_contribute_raw(
    entropy_cap: u64,
    buf: *const u8,
    len: usize,
) -> Result<(), i64>
{
    // SAFETY: syscall3 issues the raw syscall; the kernel only reads through
    // `buf`, and the caller's contract makes the span valid or one the kernel
    // refuses; the call changes no mapping, IPC page, or thread entry state.
    let ret = unsafe { syscall3(SYS_ENTROPY_CONTRIBUTE, entropy_cap, buf as u64, len as u64) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

// ── Kernel log ───────────────────────────────────────────────────────────────

/// Read kernel log records into `buf` and acknowledge the reader's progress
/// (`SYS_KERNEL_LOG_READ`), through `klog_cap`, a `KernelLog` capability
/// carrying `RIGHTS_KLOG_READ`.
///
/// `from_seq` is the first record wanted, or `0` for the one after the
/// committed mark; `ack_seq` is the last record the reader has written or
/// given up, which raises the committed mark. The call attaches the caller as
/// the log's reader: from then on the kernel's routine lines are records
/// rather than console output, until the reader stalls
/// (`core/kernel/docs/kernel-log.md`).
///
/// Returns the bytes written: whole records, oldest first, which
/// [`kernel_log_records`] walks. An empty `buf` only acknowledges. A record
/// older than the ring holds is gone: the first sequence number returned can
/// be past `from_seq`.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability` if `klog_cap`
/// names no `KernelLog` capability, `InsufficientRights` if it lacks
/// `RIGHTS_KLOG_READ`, or `InvalidArgument` if `buf` is non-empty and
/// shorter than `KLOG_RECORD_MAX` or longer than `KLOG_READ_MAX`.
#[inline]
pub fn kernel_log_read(
    klog_cap: u64,
    from_seq: u64,
    ack_seq: u64,
    buf: &mut [u8],
) -> Result<usize, i64>
{
    // SAFETY: `buf` is a live, writable slice valid for `buf.len()` bytes.
    unsafe { kernel_log_read_raw(klog_cap, from_seq, ack_seq, buf.as_mut_ptr(), buf.len()) }
}

/// Raw `SYS_KERNEL_LOG_READ`: the kernel writes up to `len` bytes through
/// `buf`.
///
/// For harness tests of the kernel's own buffer validation, which must hand
/// it a pointer no slice can name (a null or kernel-half address).
/// Everything else uses [`kernel_log_read`].
///
/// # Safety
/// The span `[buf, buf + len)` must be valid for `len` bytes of writes, or
/// the kernel must refuse the call (see [`kernel_log_read`]; a span not
/// wholly in the user range is refused with nothing written). The call is
/// restartable (`core/kernel/docs/syscalls.md` § Restartable Syscalls).
///
/// # Errors
/// As [`kernel_log_read`]; `InvalidAddress` also if `len > 0` and the span is
/// not wholly in the user range, as for [`getrandom_raw`], or a fault on it is
/// unhandled.
#[inline]
pub unsafe fn kernel_log_read_raw(
    klog_cap: u64,
    from_seq: u64,
    ack_seq: u64,
    buf: *mut u8,
    len: usize,
) -> Result<usize, i64>
{
    // SAFETY: syscall5 issues the raw syscall; the kernel writes only within
    // the span the caller's contract makes valid or one it refuses, and the
    // call changes no mapping, IPC page, or thread entry state.
    let ret = unsafe {
        syscall5(
            SYS_KERNEL_LOG_READ,
            klog_cap,
            from_seq,
            ack_seq,
            buf as u64,
            len as u64,
        )
    };
    if ret < 0
    {
        Err(ret)
    }
    else
    {
        Ok(usize::try_from(ret).unwrap_or(0))
    }
}

/// Name the notification the kernel signals with `bits` when it appends
/// log records (`SYS_KERNEL_LOG_BIND`), through `klog_cap`, a `KernelLog`
/// capability carrying `RIGHTS_KLOG_READ`; `ntf_cap` `0` unbinds.
///
/// The binding replaces any earlier one and holds no reference on the
/// notification: deleting the notification's last capability ends it.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability` if `klog_cap`
/// names no `KernelLog` capability or a non-zero `ntf_cap` no Notification,
/// `InsufficientRights` if either lacks its right (`RIGHTS_KLOG_READ`,
/// `RIGHTS_NTF_NOTIFY`), or `InvalidArgument` for a Notification with
/// `bits == 0`.
#[inline]
pub fn kernel_log_bind(klog_cap: u64, ntf_cap: u64, bits: u64) -> Result<(), i64>
{
    // SAFETY: syscall3 issues the raw syscall; it passes only capability
    // handles and a bit mask, and changes no mapping, IPC page, or thread
    // entry state.
    let ret = unsafe { syscall3(SYS_KERNEL_LOG_BIND, klog_cap, ntf_cap, bits) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

// ── Performance counters ─────────────────────────────────────────────────────

/// Describe the calling CPU's performance counters (`CAP_INFO_PMU_COUNTERS`),
/// through `pmu_cap`, a `PmuControl` capability carrying
/// `RIGHTS_PMU_CONFIGURE`.
///
/// Returns the packed description: the user counter count, their width and
/// the supported-event mask, at the `PMU_INFO_*` shifts. `shared/pmu`'s
/// `Info::unpack` reads it.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability` if `pmu_cap` is
/// invalid, `InvalidArgument` if it names no `PmuControl` capability,
/// `InsufficientRights` if it lacks `RIGHTS_PMU_CONFIGURE`, or `NotSupported`
/// if the calling CPU has no counters the kernel drives.
#[inline]
pub fn pmu_info(pmu_cap: u64) -> Result<u64, i64>
{
    cap_info(pmu_cap, CAP_INFO_PMU_COUNTERS)
}

/// Program the calling CPU's user counters with the `n` events of `events`,
/// one id per byte from the low byte up, counting in `mode` (`PMU_MODE_*`
/// bits), or release them with `n == 0` (`SYS_PMU_CONFIGURE`), through
/// `pmu_cap`, a `PmuControl` capability carrying `RIGHTS_PMU_CONFIGURE`.
/// The caller's affinity must name the CPU it runs on.
///
/// Returns the read handles, one per byte in the order of the events (0 for
/// a release). `shared/pmu`'s `Pmu::configure` packs the events and reads
/// the handles.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability` or
/// `InsufficientRights` for `pmu_cap`, `InvalidArgument` for more than
/// `PMU_CONFIGURE_MAX` events, an unknown or repeated id, or a mode word
/// that names no mode, `InvalidState` if the caller's affinity does not name
/// the CPU it runs on, or `NotSupported` if the CPU has no PMU, does not
/// count an event, or has too few counters for the events.
#[inline]
pub fn pmu_configure(pmu_cap: u64, events: u64, n: u64, mode: u64) -> Result<u64, i64>
{
    // SAFETY: syscall4 issues the raw syscall; it passes only a capability
    // handle and scalars, and changes no mapping, IPC page, or thread entry
    // state.
    let ret = unsafe { syscall4(SYS_PMU_CONFIGURE, pmu_cap, events, n, mode) };
    u64::try_from(ret).map_err(|_| ret)
}

/// Grant the thread `thread_cap` names direct user-mode reads of its CPU's
/// performance counters (`SYS_PMU_BIND` with `on` = 1), through `pmu_cap`,
/// a `PmuControl` capability carrying `RIGHTS_PMU_CONFIGURE`.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability` if `pmu_cap`
/// names no `PmuControl` capability or `thread_cap` no Thread,
/// `InsufficientRights` if either lacks its right (`RIGHTS_PMU_CONFIGURE`,
/// `RIGHTS_THREAD_CONTROL`), or `NotSupported` if the calling CPU has no
/// PMU.
#[inline]
pub fn pmu_bind(pmu_cap: u64, thread_cap: u64) -> Result<(), i64>
{
    pmu_bind_raw(pmu_cap, thread_cap, 1)
}

/// Revoke the direct counter reads of the thread `thread_cap` names
/// (`SYS_PMU_BIND` with `on` = 0); the errors are [`pmu_bind`]'s.
///
/// # Errors
/// As [`pmu_bind`].
#[inline]
pub fn pmu_unbind(pmu_cap: u64, thread_cap: u64) -> Result<(), i64>
{
    pmu_bind_raw(pmu_cap, thread_cap, 0)
}

fn pmu_bind_raw(pmu_cap: u64, thread_cap: u64, on: u64) -> Result<(), i64>
{
    // SAFETY: syscall3 issues the raw syscall; it passes only capability
    // handles and a flag, and changes no mapping, IPC page, or thread entry
    // state.
    let ret = unsafe { syscall3(SYS_PMU_BIND, pmu_cap, thread_cap, on) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

// ── SBI ──────────────────────────────────────────────────────────────────────

/// Forward an SBI call to M-mode firmware (RISC-V only).
///
/// - `sbi_cap`: `SbiControl` capability handle (slot index plus generation)
/// - `extension`: SBI extension ID
/// - `function`: SBI function ID
/// - `a0`–`a2`: SBI arguments
///
/// Returns `Ok` with the firmware's result when the kernel forwards the call:
/// `Ok(value)` with `sbiret.value`, at full width, when the firmware succeeds,
/// and `Err(code)` with `sbiret.error`, an SBI error code (`-2` for
/// `SBI_ERR_NOT_SUPPORTED`), when it refuses the call
/// (`syscall_abi::sbi_call_result`).
///
/// # Errors
/// Returns `Err` with a negative `i64` `SyscallError` code when the kernel
/// refuses the call: `InvalidArgument` if the kernel floor does not admit the
/// extension, function and argument values, `InsufficientRights` if `sbi_cap`
/// lacks the right of the call's extension (e.g. `RIGHTS_SBI_RESET` for SRST),
/// `InvalidCapability` for a bad handle, or `NotSupported` on x86-64.
#[inline]
pub fn sbi_call(
    sbi_cap: u64,
    extension: u64,
    function: u64,
    a0: u64,
    a1: u64,
    a2: u64,
) -> Result<Result<u64, i64>, i64>
{
    // SAFETY: syscall6_ret2 issues the raw syscall; all arguments are plain u64
    // values, and the kernel writes the firmware's word to the secondary return
    // register.
    let (ret, word) =
        unsafe { syscall6_ret2(SYS_SBI_CALL, sbi_cap, extension, function, a0, a1, a2) };
    syscall_abi::sbi_call_result(ret, word)
}

/// Enter the machine's sleep state on the authority of `authority`
/// (`SYS_SYSTEM_SLEEP`), returning after the wake.
///
/// On x86-64 `authority` is an `IoPort` or `Mmio` capability that covers the
/// sleep control register and `operand` is what [`sleep_operand`] packs; on
/// RISC-V they are an `SbiControl` capability carrying [`RIGHTS_SBI_SUSPEND`]
/// and 0. The kernel chooses the address it resumes at.
///
/// # Errors
/// A negative `i64` error code when the machine did not sleep: `-16`
/// (`Interrupted`) while a binding of an interrupt line owes an
/// acknowledgement, or when a CPU did not stop in time, so the caller lets its
/// driver run and may try again; `InvalidState` while another caller's sleep is
/// under way or its result unread, which calls for no retry; `NotSupported` on a
/// platform with no way to sleep, while a bound line is on another CPU than the
/// boot CPU, and where the platform does not take the entry; and the refusals of
/// the operand and the capability that `core/kernel/docs/syscalls.md`
/// § `SYS_SYSTEM_SLEEP` lists.
#[inline]
pub fn system_sleep(authority: u64, operand: u64) -> Result<(), i64>
{
    // SAFETY: syscall6 issues the raw syscall; every argument is a plain u64,
    // and the kernel reads and writes no user memory.
    let ret = unsafe { syscall6(SYS_SYSTEM_SLEEP, authority, operand, 0, 0, 0, 0) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Sleep the calling thread for `ms` milliseconds.
///
/// The thread is blocked and woken by the kernel's timer tick handler when
/// the deadline expires. `Ok` means that the timer ended the sleep at its
/// deadline, or that `ms` was 0; a sleep that ends early returns `Interrupted`
/// (core/kernel/docs/syscalls.md § `SYS_THREAD_SLEEP`).
///
/// # Errors
/// Returns `-16` (`Interrupted`) if the thread is interrupted by an upcall
/// before or during the sleep, unless the timer had
/// already claimed the elapsed deadline (the sleep returns `Ok`), or another
/// negative `i64` error code on failure.
#[inline]
pub fn thread_sleep(ms: u64) -> Result<(), i64>
{
    // SAFETY: syscall2 issues raw syscall instruction; ms is a plain u64.
    let ret = unsafe { syscall2(SYS_THREAD_SLEEP, ms, 0) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

/// Bind `event_queue_cap` to the end of the thread or the address space `cap`
/// names (`SYS_CAP_BIND_DEATH`).
///
/// At the end the kernel posts the two-word entry `(exit_reason, correlator)`
/// to the queue, once (decode it with [`DeathEvent::from_entry`]); every bit of
/// both is kept. An object that has already ended posts its retained reason at
/// once, and the call still succeeds.
///
/// - A thread ends by [`thread_exit`], by [`process_exit`], or by a terminal
///   fault of its own.
/// - An address space ends by the first [`process_exit`] or terminal fault of
///   any of its threads. It ends once: a later one of another thread posts
///   nothing here, and [`thread_exit`] does not end the space.
///
/// `exit_reason` is the encoded exit code for an exit, and for a fault its
/// class (`EXIT_FAULT_BASE + vector` on x86-64, `EXIT_FAULT_BASE + cause` on
/// riscv64, or `EXIT_RUN_LIMIT`). Which outcomes of the fault protocol make a
/// fault terminal is in docs/fault-handling.md § Delivery, Resume, and Kill;
/// the fault of a restartable syscall's copy of a user buffer never is
/// (§ Kernel Copies).
///
/// Several observers can be bound to one object. Each binding takes one
/// death-observer node of `event_queue_cap`'s pool
/// ([`event_queue_create_observed`]) until the observed object is destroyed; a
/// bind after the end takes none. The kernel only notifies; it never enumerates
/// or terminates threads.
///
/// `correlator` is opaque to the kernel. Its meaning is scoped to one
/// `(event queue, binder)` pair: it is no system-wide identifier. Typical use:
/// the binder stashes an internal routing tag (e.g. procmgr's `ProcessTable`
/// badge) so it can dispatch the event to the right bookkeeping without a
/// second lookup.
///
/// Requires `CONTROL` on `cap` and `POST` on `event_queue_cap`.
///
/// # Errors
/// Returns a negative `i64` error code: `InvalidCapability` (`cap` names
/// neither a Thread nor an `AddressSpace`, or `event_queue_cap` no event
/// queue), `InsufficientRights`, `OutOfMemory` (the event queue has no free
/// observer node), or `QuotaExceeded` (the event queue's reference count is at
/// its 2^30 ceiling).
#[inline]
pub fn cap_bind_death(cap: u64, event_queue_cap: u64, correlator: u64) -> Result<(), i64>
{
    // SAFETY: syscall3 issues raw syscall instruction; cap indices and
    // correlator are plain scalar values.
    let ret = unsafe { syscall3(SYS_CAP_BIND_DEATH, cap, event_queue_cap, correlator) };
    if ret < 0 { Err(ret) } else { Ok(()) }
}

// Names `MSG_DATA_WORDS_MAX` at module level; the IPC wrappers above use it
// directly as well.
const _: usize = MSG_DATA_WORDS_MAX;
