// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/device_buffer.rs

//! Integration: the syscalls that copy up to a page or more between a kernel
//! buffer and the caller's own buffer refuse a buffer laid on device memory
//! with `InvalidAddress`, and touch none of it (core/kernel/docs/syscalls.md,
//! the entry of each call). ktest maps the probe device's page
//! (`crate::arch::MMIO_PROBE_PHYS`) through a writable derived Mmio cap, lays
//! each call's buffer in it, and makes the call:
//! - `SYS_THREAD_READ_MEM` of a ktest static, through ktest's own Thread cap;
//! - `SYS_THREAD_WRITE_MEM` into a ktest static, which keeps its bytes;
//! - `SYS_THREAD_LIST_PAGES` of ktest's own space;
//! - `SYS_THREAD_READ_REGS` of a child suspended in an upcall, of its frame
//!   and of its extended state;
//! - `SYS_KERNEL_LOG_READ`, through ktest's `KernelLog` cap.
//!
//! The syscalls that copy through the caller's own mapping reach the device
//! instead, at addresses the probe device does not answer
//! (docs/fault-handling.md § Kernel Copies). `SYS_GETRANDOM` into the page and
//! `SYS_ENTROPY_CONTRIBUTE` from it ([`OWN_COPIES`]) fail with
//! `InvalidAddress` where such an access raises an exception and complete where
//! it does not (`crate::arch::UNASSIGNED_ACCESS_FAULTS`), and the kernel
//! survives them. `SYS_THREAD_WRITE_REGS` from it, a copy in 64-byte blocks on
//! riscv64, fails with `InvalidAddress` on both, since the register file runs on
//! into the unmapped page after it. A child whose faults go to an endpoint and
//! whose IPC buffer is the device page makes a `SYS_GETRANDOM` with the same
//! result and a `SYS_IPC_CALL` that sends the capability its buffer names,
//! which fails with `InvalidAddress` or, where the read completes, with
//! `InvalidCapability`, and no fault is delivered.
//!
//! Each buffer starts [`BUF_OFFSET`] bytes into the page, and the part of it
//! on the device page lies past the probe device's registers on QEMU's
//! machines in every window the device decodes, so a kernel that wrote it
//! would not reprogram the device the console or the interrupt routing depends
//! on. The record buffer of `SYS_KERNEL_LOG_READ`, longer than the rest of the
//! page, runs on into a RAM page mapped after it, which leaves the buffer on
//! device memory still. The case skips when the boot hands ktest no probe
//! `Mmio` cap.

use core::sync::atomic::{AtomicI64, Ordering};
use init_protocol::{CapType, InitInfo};

use syscall::{
    MsgRegs, RIGHTS_EP_SEND_GRANT, cap_copy, cap_create_endpoint, cap_delete, cap_derive,
    entropy_contribute_raw, getrandom_raw, kernel_log_read_raw, mem_map, mem_unmap_reclaim,
    mmio_map, raw_ipc_call, raw_syscall4, thread_exit, thread_read_mem_raw, thread_read_regs_raw,
    thread_write_mem_raw, thread_write_regs_raw,
};
use syscall_abi::{
    KLOG_RECORD_MAX, MAP_WRITABLE, MSG_CAP_HANDLES_WORD, PageRun, SYS_THREAD_LIST_PAGES,
    SyscallError,
};

use crate::upcall::Suspender;
use crate::{ChildStack, TestContext, TestResult, spawn};

/// ktest scratch VA of the probe device's page (crate docs § Scratch VAs).
const DEVICE_VA: u64 = 0x1_7600_0000;

/// ktest scratch VA of the RAM page mapped after the device page, which the
/// record buffer runs on into.
const RAM_VA: u64 = DEVICE_VA + 4096;

/// The span of offsets a probe device decodes: QEMU's I/O APIC (x86-64)
/// decodes the low byte of the offset, so its registers repeat every 256
/// bytes of the page.
const DECODE_WINDOW: usize = 0x100;

/// The first offset of a decode window past the probe device's registers:
/// the I/O APIC's (`IOREGSEL`, `IOWIN`, EOI at 0x40) and the UART's
/// (riscv64), which QEMU leaves unassigned up to the window's end.
const PAST_REGISTERS: usize = 0x80;

/// Offset of every buffer in the device page: the last [`PAST_REGISTERS`]
/// bytes of the page, past the registers of the last decode window.
const BUF_OFFSET: usize = 4096 - PAST_REGISTERS;

// The part of a buffer on the device page lies past the registers of one
// decode window, the run buffer on the page, and the record buffer on it and
// the RAM page after it.
const _: () = assert!(BUF_OFFSET % DECODE_WINDOW >= PAST_REGISTERS);
const _: () = assert!(4096 - BUF_OFFSET <= DECODE_WINDOW - BUF_OFFSET % DECODE_WINDOW);
const _: () = assert!(BUF_OFFSET + core::mem::size_of::<PageRun>() <= 4096);
const _: () = assert!(BUF_OFFSET + KLOG_RECORD_MAX <= 2 * 4096);

/// The copies through the caller's own mapping, each an offset past
/// [`BUF_OFFSET`] and a length: a 64-byte block, one 8-byte word, and bytes at
/// an address that is not 8-byte aligned, which riscv64's `copy_user` tells
/// apart when the kernel's buffer is 8-byte aligned too.
const OWN_COPIES: [(usize, usize); 3] = [(0, 64), (64, 8), (73, 5)];

/// Badge of the child's fault binding.
const FAULT_BADGE: u64 = 0xDEB_0001;

/// Bound on the wait for the child of [`own_copy_with_handler`] to exit, in
/// 1 ms polls. Applied through [`crate::scaled_polls`].
const EXIT_POLLS: u32 = 2000;

/// What the child's `SYS_GETRANDOM` returned; [`NO_RESULT`] until it did.
static CHILD_DRAWN: AtomicI64 = AtomicI64::new(NO_RESULT);

/// The error of the child's `SYS_IPC_CALL`; [`NO_RESULT`] until it returned
/// one.
static CHILD_CALLED: AtomicI64 = AtomicI64::new(NO_RESULT);

/// Offset of the one capability handle the child's call sends, in its IPC
/// buffer: past the registers a decode window starts with (the I/O APIC's
/// `IOREGSEL`, the UART's eight) and short of the I/O APIC's `IOWIN`, at 0x10.
const HANDLE_OFFSET: usize = MSG_CAP_HANDLES_WORD * 8;
const _: () = assert!(HANDLE_OFFSET % DECODE_WINDOW == 8);

/// A value no syscall returns.
const NO_RESULT: i64 = i64::MIN;

/// The bytes `SYS_THREAD_READ_MEM` reads and `SYS_THREAD_WRITE_MEM` would
/// write over.
static mut TARGET: [u8; 8] = *b"devbuf!!";

static mut CHILD_STACK: ChildStack = ChildStack::ZERO;

pub fn run(ctx: &TestContext) -> TestResult
{
    // SAFETY: the kernel maps the read-only InitInfo page at init_info_va for
    // ktest's lifetime.
    let info = unsafe { &*(ctx.init_info_va as *const InitInfo) };
    let Some(boot_cap) = crate::init_info::descriptors(info)
        .iter()
        .find(|d| d.cap_type == CapType::Mmio && d.aux0 == crate::arch::MMIO_PROBE_PHYS)
        .map(|d| d.slot)
    else
    {
        crate::log("integration::device_buffer SKIP (no probe Mmio cap)");
        return Ok(());
    };
    // Deleting the derived cap unmaps the device page.
    let granted = cap_derive(boot_cap, syscall::RIGHTS_ALL)
        .map_err(|_| "integration::device_buffer: derive the probe Mmio cap failed")?;
    // SAFETY: DEVICE_VA is a scratch VA (crate docs § Scratch VAs), so the page
    // holds no Rust object or IPC page of ktest; ktest reaches the mapping
    // only through the kernel's copies below.
    if unsafe { mmio_map(ctx.aspace_cap, granted, DEVICE_VA, 0) }.is_err()
    {
        cap_delete(granted).ok();
        return Err("integration::device_buffer: mmio_map of the probe page failed");
    }
    let calls = thread_calls(ctx)
        .and_then(|()| read_regs(ctx))
        .and_then(|()| klog(ctx))
        .and_then(|()| own_copies(ctx))
        .and_then(|()| own_copy_with_handler(ctx));
    cap_delete(granted).map_err(|_| "integration::device_buffer: delete the Mmio cap failed")?;
    // Return the page table the map drew from ktest's page pool, which later
    // tests' maps draw on.
    // SAFETY: DEVICE_VA is the scratch page above, which the delete unmapped.
    unsafe { mem_unmap_reclaim(ctx.aspace_cap, DEVICE_VA, 1) }
        .map_err(|_| "integration::device_buffer: reclaim the page table failed")?;
    calls
}

/// The buffer's address in the device page.
const fn buf() -> u64
{
    DEVICE_VA.wrapping_add(BUF_OFFSET as u64)
}

/// `SYS_THREAD_READ_MEM`, `SYS_THREAD_WRITE_MEM` and `SYS_THREAD_LIST_PAGES`
/// on ktest's own thread, each with its buffer on the device page.
fn thread_calls(ctx: &TestContext) -> TestResult
{
    let refused = Err(SyscallError::InvalidAddress as i64);
    let target = core::ptr::addr_of!(TARGET) as u64;
    // SAFETY: the buffer is the device mapping, which holds no Rust object;
    // the kernel refuses it, and a kernel that took it would write 8 bytes
    // there.
    if unsafe { thread_read_mem_raw(ctx.thread_cap, target, buf() as *mut u8, 8) } != refused
    {
        return Err("integration::device_buffer: a read_mem into device memory was not refused");
    }
    // SAFETY: TARGET is reached only through raw pointers, and nothing else
    // accesses it during the call; the kernel refuses the call, and one that
    // took it would write 8 bytes of the device page over TARGET.
    let write = unsafe { thread_write_mem_raw(ctx.thread_cap, target, buf() as *const u8, 8, 0) };
    if write != Err(SyscallError::InvalidAddress as i64)
    {
        return Err("integration::device_buffer: a write_mem from device memory was not refused");
    }
    // SAFETY: TARGET is a live static, read through a raw pointer.
    if unsafe { core::ptr::addr_of!(TARGET).read() } != *b"devbuf!!"
    {
        return Err("integration::device_buffer: a refused write_mem changed its target");
    }
    // SAFETY: the buffer is the device mapping, which holds no Rust object;
    // the kernel refuses it, and a kernel that took it would write one run
    // there.
    let listed =
        unsafe { raw_syscall4(SYS_THREAD_LIST_PAGES, ctx.thread_cap, DEVICE_VA, buf(), 1) };
    if listed != SyscallError::InvalidAddress as i64
    {
        return Err("integration::device_buffer: a list_pages into device memory was not refused");
    }
    Ok(())
}

/// What a copy of `len` bytes through the caller's own mapping of the device
/// page returns, as the raw syscall gives it.
fn own_copy_result(len: usize) -> i64
{
    if crate::arch::UNASSIGNED_ACCESS_FAULTS
    {
        SyscallError::InvalidAddress as i64
    }
    else
    {
        i64::try_from(len).unwrap_or(NO_RESULT)
    }
}

/// Bytes of a register file, which passes the end of the device page.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the register file is a few hundred bytes"
)]
const FRAME_BYTES: usize = crate::arch::TRAP_FRAME_BYTES as usize;
const _: () = assert!(BUF_OFFSET + FRAME_BYTES > 4096);

/// `SYS_GETRANDOM` into, and `SYS_ENTROPY_CONTRIBUTE` from, the part of the
/// device page the device does not answer, for each of [`OWN_COPIES`], and
/// `SYS_THREAD_WRITE_REGS` from it.
fn own_copies(ctx: &TestContext) -> TestResult
{
    if ctx.entropy_control_cap == 0
    {
        return Err("integration::device_buffer: no EntropyControl descriptor in InitInfo");
    }
    for (offset, len) in OWN_COPIES
    {
        let at = buf().wrapping_add(offset as u64);
        // SAFETY: the span is the device mapping, which holds no Rust object,
        // past the device's registers: a write there has no effect or is
        // refused.
        let drawn = unsafe { getrandom_raw(at as *mut u8, len) };
        if drawn.map_or_else(|e| e, u64::cast_signed) != own_copy_result(len)
        {
            return Err(
                "integration::device_buffer: a getrandom into device memory returned another \
                 result than the architecture's",
            );
        }
        // SAFETY: the span is the device mapping, as above, which the kernel
        // reads only: a read there has no effect or is refused.
        let given =
            unsafe { entropy_contribute_raw(ctx.entropy_control_cap, at as *const u8, len) };
        if given.is_err() != crate::arch::UNASSIGNED_ACCESS_FAULTS
            || given.is_err_and(|e| e != SyscallError::InvalidAddress as i64)
        {
            return Err(
                "integration::device_buffer: an entropy_contribute from device memory returned \
                 another result than the architecture's",
            );
        }
    }
    // SAFETY: the span is the device mapping and the page after it, which
    // `klog` left unmapped. The kernel refuses the copy at one of the two, and
    // would refuse a file it had read whole, since ktest's thread is neither
    // `Created` nor awaiting a reply.
    let written = unsafe { thread_write_regs_raw(ctx.thread_cap, buf() as *const u8, FRAME_BYTES) };
    if written != Err(SyscallError::InvalidAddress as i64)
    {
        return Err("integration::device_buffer: a write_regs from device memory was not refused");
    }
    Ok(())
}

/// The calls of [`own_copy_entry`] by a child whose IPC buffer is the device
/// page and whose faults go to an endpoint ktest never receives on: both calls
/// return to the child, where a delivery would leave it blocked.
fn own_copy_with_handler(ctx: &TestContext) -> TestResult
{
    CHILD_DRAWN.store(NO_RESULT, Ordering::Release);
    CHILD_CALLED.store(NO_RESULT, Ordering::Release);
    let endpoint = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "integration::device_buffer: cap_create_endpoint failed")?;
    let ran = spawn::new_child_with_buffer(ctx, DEVICE_VA).and_then(|child| {
        crate::bind_fault_handler(child.th, endpoint, FAULT_BADGE)
            .map_err(|_| "integration::device_buffer: bind the fault handler failed")?;
        let sender = cap_copy(endpoint, child.cs, RIGHTS_EP_SEND_GRANT)
            .map_err(|_| "integration::device_buffer: copy the endpoint to the child failed")?;
        // SAFETY: `CHILD_STACK` is a static stack, reached only through `addr_of!`.
        let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(CHILD_STACK)) };
        // SAFETY: the stack is `CHILD_STACK`, this test's own `ChildStack`,
        // whose last user, the child of `read_regs`, was deleted.
        unsafe { spawn::configure_and_start(&child, own_copy_entry, stack_top, sender) }?;
        spawn::wait_until_exited(child.th, crate::scaled_polls(EXIT_POLLS)).map_err(
            |_| "integration::device_buffer: a child's call on the device page did not return",
        )
    });
    let deleted = cap_delete(endpoint);
    ran?;
    deleted.map_err(|_| "integration::device_buffer: delete the endpoint failed")?;
    if CHILD_DRAWN.load(Ordering::Acquire) != own_copy_result(OWN_COPIES[0].1)
    {
        return Err("integration::device_buffer: the child's getrandom returned another result");
    }
    let refusal = if crate::arch::UNASSIGNED_ACCESS_FAULTS
    {
        SyscallError::InvalidAddress
    }
    else
    {
        SyscallError::InvalidCapability
    };
    if CHILD_CALLED.load(Ordering::Acquire) != refusal as i64
    {
        return Err("integration::device_buffer: the child's ipc_call returned another result");
    }
    Ok(())
}

/// Child entry: draw the first of [`OWN_COPIES`] into the device page, call the
/// endpoint `sender` names with one capability, whose handle the kernel reads
/// at [`HANDLE_OFFSET`] of the page, store the two results, and exit.
extern "C" fn own_copy_entry(sender: u64) -> !
{
    // SAFETY: as in `own_copies`, for the same span.
    let drawn = unsafe { getrandom_raw(buf() as *mut u8, OWN_COPIES[0].1) };
    CHILD_DRAWN.store(
        drawn.map_or_else(|e| e, u64::cast_signed),
        Ordering::Release,
    );
    let called = raw_ipc_call(sender, 0, 0, 1, &MsgRegs::default());
    CHILD_CALLED.store(called.err().unwrap_or(NO_RESULT), Ordering::Release);
    thread_exit()
}

/// `SYS_THREAD_READ_REGS` of a suspended child into the device page.
fn read_regs(ctx: &TestContext) -> TestResult
{
    let child =
        spawn::new_child(ctx).map_err(|_| "integration::device_buffer: spawn::new_child failed")?;
    // SAFETY: `CHILD_STACK` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(CHILD_STACK)) };
    // SAFETY: the stack is `CHILD_STACK`, this test's own `ChildStack`, on
    // which no other live thread runs (`ChildStack`'s rule).
    let read = unsafe { spawn::configure_and_start(&child, spin_entry, stack_top, 0) }
        .and_then(|()| Suspender::new(ctx, child.th))
        .and_then(|suspender| read_suspended(child.th, &suspender).map(|()| suspender));
    // The suspender outlives its thread (`Suspender`).
    drop(child);
    read.map(|_| ())
}

/// Suspend `thread` and read the start of its frame, and of its extended
/// state, into the device page.
fn read_suspended(thread: u64, suspender: &Suspender) -> TestResult
{
    suspender.suspend(thread)?;
    for offset in [0, crate::arch::TRAP_FRAME_BYTES]
    {
        // SAFETY: the buffer is the device mapping, which holds no Rust object;
        // the kernel refuses it, and a kernel that took it would write 8 bytes
        // there.
        let read = unsafe { thread_read_regs_raw(thread, offset, buf() as *mut u8, 8) };
        if read != Err(SyscallError::InvalidAddress as i64)
        {
            return Err(
                "integration::device_buffer: a read_regs into device memory was not refused",
            );
        }
    }
    Ok(())
}

/// `SYS_KERNEL_LOG_READ` into a buffer that starts on the device page and
/// runs on into a RAM page mapped at [`RAM_VA`], of the records the log
/// holds, leaving ktest's acknowledgement as it is.
fn klog(ctx: &TestContext) -> TestResult
{
    if ctx.kernel_log_cap == 0
    {
        return Err("integration::device_buffer: no KernelLog descriptor in InitInfo");
    }
    let mem =
        crate::frame_pool::alloc().ok_or("integration::device_buffer: frame_pool::alloc failed")?;
    // SAFETY: RAM_VA is a scratch VA (crate docs § Scratch VAs), so the page
    // holds no Rust object or IPC page of ktest.
    if unsafe { mem_map(mem, ctx.aspace_cap, RAM_VA, 0, 1, MAP_WRITABLE) }.is_err()
    {
        // SAFETY: mem is from the pool and was never mapped.
        unsafe { crate::frame_pool::free(mem) };
        return Err("integration::device_buffer: mem_map of the RAM page failed");
    }
    let read = klog_read(ctx);
    // SAFETY: RAM_VA is the scratch page mapped above; no reference into it
    // is live.
    let unmapped = unsafe { mem_unmap_reclaim(ctx.aspace_cap, RAM_VA, 1) };
    if unmapped.is_ok()
    {
        // SAFETY: mem is from the pool, and its one mapping is gone.
        unsafe { crate::frame_pool::free(mem) };
    }
    read?;
    unmapped.map_err(|_| "integration::device_buffer: unmap the RAM page failed")
}

/// The `SYS_KERNEL_LOG_READ` of [`klog`].
fn klog_read(ctx: &TestContext) -> TestResult
{
    // SAFETY: the buffer is the device mapping and the RAM page after it,
    // which hold no Rust object; the kernel refuses it, and a kernel that
    // took it would write up to KLOG_RECORD_MAX bytes there, past the device
    // page's registers.
    let read = unsafe {
        kernel_log_read_raw(
            ctx.kernel_log_cap,
            1,
            crate::klog::written(),
            buf() as *mut u8,
            KLOG_RECORD_MAX,
        )
    };
    if read != Err(SyscallError::InvalidAddress as i64)
    {
        return Err(
            "integration::device_buffer: a kernel_log_read into device memory was not refused",
        );
    }
    Ok(())
}

/// Child entry: spin in user mode until deleted.
extern "C" fn spin_entry(_arg: u64) -> !
{
    loop
    {
        core::hint::spin_loop();
    }
}
