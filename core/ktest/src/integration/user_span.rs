// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/user_span.rs

//! Integration: every syscall that copies user memory refuses a buffer that is
//! not wholly in the user range `[USER_VA_FLOOR, user_va_top)` with
//! `InvalidAddress`, before any copy (core/kernel/docs/syscalls.md § Memory
//! Syscalls).
//!
//! A child bound to the harness as its fault handler makes each call of
//! [`CALLS`] with a buffer at each address of [`refused_buffers`]: below the
//! floor, across it, across the top, past it, in the kernel half, and wrapping
//! past the end of the address space. The handler is what tells a refusal from
//! a copy that ran and faulted, which also fails with `InvalidAddress` when
//! nothing handles its fault: a kernel that starts the copy sends the harness a
//! fault message, which fails the case.
//!
//! `SYS_THREAD_READ_MEM` and `SYS_THREAD_WRITE_MEM` are made twice, once with
//! the caller's buffer at the address and once with the target's. No fault on
//! the target's side is ever delivered, so there the error alone is checked.
//!
//! A null buffer is not among the addresses, since two of the calls treat it
//! apart: `SYS_THREAD_WRITE_REGS` refuses it with `InvalidArgument`, and
//! `SYS_CAP_CREATE_THREAD` takes it as no IPC buffer. Every other call,
//! `SYS_THREAD_READ_REGS` included, refuses it with `InvalidAddress`, as it
//! does any address below the floor.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use syscall::{
    aspace_harvest_raw, cap_create_endpoint, cap_create_notification, cap_create_thread,
    cap_delete, entropy_contribute_raw, getrandom_raw, kernel_log_read_raw, memory_write,
    notification_send, notification_wait, raw_syscall4, system_info, thread_exit,
    thread_read_mem_raw, thread_read_regs_raw, thread_write_mem_raw, thread_write_regs_raw,
    wait_set_add, wait_set_create, wait_set_wait_timeout,
};
use syscall_abi::{
    KLOG_RECORD_MAX, PAGE_SIZE, PageRun, SYS_THREAD_LIST_PAGES, SyscallError, SystemInfoType,
    USER_VA_FLOOR,
};

use crate::spawn::{ArgBlock, SpawnedChild, child_args, configure_and_start};
use crate::upcall::Suspender;
use crate::{ChildStack, TestContext, TestResult};

/// A kernel-half address, canonical on both architectures.
const KERNEL_HALF: u64 = 0xFFFF_FFFF_8000_0000;

/// Bytes of the buffer of each call whose length is free.
const LEN: usize = 64;

/// Pages of the range `SYS_ASPACE_HARVEST` reports, for a bitmap of [`LEN`]
/// bytes. No page of the range is mapped.
const HARVEST_PAGES: u64 = 8 * LEN as u64;
const HARVEST_VA: u64 = crate::SCRATCH_LOW_BASE;

/// Bytes of a register frame, the register syscalls' buffer length.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the frame is a few hundred bytes"
)]
const FRAME_BYTES: usize = crate::arch::TRAP_FRAME_BYTES as usize;

/// Badge bound with the fault handler.
const FAULT_BADGE: u64 = 0xC0FF_EE06;

/// Wait-set badges of the fault endpoint and the report notification.
const WS_FAULT: u64 = 1;
const WS_REPORT: u64 = 2;

/// The child's report bits: every call was refused, or one was not.
const BIT_OK: u64 = 1 << 0;
const BIT_BAD: u64 = 1 << 1;

/// Bound on the child's report, applied through [`crate::scaled_bound`].
const REPORT_MS: u64 = 5000;

/// The caps the child's calls take, as handles in ktest's own `CSpace`, which
/// the child shares.
#[derive(Clone, Copy)]
struct Args
{
    aspace: u64,
    cspace: u64,
    /// The Memory cap a thread would be created from.
    pool: u64,
    /// A suspended thread of ktest's address space.
    helper: u64,
    /// A pool frame mapped nowhere.
    memory: u64,
    entropy: u64,
    klog: u64,
    done: u64,
    /// The exclusive top of the user half.
    top: u64,
}

/// One syscall that copies user memory.
struct Call
{
    /// For a failing case's log line.
    name: &'static str,
    /// Bytes of the buffer.
    len: usize,
    /// What the call requires its buffer's address to be a multiple of.
    align: u64,
    /// Make the call with its buffer at the address, and return its error
    /// code, or 0 when it succeeded.
    make: fn(&Args, u64) -> i64,
}

/// The other side of a `SYS_THREAD_READ_MEM` or `SYS_THREAD_WRITE_MEM`; no Rust
/// reference to it is formed.
static mut SCRATCH: [u8; LEN] = [0; LEN];

/// The call and the address the child is at, by index, and what the call
/// returned, for a failing case's log lines.
static CALL: AtomicUsize = AtomicUsize::new(0);
static BUFFER: AtomicUsize = AtomicUsize::new(0);
static RETURNED: AtomicU64 = AtomicU64::new(0);

static ARGS: ArgBlock<Args, 1> = ArgBlock::new(Args {
    aspace: 0,
    cspace: 0,
    pool: 0,
    helper: 0,
    memory: 0,
    entropy: 0,
    klog: 0,
    done: 0,
    top: 0,
});

static mut CHILD_STACK: ChildStack = ChildStack::ZERO;
static mut HELPER_STACK: ChildStack = ChildStack::ZERO;

/// Every syscall that copies user memory. The one that registers memory for
/// later copies, `SYS_CAP_CREATE_THREAD` with its IPC buffer, comes last.
const CALLS: [Call; 13] = [
    Call {
        name: "user_span: SYS_GETRANDOM",
        len: LEN,
        align: 8,
        // SAFETY: the kernel refuses the span, so it writes nothing.
        make: |_, buf| code(unsafe { getrandom_raw(buf as *mut u8, LEN) }),
    },
    Call {
        name: "user_span: SYS_ENTROPY_CONTRIBUTE",
        len: LEN,
        align: 8,
        // SAFETY: the kernel only reads the span, and refuses it.
        make: |a, buf| code(unsafe { entropy_contribute_raw(a.entropy, buf as *const u8, LEN) }),
    },
    Call {
        name: "user_span: SYS_KERNEL_LOG_READ",
        len: KLOG_RECORD_MAX,
        align: 8,
        make: |a, buf| {
            // SAFETY: the kernel refuses the span, so it writes nothing.
            code(unsafe { kernel_log_read_raw(a.klog, 0, 0, buf as *mut u8, KLOG_RECORD_MAX) })
        },
    },
    Call {
        name: "user_span: SYS_ASPACE_HARVEST",
        len: LEN,
        align: 8,
        make: |a, buf| {
            // SAFETY: the kernel refuses the bitmap, so it writes nothing.
            code(unsafe {
                aspace_harvest_raw(a.aspace, HARVEST_VA, HARVEST_PAGES, buf as *mut u8, 0)
            })
        },
    },
    Call {
        name: "user_span: SYS_THREAD_READ_REGS",
        len: FRAME_BYTES,
        align: 8,
        make: |a, buf| {
            // SAFETY: the kernel refuses the span, so it writes nothing.
            code(unsafe { thread_read_regs_raw(a.helper, 0, buf as *mut u8, FRAME_BYTES) })
        },
    },
    Call {
        name: "user_span: SYS_THREAD_WRITE_REGS",
        len: FRAME_BYTES,
        align: 8,
        make: |a, buf| {
            // SAFETY: the kernel refuses the span, so the helper, which never runs
            // again, keeps its registers.
            code(unsafe { thread_write_regs_raw(a.helper, buf as *const u8, FRAME_BYTES) })
        },
    },
    Call {
        name: "user_span: SYS_THREAD_LIST_PAGES",
        len: core::mem::size_of::<PageRun>(),
        align: 8,
        // SAFETY: raw_syscall4's four conditions hold: the call takes no
        // pointer the kernel follows, since it refuses the buffer, and changes
        // no mapping, IPC page or thread entry state.
        make: |a, buf| unsafe { raw_syscall4(SYS_THREAD_LIST_PAGES, a.helper, 0, buf, 1) },
    },
    Call {
        name: "user_span: SYS_THREAD_READ_MEM (buffer)",
        len: LEN,
        align: 8,
        make: |a, buf| {
            // SAFETY: the kernel refuses the span, so it writes nothing.
            code(unsafe { thread_read_mem_raw(a.helper, scratch(), buf as *mut u8, LEN) })
        },
    },
    Call {
        name: "user_span: SYS_THREAD_WRITE_MEM (buffer)",
        len: LEN,
        align: 8,
        make: |a, buf| {
            // SAFETY: the target is `SCRATCH`, a byte array no Rust reference
            // names, and the kernel refuses the span.
            code(unsafe { thread_write_mem_raw(a.helper, scratch(), buf as *const u8, LEN, 0) })
        },
    },
    Call {
        name: "user_span: SYS_THREAD_READ_MEM (target)",
        len: LEN,
        align: 8,
        make: |a, target| {
            // SAFETY: the buffer is `SCRATCH`, a byte array no Rust reference
            // names.
            code(unsafe { thread_read_mem_raw(a.helper, target, scratch() as *mut u8, LEN) })
        },
    },
    Call {
        name: "user_span: SYS_THREAD_WRITE_MEM (target)",
        len: LEN,
        align: 8,
        make: |a, target| {
            // SAFETY: the kernel refuses the target, so it writes nothing.
            code(unsafe { thread_write_mem_raw(a.helper, target, scratch() as *const u8, LEN, 0) })
        },
    },
    Call {
        name: "user_span: SYS_MEMORY_WRITE",
        len: PAGE_BYTES,
        align: PAGE_SIZE,
        // SAFETY: the destination is a pool frame mapped nowhere, and the
        // kernel refuses the source.
        make: |a, src| code(unsafe { memory_write(a.memory, 0, 1, src) }),
    },
    Call {
        name: "user_span: SYS_CAP_CREATE_THREAD (IPC buffer)",
        len: PAGE_BYTES,
        align: PAGE_SIZE,
        make: |a, page| code(cap_create_thread(a.pool, a.aspace, a.cspace, 0, 0, page)),
    },
];

/// Bytes of a page.
#[expect(clippy::cast_possible_truncation, reason = "a page is 4 KiB")]
const PAGE_BYTES: usize = PAGE_SIZE as usize;

/// A call's error code, or 0 for a success.
fn code<T>(result: Result<T, i64>) -> i64
{
    result.err().unwrap_or(0)
}

/// The address of [`SCRATCH`].
fn scratch() -> u64
{
    core::ptr::addr_of!(SCRATCH) as u64
}

/// The buffer addresses `call` must refuse, each with what it is, under the
/// user half that ends at `top`. `None` replaces the one a call's own shape
/// makes valid: a buffer of exactly `align` bytes that starts `align` bytes
/// below the top ends at the top.
fn refused_buffers(call: &Call, top: u64) -> [(&'static str, Option<u64>); 6]
{
    // Bounded: the floor is 16 pages, the top far above it, and `align` at
    // most a page.
    let below_floor = USER_VA_FLOOR.wrapping_sub(2 * PAGE_SIZE);
    let across_floor = USER_VA_FLOOR.wrapping_sub(call.align);
    let across_top = top.wrapping_sub(call.align);
    [
        ("user_span: below the user floor", Some(below_floor)),
        ("user_span: across the user floor", Some(across_floor)),
        (
            "user_span: across the top of the user half",
            (call.len as u64 > call.align).then_some(across_top),
        ),
        ("user_span: at the top of the user half", Some(top)),
        ("user_span: in the kernel half", Some(KERNEL_HALF)),
        (
            "user_span: past the end of the address space",
            Some(call.align.wrapping_neg()),
        ),
    ]
}

/// The caps and children the test holds, released on drop: the children first,
/// so no thread then names a cap.
struct Held
{
    child: SpawnedChild,
    helper: SpawnedChild,
    /// Holds the helper still; dropped after its deletion.
    suspender: Option<Suspender>,
    memory: Option<u64>,
    /// The endpoint, the notifications and the wait set; 0 holds none.
    caps: [u64; 4],
}

impl Drop for Held
{
    fn drop(&mut self)
    {
        self.child.delete_thread().ok();
        self.helper.delete_thread().ok();
        if let Some(mem) = self.memory.take()
        {
            // SAFETY: mem is from the pool, mapped nowhere, and the child that
            // named it is gone.
            unsafe { crate::frame_pool::free(mem) };
        }
        for cap in self.caps
        {
            if cap != 0
            {
                cap_delete(cap).ok();
            }
        }
    }
}

pub fn run(ctx: &TestContext) -> TestResult
{
    if ctx.entropy_control_cap == 0 || ctx.kernel_log_cap == 0
    {
        return Err("integration::user_span: no EntropyControl or KernelLog cap");
    }
    let top = system_info(SystemInfoType::UserVaTop as u64)
        .map_err(|_| "integration::user_span: system_info(UserVaTop) failed")?;
    let mut held = Held {
        child: SpawnedChild::EMPTY,
        helper: SpawnedChild::EMPTY,
        suspender: None,
        memory: None,
        caps: [0; 4],
    };

    let ws = wait_set_create(ctx.memory_base, crate::WS_CAPACITY)
        .map_err(|_| "integration::user_span: wait_set_create failed")?;
    held.caps = [ws, 0, 0, 0];
    let ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "integration::user_span: cap_create_endpoint failed")?;
    held.caps = [ws, ep, 0, 0];
    let done = cap_create_notification(ctx.memory_base)
        .map_err(|_| "integration::user_span: cap_create_notification failed")?;
    held.caps = [ws, ep, done, 0];
    let park = cap_create_notification(ctx.memory_base)
        .map_err(|_| "integration::user_span: cap_create_notification (park) failed")?;
    held.caps = [ws, ep, done, park];
    wait_set_add(ws, ep, WS_FAULT)
        .and_then(|()| wait_set_add(ws, done, WS_REPORT))
        .map_err(|_| "integration::user_span: wait_set_add failed")?;
    let memory = *held.memory.insert(
        crate::frame_pool::alloc().ok_or("integration::user_span: frame_pool::alloc failed")?,
    );

    held.helper.th = new_thread(ctx)?;
    // SAFETY: `HELPER_STACK` is a static stack, reached only through `addr_of!`.
    let helper_top = unsafe { ChildStack::top(core::ptr::addr_of!(HELPER_STACK)) };
    // SAFETY: the stack is `HELPER_STACK`, this test's own `ChildStack`, on
    // which no other live thread runs (`ChildStack`'s rule).
    unsafe { configure_and_start(&held.helper, helper_entry, helper_top, park) }
        .map_err(|_| "integration::user_span: start the helper failed")?;
    let suspender = held.suspender.insert(Suspender::new(ctx, held.helper.th)?);
    suspender.suspend(held.helper.th)?;

    held.child.th = new_thread(ctx)?;
    crate::bind_fault_handler(held.child.th, ep, FAULT_BADGE)
        .map_err(|_| "integration::user_span: thread_set_fault_handler failed")?;
    // SAFETY: no child of this test is live yet.
    let arg = unsafe {
        ARGS.publish(
            0,
            Args {
                aspace: ctx.aspace_cap,
                cspace: ctx.cspace_cap,
                pool: ctx.memory_base,
                helper: held.helper.th,
                memory,
                entropy: ctx.entropy_control_cap,
                klog: ctx.kernel_log_cap,
                done,
                top,
            },
        )
    };
    // SAFETY: `CHILD_STACK` is a static stack, reached only through `addr_of!`.
    let child_top = unsafe { ChildStack::top(core::ptr::addr_of!(CHILD_STACK)) };
    // SAFETY: the stack is `CHILD_STACK`, this test's own `ChildStack`, on
    // which no other live thread runs (`ChildStack`'s rule).
    unsafe { configure_and_start(&held.child, child_entry, child_top, arg) }
        .map_err(|_| "integration::user_span: start the child failed")?;

    let fired = wait_set_wait_timeout(ws, crate::scaled_bound(REPORT_MS));
    let failure = match fired
    {
        Ok(WS_REPORT) => match notification_wait(done)
        {
            Ok(BIT_OK) => return Ok(()),
            _ => "integration::user_span: a buffer outside the user range was not refused",
        },
        Ok(_) => "integration::user_span: a copy outside the user range ran and faulted",
        Err(_) => "integration::user_span: the child did not report",
    };
    log_failure(top);
    Err(failure)
}

/// Log the call and the address the child was at, and what the call returned.
fn log_failure(top: u64)
{
    let Some(call) = CALLS.get(CALL.load(Ordering::Acquire))
    else
    {
        return;
    };
    crate::log(call.name);
    if let Some(&(name, buf)) = refused_buffers(call, top).get(BUFFER.load(Ordering::Acquire))
    {
        crate::log(name);
        crate::log_u64("user_span: buffer=", buf.unwrap_or(0));
    }
    crate::log_u64("user_span: returned=", RETURNED.load(Ordering::Acquire));
}

/// A thread in ktest's own `CSpace`, so the handles its calls take are ktest's.
fn new_thread(ctx: &TestContext) -> Result<u64, &'static str>
{
    cap_create_thread(ctx.memory_base, ctx.aspace_cap, ctx.cspace_cap, 0, 0, 0)
        .map_err(|_| "integration::user_span: cap_create_thread failed")
}

/// The helper: park on `park` until the test suspends the thread and deletes
/// it.
extern "C" fn helper_entry(park: u64) -> !
{
    loop
    {
        notification_wait(park).ok();
    }
}

/// The child: make every call at every address it must refuse, up to the first
/// one not refused, and report.
extern "C" fn child_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the `ARGS` entry `run` published.
    let args: Args = unsafe { child_args(arg) };
    let bits = if all_refused(&args) { BIT_OK } else { BIT_BAD };
    notification_send(args.done, bits).ok();
    thread_exit()
}

/// Whether every call refused every address with `InvalidAddress`.
fn all_refused(args: &Args) -> bool
{
    CALLS.iter().enumerate().all(|(c, call)| {
        CALL.store(c, Ordering::Release);
        refused_buffers(call, args.top)
            .into_iter()
            .enumerate()
            .filter_map(|(b, (_, buf))| buf.map(|buf| (b, buf)))
            .all(|(b, buf)| {
                BUFFER.store(b, Ordering::Release);
                RETURNED.store(0, Ordering::Release);
                let returned = (call.make)(args, buf);
                RETURNED.store(returned.cast_unsigned(), Ordering::Release);
                returned == SyscallError::InvalidAddress as i64
            })
    })
}
