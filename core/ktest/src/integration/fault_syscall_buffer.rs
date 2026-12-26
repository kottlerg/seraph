// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/fault_syscall_buffer.rs

//! Integration: a kernel copy into or out of an unbacked syscall buffer faults
//! to the caller's fault handler, and the syscall re-executes when the handler
//! resumes it (docs/fault-handling.md § Kernel Copies).
//!
//! A child bound to the harness as its fault handler makes one restartable
//! call per case on a scratch buffer. The harness checks the fault message
//! against the call: the kind, the buffer's first unmapped byte, the copy's
//! direction, the present bit where the architecture reports it, and, as the
//! instruction pointer, the address the fault-blocked child's own frame holds.
//! It then answers as the case says:
//!
//!   - **Resume, copy to the buffer.** `SYS_GETRANDOM` on an unmapped page,
//!     then on a span straddling a mapped and an unmapped page (the fault names
//!     the second page), `SYS_THREAD_READ_REGS` on an unmapped page, and
//!     `SYS_THREAD_READ_MEM` of a ktest static into an unmapped page: the
//!     harness backs the page and resumes, and the re-executed call succeeds.
//!   - **Resume, copy from the buffer.** `SYS_THREAD_WRITE_REGS` on a helper
//!     that is never started, from an unmapped page: the harness backs it with
//!     the child's own registers, a file the call admits, and resumes.
//!     `SYS_THREAD_WRITE_MEM` into a ktest static from an unmapped page: the
//!     harness backs it with a pattern and resumes, and the static holds the
//!     pattern. `SYS_MEMORY_WRITE` of one page from an unmapped page into a
//!     pool frame: the harness backs the page with a pattern and resumes, and
//!     the frame holds the pattern.
//!   - **Resume past a store's first page.** `SYS_MEMORY_WRITE` of two pages
//!     into a two-page piece from a buffer whose first page is mapped and
//!     second is not: the entry that wrote the first page ends at the second
//!     as a continuation, and the next entry faults there (core/kernel/docs/
//!     syscalls.md § Continued Syscalls). The fault names the second page, and
//!     the frame stands at the syscall instruction with the call's offset and
//!     count advanced past the first page; the harness backs the page with a
//!     pattern and resumes, and the piece holds both pages.
//!   - **Decline.** `SYS_GETRANDOM` on an unmapped page, then on a read-only one
//!     (a present page, which x86-64 reports), and `SYS_MEMORY_WRITE` from an
//!     unmapped page: the harness declines, the call fails with
//!     `InvalidAddress` (for `SYS_MEMORY_WRITE`, its frame unwritten), and the
//!     child lives to report it.
//!   - **Copy matrix.** Declined copies whose fault must name the buffer's
//!     first unmapped byte exactly. `SYS_THREAD_READ_REGS` into, and
//!     `SYS_THREAD_WRITE_REGS` out of, a buffer laid so that the user copy
//!     faults in each of its parts ([`COPY_USER_GEOMETRIES`]): the copy derives
//!     the address from its count of bytes not copied, so a count from the
//!     wrong byte fails the case. `SYS_THREAD_READ_MEM` into, and
//!     `SYS_THREAD_WRITE_MEM` out of, a buffer whose first or second page is
//!     unmapped ([`CALLER_GEOMETRIES`]), which those calls copy through the
//!     direct map.
//!   - **Redirect.** The harness rewrites the child's instruction pointer to a
//!     landing function and declines, or resumes without backing the page:
//!     either way the child continues at the landing, not after or at the
//!     syscall.
//!
//! Every case runs whatever an earlier one returned, and each failing case
//! logs its name, its call and its reason.
//!
//! The harness waits on a wait set holding both the endpoint and the child's
//! report notification, so a kernel that fails the copy instead of delivering
//! the fault (the child reports first) fails the case rather than hanging it.

use core::sync::atomic::{AtomicU64, Ordering};

use ipc::IpcMessage;
use syscall::{
    MAP_READ, cap_copy, cap_create_endpoint, cap_create_notification, cap_delete, mem_map,
    mem_unmap, mem_unmap_reclaim, memory_merge, memory_split, memory_zero, notification_send,
    notification_wait, notification_wait_timeout, thread_exit, thread_read_regs, wait_set_add,
    wait_set_create, wait_set_wait,
};
use syscall_abi::{
    CAP_INFO_MEMORY_SIZE, FAULT_ACCESS_PRESENT, FAULT_ACCESS_READ, FAULT_ACCESS_WRITE,
    FAULT_KIND_VM, FAULT_LABEL, FAULT_REPLY_KILL, FAULT_REPLY_RESUME, MAP_WRITABLE, PAGE_SIZE,
    RIGHTS_ALL, SYS_MEMORY_WRITE, SyscallError,
};

use crate::upcall::Suspender;
use crate::{ChildStack, TestContext, TestResult};

/// Scratch pages (crate docs § Scratch VAs) the cases' buffers lie on, two
/// pages per case, distinct from other tests' VAs.
const CASE_VA_BASE: u64 = 0x3E_4800_0000;

/// Badge bound with the handler and delivered in the fault message.
const FAULT_BADGE: u64 = 0xC0FF_EE05;

/// Bytes the `SYS_GETRANDOM` cases ask for.
const RANDOM_LEN: usize = 32;

/// Bytes the thread-memory cases copy at most: two of riscv64 `copy_user`'s
/// 64-byte blocks.
const MEM_LEN: usize = 128;

/// The byte the harness backs a `WriteMem` buffer with.
const MEM_PATTERN: u8 = 0xA5;

/// The byte the `MemoryWriteSecond` case fills its buffer's mapped first
/// page with.
const FIRST_PAGE_BYTE: u8 = 0x5C;

/// Where a store case's destination is mapped to read it after the call:
/// past every case's two pages, in the high band (crate docs § Scratch VAs).
const DEST_VA: u64 = CASE_VA_BASE + 0x100_0000;

/// What the `ReadMem` case reads through the helper's thread cap (the helper
/// runs in ktest's own address space): non-zero, so [`landed`] sees it.
static MEM_SOURCE: [u8; MEM_LEN] = [0x3C; MEM_LEN];

/// What the `WriteMem` case writes through the helper's thread cap; no Rust
/// reference to it is formed, only raw-pointer reads after the write.
static mut MEM_TARGET: [u8; MEM_LEN] = [0; MEM_LEN];

/// Bytes of a register frame, the register syscalls' buffer length.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the frame is a few hundred bytes"
)]
const FRAME_BYTES: usize = crate::arch::TRAP_FRAME_BYTES as usize;

/// Bytes of a page, for zeroing a mapped one.
#[expect(clippy::cast_possible_truncation, reason = "a page is 4 KiB")]
const PAGE_BYTES: usize = PAGE_SIZE as usize;

/// Wait-set badges of the endpoint and the report notification.
const WS_FAULT: u64 = 1;
const WS_REPORT: u64 = 2;

/// The child's report bits: its call returned what the case expects (or, for
/// a redirect, the landing ran), or anything else.
const BIT_OK: u64 = 1 << 0;
const BIT_BAD: u64 = 1 << 1;

/// Bound on the child's report after the reply. Applied through
/// [`crate::scaled_bound`], which stretches it past [`crate::UNSCALED_CPUS`]
/// CPUs, where the child's CPU waits for a host core.
const REPORT_MS: u64 = 1000;

/// The child's report notification, as a handle in its own `CSpace`, for the
/// landing a redirect sends it to, which receives no arguments it can trust.
static LANDING_DONE: AtomicU64 = AtomicU64::new(0);

/// What the child calls.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Call
{
    /// `SYS_GETRANDOM` of `len` bytes at the buffer.
    Getrandom,
    /// `SYS_THREAD_READ_REGS` of the suspended helper into the buffer.
    ReadRegs,
    /// `SYS_THREAD_WRITE_REGS` of a helper never started from the buffer.
    WriteRegs,
    /// `SYS_THREAD_READ_MEM` of [`MEM_SOURCE`], through the helper's cap,
    /// into the buffer.
    ReadMem,
    /// `SYS_THREAD_WRITE_MEM` of the buffer, through the helper's cap, into
    /// [`MEM_TARGET`].
    WriteMem,
    /// `SYS_MEMORY_WRITE` of the buffer's one page into page 0 of a pool
    /// frame.
    MemoryWrite,
    /// `SYS_MEMORY_WRITE` of the buffer's two pages, the first mapped and
    /// filled with [`FIRST_PAGE_BYTE`], into a two-page piece.
    MemoryWriteSecond,
}

impl Call
{
    /// Whether the call reaches another thread, the case's helper.
    fn reaches_a_thread(self) -> bool
    {
        match self
        {
            Call::ReadRegs | Call::WriteRegs | Call::ReadMem | Call::WriteMem => true,
            Call::Getrandom | Call::MemoryWrite | Call::MemoryWriteSecond => false,
        }
    }

    /// The syscall, for a failing case's log line.
    fn name(self) -> &'static str
    {
        match self
        {
            Call::Getrandom => "fault_syscall_buffer: call SYS_GETRANDOM",
            Call::ReadRegs => "fault_syscall_buffer: call SYS_THREAD_READ_REGS",
            Call::WriteRegs => "fault_syscall_buffer: call SYS_THREAD_WRITE_REGS",
            Call::ReadMem => "fault_syscall_buffer: call SYS_THREAD_READ_MEM",
            Call::WriteMem => "fault_syscall_buffer: call SYS_THREAD_WRITE_MEM",
            Call::MemoryWrite => "fault_syscall_buffer: call SYS_MEMORY_WRITE",
            Call::MemoryWriteSecond => "fault_syscall_buffer: call SYS_MEMORY_WRITE (two pages)",
        }
    }
}

/// How the harness answers the fault.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer
{
    /// Back the faulting page (for `WriteRegs`, with the child's registers;
    /// for `WriteMem` and the `SYS_MEMORY_WRITE` cases, with
    /// [`MEM_PATTERN`]) and resume: the call re-executes and succeeds.
    Resume,
    /// Decline: the call fails with `InvalidAddress`.
    Decline,
    /// Point the child at [`landing`] and decline: the call's failure lands
    /// there, not past the syscall.
    RedirectDecline,
    /// Point the child at [`landing`] and resume, the page left unbacked: the
    /// child runs the landing, not the syscall again.
    RedirectResume,
}

/// One case.
#[derive(Clone, Copy)]
struct Spec
{
    name: &'static str,
    call: Call,
    answer: Answer,
    /// Offset of the buffer from the case's first page.
    offset: u64,
    /// Bytes the call copies.
    len: usize,
    /// How the case maps its first page before the call: `None` leaves it
    /// unmapped, so the fault names it; otherwise the flags it maps with, and
    /// the fault names the second page when the first is writable.
    premap: Option<u64>,
}

const CASES: [Spec; 13] = [
    Spec {
        name: "fault_syscall_buffer: getrandom resumed",
        call: Call::Getrandom,
        answer: Answer::Resume,
        offset: 0,
        len: RANDOM_LEN,
        premap: None,
    },
    Spec {
        name: "fault_syscall_buffer: getrandom straddling a mapped page, resumed",
        call: Call::Getrandom,
        answer: Answer::Resume,
        offset: PAGE_SIZE - (RANDOM_LEN as u64) / 2,
        len: RANDOM_LEN,
        premap: Some(MAP_WRITABLE),
    },
    Spec {
        name: "fault_syscall_buffer: read_regs resumed",
        call: Call::ReadRegs,
        answer: Answer::Resume,
        offset: 0,
        len: FRAME_BYTES,
        premap: None,
    },
    Spec {
        name: "fault_syscall_buffer: write_regs resumed",
        call: Call::WriteRegs,
        answer: Answer::Resume,
        offset: 0,
        len: FRAME_BYTES,
        premap: None,
    },
    Spec {
        name: "fault_syscall_buffer: read_mem resumed",
        call: Call::ReadMem,
        answer: Answer::Resume,
        offset: 0,
        len: MEM_LEN,
        premap: None,
    },
    Spec {
        name: "fault_syscall_buffer: write_mem resumed",
        call: Call::WriteMem,
        answer: Answer::Resume,
        offset: 0,
        len: MEM_LEN,
        premap: None,
    },
    Spec {
        name: "fault_syscall_buffer: memory_write resumed",
        call: Call::MemoryWrite,
        answer: Answer::Resume,
        offset: 0,
        len: PAGE_BYTES,
        premap: None,
    },
    Spec {
        name: "fault_syscall_buffer: memory_write faulting past its first page, resumed",
        call: Call::MemoryWriteSecond,
        answer: Answer::Resume,
        offset: 0,
        len: 2 * PAGE_BYTES,
        premap: Some(MAP_WRITABLE),
    },
    Spec {
        name: "fault_syscall_buffer: getrandom declined",
        call: Call::Getrandom,
        answer: Answer::Decline,
        offset: 0,
        len: RANDOM_LEN,
        premap: None,
    },
    Spec {
        name: "fault_syscall_buffer: getrandom into a read-only page, declined",
        call: Call::Getrandom,
        answer: Answer::Decline,
        offset: 0,
        len: RANDOM_LEN,
        premap: Some(MAP_READ),
    },
    Spec {
        name: "fault_syscall_buffer: memory_write declined",
        call: Call::MemoryWrite,
        answer: Answer::Decline,
        offset: 0,
        len: PAGE_BYTES,
        premap: None,
    },
    Spec {
        name: "fault_syscall_buffer: getrandom redirected and declined",
        call: Call::Getrandom,
        answer: Answer::RedirectDecline,
        offset: 0,
        len: RANDOM_LEN,
        premap: None,
    },
    Spec {
        name: "fault_syscall_buffer: getrandom redirected and resumed",
        call: Call::Getrandom,
        answer: Answer::RedirectResume,
        offset: 0,
        len: RANDOM_LEN,
        premap: None,
    },
];

/// A buffer of the copy matrix: its offset from its case's first page, its
/// length, and how that page is mapped (`None`: unmapped, so the copy faults
/// at the buffer's first byte; writable: at the second page's first byte).
struct Geometry
{
    name: &'static str,
    offset: u64,
    len: usize,
    premap: Option<u64>,
}

/// The register-copy matrix's buffers, each faulting in one part of riscv64's
/// `copy_user` (core/kernel/src/arch/riscv64/cpu.rs) as `SYS_THREAD_READ_REGS`
/// and `SYS_THREAD_WRITE_REGS` run it on a register frame, which is 8-byte
/// aligned and a whole number of words: its first access, its 64-byte block
/// loop at each of a block's eight words, its word loop after the blocks, and
/// its byte loop, which a buffer at any other offset of a word takes. The byte
/// tail after words runs the same byte loop, which no frame copy reaches.
/// x86-64's `rep movsb` faults at the same bytes.
const COPY_USER_GEOMETRIES: [Geometry; 18] = [
    Geometry {
        name: "fault_syscall_buffer: copy matrix, first byte unmapped, aligned",
        offset: 0,
        len: FRAME_BYTES,
        premap: None,
    },
    Geometry {
        name: "fault_syscall_buffer: copy matrix, first byte unmapped, unaligned",
        offset: 3,
        len: FRAME_BYTES,
        premap: None,
    },
    Geometry {
        name: "fault_syscall_buffer: copy matrix, block word 0",
        offset: PAGE_SIZE - 64,
        len: FRAME_BYTES,
        premap: Some(MAP_WRITABLE),
    },
    Geometry {
        name: "fault_syscall_buffer: copy matrix, block word 1",
        offset: PAGE_SIZE - 8,
        len: FRAME_BYTES,
        premap: Some(MAP_WRITABLE),
    },
    Geometry {
        name: "fault_syscall_buffer: copy matrix, block word 2",
        offset: PAGE_SIZE - 16,
        len: FRAME_BYTES,
        premap: Some(MAP_WRITABLE),
    },
    Geometry {
        name: "fault_syscall_buffer: copy matrix, block word 3",
        offset: PAGE_SIZE - 24,
        len: FRAME_BYTES,
        premap: Some(MAP_WRITABLE),
    },
    Geometry {
        name: "fault_syscall_buffer: copy matrix, block word 4",
        offset: PAGE_SIZE - 32,
        len: FRAME_BYTES,
        premap: Some(MAP_WRITABLE),
    },
    Geometry {
        name: "fault_syscall_buffer: copy matrix, block word 5",
        offset: PAGE_SIZE - 40,
        len: FRAME_BYTES,
        premap: Some(MAP_WRITABLE),
    },
    Geometry {
        name: "fault_syscall_buffer: copy matrix, block word 6",
        offset: PAGE_SIZE - 48,
        len: FRAME_BYTES,
        premap: Some(MAP_WRITABLE),
    },
    Geometry {
        name: "fault_syscall_buffer: copy matrix, block word 7",
        offset: PAGE_SIZE - 56,
        len: FRAME_BYTES,
        premap: Some(MAP_WRITABLE),
    },
    Geometry {
        name: "fault_syscall_buffer: copy matrix, word loop",
        offset: PAGE_SIZE - FRAME_WORDS_AT - 8,
        len: FRAME_BYTES,
        premap: Some(MAP_WRITABLE),
    },
    Geometry {
        name: "fault_syscall_buffer: copy matrix, unaligned offset 1",
        offset: PAGE_SIZE - 63,
        len: FRAME_BYTES,
        premap: Some(MAP_WRITABLE),
    },
    Geometry {
        name: "fault_syscall_buffer: copy matrix, unaligned offset 2",
        offset: PAGE_SIZE - 62,
        len: FRAME_BYTES,
        premap: Some(MAP_WRITABLE),
    },
    Geometry {
        name: "fault_syscall_buffer: copy matrix, unaligned offset 3",
        offset: PAGE_SIZE - 61,
        len: FRAME_BYTES,
        premap: Some(MAP_WRITABLE),
    },
    Geometry {
        name: "fault_syscall_buffer: copy matrix, unaligned offset 4",
        offset: PAGE_SIZE - 60,
        len: FRAME_BYTES,
        premap: Some(MAP_WRITABLE),
    },
    Geometry {
        name: "fault_syscall_buffer: copy matrix, unaligned offset 5",
        offset: PAGE_SIZE - 59,
        len: FRAME_BYTES,
        premap: Some(MAP_WRITABLE),
    },
    Geometry {
        name: "fault_syscall_buffer: copy matrix, unaligned offset 6",
        offset: PAGE_SIZE - 58,
        len: FRAME_BYTES,
        premap: Some(MAP_WRITABLE),
    },
    Geometry {
        name: "fault_syscall_buffer: copy matrix, unaligned offset 7",
        offset: PAGE_SIZE - 57,
        len: FRAME_BYTES,
        premap: Some(MAP_WRITABLE),
    },
];

/// Bytes of a register frame that `copy_user`'s 64-byte blocks copy; its
/// word loop starts there.
const FRAME_WORDS_AT: u64 = crate::arch::TRAP_FRAME_BYTES / 64 * 64;

// The register-copy matrix needs two blocks (`block word 0` faults in the
// second) and two words after them (`word loop` faults at the second).
const _: () = assert!(
    FRAME_WORDS_AT >= 128
        && crate::arch::TRAP_FRAME_BYTES - FRAME_WORDS_AT >= 16
        && crate::arch::TRAP_FRAME_BYTES % 8 == 0
);

/// The thread-memory matrix's buffers. `SYS_THREAD_READ_MEM` and
/// `SYS_THREAD_WRITE_MEM` copy the caller's buffer through the direct map,
/// which finds every page of the span before it copies a byte
/// (docs/fault-handling.md § Kernel Copies): the fault names the first byte of
/// the first page it finds unmapped, the buffer's own first byte when that is
/// its first page.
const CALLER_GEOMETRIES: [Geometry; 4] = [
    Geometry {
        name: "fault_syscall_buffer: copy matrix, caller copy, first byte unmapped, aligned",
        offset: 0,
        len: MEM_LEN,
        premap: None,
    },
    Geometry {
        name: "fault_syscall_buffer: copy matrix, caller copy, first byte unmapped, unaligned",
        offset: 3,
        len: MEM_LEN,
        premap: None,
    },
    Geometry {
        name: "fault_syscall_buffer: copy matrix, caller copy, second page unmapped, aligned",
        offset: PAGE_SIZE - 64,
        len: MEM_LEN,
        premap: Some(MAP_WRITABLE),
    },
    Geometry {
        name: "fault_syscall_buffer: copy matrix, caller copy, second page unmapped, unaligned",
        offset: PAGE_SIZE - 61,
        len: MEM_LEN,
        premap: Some(MAP_WRITABLE),
    },
];

/// The child's arguments, by address.
#[derive(Clone, Copy)]
struct CallerArgs
{
    call: Call,
    /// Whether the call is to succeed (a resumed case) or fail with
    /// `InvalidAddress` (a declined one); a redirected call reports `BAD` if
    /// it returns at all.
    succeed: bool,
    redirected: bool,
    buf: u64,
    len: usize,
    done: u64,
    helper: u64,
    /// The destination of a `SYS_MEMORY_WRITE` case, as a handle in the
    /// child's `CSpace`.
    memory: u64,
}

static CALLER_ARGS: crate::spawn::ArgBlock<CallerArgs, 1> =
    crate::spawn::ArgBlock::new(CallerArgs {
        call: Call::Getrandom,
        succeed: false,
        redirected: false,
        buf: 0,
        len: 0,
        done: 0,
        helper: 0,
        memory: 0,
    });

// The child of each case, and its helper; each case deletes both before the
// next starts.
static mut CALLER_STACK: ChildStack = ChildStack::ZERO;
static mut HELPER_STACK: ChildStack = ChildStack::ZERO;

pub fn run(ctx: &TestContext) -> TestResult
{
    let matrix = [Call::ReadRegs, Call::WriteRegs]
        .into_iter()
        .flat_map(|call| COPY_USER_GEOMETRIES.iter().map(move |g| (call, g)))
        .chain(
            [Call::ReadMem, Call::WriteMem]
                .into_iter()
                .flat_map(|call| CALLER_GEOMETRIES.iter().map(move |g| (call, g))),
        )
        .map(|(call, g)| Spec {
            name: g.name,
            call,
            answer: Answer::Decline,
            offset: g.offset,
            len: g.len,
            premap: g.premap,
        });
    let mut failed = None;
    for (i, spec) in CASES.iter().copied().chain(matrix).enumerate()
    {
        // Every case runs, and each failure is logged, so a wrong count of
        // bytes not copied shows every part of the copy it breaks.
        if let Err(e) = run_case(ctx, &spec, case_page(i)?)
        {
            crate::log(spec.name);
            crate::log(spec.call.name());
            crate::log(e);
            failed = failed.or(Some(e));
        }
    }
    failed.map_or(Ok(()), Err)
}

/// The first of the two scratch pages of the case numbered `i`.
fn case_page(i: usize) -> Result<u64, &'static str>
{
    (i as u64)
        .checked_mul(2 * PAGE_SIZE)
        .and_then(|span| CASE_VA_BASE.checked_add(span))
        .ok_or("fault_syscall_buffer: case page past the address space")
}

/// The caps, children and mapped pool frames one case holds, released on
/// drop: the children first (a caller's Thread teardown releases its fault
/// binding's reference on the endpoint, and no thread then reaches a page),
/// then the frames and the piece, then the caps.
struct Case
{
    aspace: u64,
    /// `memory_base`, which the piece splits off and merges back into.
    memory_base: u64,
    /// The handler endpoint, the child's report notification, and the wait
    /// set over both; 0 holds none.
    ep: u64,
    done: u64,
    ws: u64,
    caller: Option<crate::spawn::SpawnedChild>,
    helper: Option<crate::spawn::SpawnedChild>,
    /// Holds the helper still; deleted after it.
    suspender: Option<Suspender>,
    frames: [Option<(u64, u64)>; 2],
    /// The `MemoryWrite` case's destination, a pool frame mapped nowhere.
    dest: Option<u64>,
    /// The `MemoryWriteSecond` case's destination, two pages split off
    /// `memory_base`, mapped nowhere.
    piece: Option<u64>,
}

impl Drop for Case
{
    fn drop(&mut self)
    {
        drop(self.caller.take());
        drop(self.helper.take());
        drop(self.suspender.take());
        for (va, mem) in self.frames.iter_mut().filter_map(Option::take)
        {
            // SAFETY: `va` is a scratch VA (crate docs § Scratch VAs) this case
            // mapped, and no thread of the case is left to reach it.
            if unsafe { mem_unmap(self.aspace, va, 1) }.is_ok()
            {
                // SAFETY: mem is from the pool and no longer mapped.
                unsafe { crate::frame_pool::free(mem) };
            }
        }
        if let Some(mem) = self.dest.take()
        {
            // SAFETY: mem is from the pool, mapped nowhere, and the child
            // holding its copy is gone.
            unsafe { crate::frame_pool::free(mem) };
        }
        if let Some(piece) = self.piece.take()
            && memory_merge(self.memory_base, piece).is_err()
        {
            crate::log("fault_syscall_buffer: a piece did not merge back into memory_base");
        }
        for cap in [self.ws, self.done, self.ep]
        {
            if cap != 0
            {
                cap_delete(cap).ok();
            }
        }
    }
}

impl Case
{
    /// Create the endpoint, the report notification, and the wait set over
    /// both.
    fn new(ctx: &TestContext) -> Result<Self, &'static str>
    {
        let mut case = Case {
            aspace: ctx.aspace_cap,
            memory_base: ctx.memory_base,
            ep: 0,
            done: 0,
            ws: 0,
            caller: None,
            helper: None,
            suspender: None,
            frames: [None, None],
            dest: None,
            piece: None,
        };
        case.ep = cap_create_endpoint(ctx.memory_base)
            .map_err(|_| "fault_syscall_buffer: cap_create_endpoint failed")?;
        case.done = cap_create_notification(ctx.memory_base)
            .map_err(|_| "fault_syscall_buffer: cap_create_notification failed")?;
        case.ws = wait_set_create(ctx.memory_base, crate::WS_CAPACITY)
            .map_err(|_| "fault_syscall_buffer: wait_set_create failed")?;
        wait_set_add(case.ws, case.ep, WS_FAULT)
            .and_then(|()| wait_set_add(case.ws, case.done, WS_REPORT))
            .map_err(|_| "fault_syscall_buffer: wait_set_add failed")?;
        Ok(case)
    }

    /// Map a pool frame at `va` with `flags`, holding it for the drop. A
    /// writable page is zeroed, since pool frames are reused unscrubbed and
    /// [`landed`] reads a call's writes against zeroes.
    fn map(&mut self, slot: usize, va: u64, flags: u64) -> Result<u64, &'static str>
    {
        let mem =
            crate::frame_pool::alloc().ok_or("fault_syscall_buffer: frame_pool::alloc failed")?;
        // SAFETY: `va` is a scratch VA (crate docs § Scratch VAs), so the page
        // holds no Rust object or IPC page of ktest.
        if unsafe { mem_map(mem, self.aspace, va, 0, 1, flags) }.is_err()
        {
            // SAFETY: mem is from the pool and was never mapped.
            unsafe { crate::frame_pool::free(mem) };
            return Err("fault_syscall_buffer: mem_map failed");
        }
        *self
            .frames
            .get_mut(slot)
            .ok_or("fault_syscall_buffer: frame slot out of range")? = Some((va, mem));
        if flags & MAP_WRITABLE != 0
        {
            // SAFETY: the page at `va` is mapped writable just above and holds
            // no Rust object; no other thread touches it during the write: the
            // case's child is not yet started (a premap) or is fault-blocked
            // until the reply (a Resume).
            unsafe { core::ptr::write_bytes(va as *mut u8, 0, PAGE_BYTES) };
        }
        Ok(mem)
    }
}

/// Run one case on the two pages from `page`: start the child bound to the
/// harness as its fault handler, take the fault of its call's copy, answer it
/// as the case says, and check the child's report.
#[expect(
    clippy::large_stack_frames,
    reason = "the received `msg` (an `IpcMessage`, 568 B), the `regs` register file \
              (`TRAP_FRAME_BYTES`, under 300 B) and the `Result` temporaries of its many `?` \
              steps; on init's 16 KiB stack"
)]
fn run_case(ctx: &TestContext, spec: &Spec, page: u64) -> TestResult
{
    let mut case = Case::new(ctx)?;
    let (ep, done, ws) = (case.ep, case.done, case.ws);

    let buf = page
        .checked_add(spec.offset)
        .ok_or("fault_syscall_buffer: call buffer past the address space")?;
    // The first unmapped byte the copy reaches, which the fault must name.
    let fault_va = match spec.premap
    {
        Some(flags) =>
        {
            case.map(0, page, flags)?;
            if flags & MAP_WRITABLE != 0
            {
                page.checked_add(PAGE_SIZE)
                    .ok_or("fault_syscall_buffer: case page past the address space")?
            }
            else
            {
                page
            }
        }
        None => buf,
    };

    let helper = if spec.call.reaches_a_thread()
    {
        case_helper(ctx, &mut case, spec.call)?
    }
    else
    {
        0
    };

    let caller = case.caller.insert(
        crate::spawn::new_child(ctx).map_err(|_| "fault_syscall_buffer: new_child failed")?,
    );
    let c_done = cap_copy(done, caller.cs, RIGHTS_ALL)
        .map_err(|_| "fault_syscall_buffer: cap_copy(done) failed")?;
    let c_helper = if helper == 0
    {
        0
    }
    else
    {
        cap_copy(helper, caller.cs, RIGHTS_ALL)
            .map_err(|_| "fault_syscall_buffer: cap_copy(helper) failed")?
    };
    let c_memory = match spec.call
    {
        Call::MemoryWrite => memory_dest(&mut case.dest, caller.cs)?,
        Call::MemoryWriteSecond => piece_dest(ctx, &mut case.piece, caller.cs, page)?,
        Call::Getrandom | Call::ReadRegs | Call::WriteRegs | Call::ReadMem | Call::WriteMem => 0,
    };
    crate::bind_fault_handler(caller.th, ep, FAULT_BADGE)
        .map_err(|_| "fault_syscall_buffer: thread_set_fault_handler failed")?;
    LANDING_DONE.store(c_done, Ordering::Release);
    // SAFETY: no caller is live: each case deletes its caller before the next
    // publishes.
    let arg = unsafe {
        CALLER_ARGS.publish(
            0,
            CallerArgs {
                call: spec.call,
                succeed: spec.answer == Answer::Resume,
                redirected: matches!(
                    spec.answer,
                    Answer::RedirectDecline | Answer::RedirectResume
                ),
                buf,
                len: spec.len,
                done: c_done,
                helper: c_helper,
                memory: c_memory,
            },
        )
    };
    // SAFETY: `CALLER_STACK` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(CALLER_STACK)) };
    // SAFETY: the stack is `CALLER_STACK`, this test's own `ChildStack`, on
    // which no other live thread runs (`ChildStack`'s rule).
    unsafe { crate::spawn::configure_and_start(caller, caller_entry, stack_top, arg) }
        .map_err(|_| "fault_syscall_buffer: configure_and_start failed")?;
    let caller_th = caller.th;

    let fired = wait_set_wait(ws).map_err(|_| "fault_syscall_buffer: wait_set_wait failed")?;
    if fired != WS_FAULT
    {
        return Err(
            "fault_syscall_buffer: the call returned without its copy's fault reaching \
                    the handler",
        );
    }
    // SAFETY: ctx.ipc_buf is the calling thread's IPC buffer.
    let msg = unsafe { ipc::ipc_recv(ep, ctx.ipc_buf) }
        .map_err(|_| "fault_syscall_buffer: ipc_recv failed")?;
    let mut regs = [0u8; FRAME_BYTES];
    thread_read_regs(caller_th, 0, &mut regs)
        .map_err(|_| "fault_syscall_buffer: read the fault-blocked child failed")?;
    check_fault(&msg, spec, fault_va, &regs)?;
    answer_fault(ctx, &mut case, spec, fault_va, caller_th, &mut regs)?;

    let bits = notification_wait_timeout(done, crate::scaled_bound(REPORT_MS))
        .map_err(|_| "fault_syscall_buffer: waiting for the report failed")?;
    match bits
    {
        0 => Err("fault_syscall_buffer: the child did not report after the reply"),
        BIT_OK => check_dest(ctx, &case, spec),
        _ => Err("fault_syscall_buffer: the child's call did not end as the reply requires"),
    }
}

/// Allocate the `MemoryWrite` case's destination, a pool frame held in
/// `dest` for the case's drop, zero it, and copy it into the child's
/// `CSpace` `caller_cs`; returns the copy's handle there.
fn memory_dest(dest: &mut Option<u64>, caller_cs: u64) -> Result<u64, &'static str>
{
    let mem = crate::frame_pool::alloc()
        .ok_or("fault_syscall_buffer: frame_pool::alloc (destination) failed")?;
    *dest = Some(mem);
    // Pool frames are reused unscrubbed; the check after the call reads the
    // frame against zeroes or the pattern.
    // SAFETY: the frame is mapped nowhere.
    unsafe { memory_zero(mem, 0, 1) }
        .map_err(|_| "fault_syscall_buffer: zero the destination failed")?;
    cap_copy(mem, caller_cs, RIGHTS_ALL)
        .map_err(|_| "fault_syscall_buffer: cap_copy(destination) failed")
}

/// Set up the `MemoryWriteSecond` case: fill its buffer's first page, at
/// `page` and mapped writable, with [`FIRST_PAGE_BYTE`], and split its
/// destination, two pages, off the top of `memory_base`, held in `piece`
/// for the case's drop; zero the destination and copy it into the child's
/// `CSpace` `caller_cs`. Returns the copy's handle there.
fn piece_dest(
    ctx: &TestContext,
    piece: &mut Option<u64>,
    caller_cs: u64,
    page: u64,
) -> Result<u64, &'static str>
{
    // SAFETY: the case's first page is mapped writable (its premap) and holds
    // no Rust object; the child is not yet started.
    unsafe { core::ptr::write_bytes(page as *mut u8, FIRST_PAGE_BYTE, PAGE_BYTES) };
    let size = syscall::cap_info(ctx.memory_base, CAP_INFO_MEMORY_SIZE)
        .map_err(|_| "fault_syscall_buffer: cap_info(memory_base, SIZE) failed")?;
    let keep = size
        .checked_sub(2 * PAGE_SIZE)
        .ok_or("fault_syscall_buffer: memory_base is smaller than the piece")?;
    let mem = *piece.insert(
        memory_split(ctx.memory_base, keep)
            .map_err(|_| "fault_syscall_buffer: split the destination failed")?,
    );
    // SAFETY: the piece is mapped nowhere.
    unsafe { memory_zero(mem, 0, 2) }
        .map_err(|_| "fault_syscall_buffer: zero the destination failed")?;
    cap_copy(mem, caller_cs, RIGHTS_ALL)
        .map_err(|_| "fault_syscall_buffer: cap_copy(destination) failed")
}

/// Check that the `MemoryWriteSecond` child's fault-blocked frame `regs`
/// stands where the continuation of its call left it: the number register
/// holds `SYS_MEMORY_WRITE`, the instruction pointer is at the syscall
/// instruction, and the offset and the count are advanced past the first page.
fn check_continued(regs: &[u8]) -> TestResult
{
    let word = |offset| crate::spawn::reg_word(regs, offset);
    if word(crate::arch::SYSCALL_NR_OFFSET)? != SYS_MEMORY_WRITE
        || !crate::alias_span::ip_at_syscall(regs)
    {
        return Err("fault_syscall_buffer: the faulting entry's frame is not at its syscall");
    }
    if word(crate::arch::ARG1_OFFSET)? != 1 || word(crate::alias_span::ARG2_OFFSET)? != 1
    {
        return Err(
            "fault_syscall_buffer: the faulting entry's arguments are not past the first page",
        );
    }
    Ok(())
}

/// For a `SYS_MEMORY_WRITE` case, check that its destination holds what the
/// reply requires, reading it through a mapping at [`DEST_VA`]: a
/// `MemoryWrite` frame [`MEM_PATTERN`] when the call was resumed and its
/// zeroes when declined; the `MemoryWriteSecond` piece the first source
/// page's [`FIRST_PAGE_BYTE`] and then the pattern.
fn check_dest(ctx: &TestContext, case: &Case, spec: &Spec) -> TestResult
{
    let resumed = if spec.answer == Answer::Resume
    {
        MEM_PATTERN
    }
    else
    {
        0
    };
    let (mem, wants): (u64, &[u8]) = match (case.dest, case.piece)
    {
        (Some(mem), _) => (mem, &[resumed]),
        (None, Some(piece)) => (piece, &[FIRST_PAGE_BYTE, MEM_PATTERN]),
        (None, None) => return Ok(()),
    };
    let pages = wants.len() as u64;
    // SAFETY: DEST_VA is a scratch VA (crate docs § Scratch VAs) no case
    // maps, so the span holds no Rust object or IPC page of ktest.
    unsafe { mem_map(mem, ctx.aspace_cap, DEST_VA, 0, pages, MAP_READ) }
        .map_err(|_| "fault_syscall_buffer: map the destination failed")?;
    let holds = wants.iter().enumerate().all(|(page, &want)| {
        (0..PAGE_BYTES).all(|i| {
            // SAFETY: page < pages and i < PAGE_BYTES, so the byte lies in the
            // span mapped just above.
            let byte = unsafe {
                (DEST_VA as *const u8).add(page.wrapping_mul(PAGE_BYTES).wrapping_add(i))
            };
            // SAFETY: the byte is mapped, read volatile through a raw pointer;
            // the child is gone.
            unsafe { byte.read_volatile() == want }
        })
    });
    // SAFETY: the span was mapped just above and nothing references it. The
    // unmap reclaims the table it leaves empty: DEST_VA lies in a 2 MiB span no
    // other mapping uses, so a table left behind would spend a frame of the
    // address space's page-table budget that later cells' mappings draw on.
    unsafe { mem_unmap_reclaim(ctx.aspace_cap, DEST_VA, pages) }
        .map_err(|_| "fault_syscall_buffer: unmap the destination failed")?;
    if holds
    {
        Ok(())
    }
    else
    {
        Err("fault_syscall_buffer: the destination does not hold what the reply requires")
    }
}

/// The instruction pointer `regs`, a register file, holds.
fn frame_ip(regs: &[u8]) -> Result<u64, &'static str>
{
    crate::spawn::reg_word(regs, crate::arch::IP_OFFSET)
}

/// Check that `msg` is the kernel's fault message for the copy of `spec` at
/// `fault_va`, raised from the instruction the fault-blocked child's frame
/// `regs` names, and for `MemoryWriteSecond` that the frame is the
/// continuation [`check_continued`] reads.
fn check_fault(msg: &IpcMessage, spec: &Spec, fault_va: u64, regs: &[u8]) -> TestResult
{
    if msg.label != FAULT_LABEL || msg.badge != FAULT_BADGE
    {
        return Err("fault_syscall_buffer: the message is not the child's fault");
    }
    if msg.word(0) != FAULT_KIND_VM || msg.word(1) != fault_va
    {
        return Err(
            "fault_syscall_buffer: the fault does not name the buffer's first unmapped \
                    byte",
        );
    }
    let access = if matches!(
        spec.call,
        Call::WriteRegs | Call::WriteMem | Call::MemoryWrite | Call::MemoryWriteSecond
    )
    {
        FAULT_ACCESS_READ
    }
    else
    {
        FAULT_ACCESS_WRITE
    };
    if msg.word(2) & (FAULT_ACCESS_READ | FAULT_ACCESS_WRITE) != access
    {
        return Err("fault_syscall_buffer: the fault's access is not the copy's direction");
    }
    let present = spec.premap.is_some_and(|flags| flags & MAP_WRITABLE == 0);
    let want_present = present && crate::arch::FAULT_REPORTS_PRESENT;
    if (msg.word(2) & FAULT_ACCESS_PRESENT != 0) != want_present
    {
        return Err("fault_syscall_buffer: the fault's present bit is wrong for the page");
    }
    if msg.word(3) != frame_ip(regs)?
    {
        return Err("fault_syscall_buffer: the fault's instruction pointer is not the frame's");
    }
    if spec.call == Call::MemoryWriteSecond
    {
        check_continued(regs)?;
    }
    Ok(())
}

/// Answer the fault of `spec` at `fault_va` as the case says. `regs` is the
/// fault-blocked child's register file, which a redirect edits and writes
/// back, and which a resumed register write finds in its buffer.
fn answer_fault(
    ctx: &TestContext,
    case: &mut Case,
    spec: &Spec,
    fault_va: u64,
    caller: u64,
    regs: &mut [u8; FRAME_BYTES],
) -> TestResult
{
    let label = match spec.answer
    {
        Answer::Resume =>
        {
            case.map(1, fault_va & !(PAGE_SIZE - 1), MAP_WRITABLE)?;
            if matches!(
                spec.call,
                Call::WriteMem | Call::MemoryWrite | Call::MemoryWriteSecond
            )
            {
                // The two-page write's faulting page is its second, its last.
                let len = spec.len.min(PAGE_BYTES);
                // SAFETY: the page at `fault_va` is mapped writable just above
                // and holds no Rust object, and `len` bytes from `fault_va`
                // lie in it; the child is fault-blocked until the reply, so
                // nothing else reads it during the write.
                unsafe { core::ptr::write_bytes(fault_va as *mut u8, MEM_PATTERN, len) };
            }
            if spec.call == Call::WriteRegs
            {
                // SAFETY: the page at `fault_va` is mapped writable just above
                // and holds no Rust object; this slice is the only reference
                // to it and ends with the statement, before the child's
                // re-executed call reads the page.
                let page =
                    unsafe { core::slice::from_raw_parts_mut(fault_va as *mut u8, FRAME_BYTES) };
                page.copy_from_slice(regs);
            }
            FAULT_REPLY_RESUME
        }
        Answer::Decline => FAULT_REPLY_KILL,
        Answer::RedirectDecline | Answer::RedirectResume =>
        {
            crate::spawn::redirect_to_entry(regs, landing as *const () as u64)?;
            // SAFETY: the frame resumes the fault-blocked child, bound to
            // ktest's address space, at `landing` on its own stack
            // (`redirect_to_entry`), code the child may run there.
            unsafe { syscall::thread_write_regs(caller, regs) }
                .map_err(|_| "fault_syscall_buffer: redirect the child failed")?;
            if spec.answer == Answer::RedirectDecline
            {
                FAULT_REPLY_KILL
            }
            else
            {
                FAULT_REPLY_RESUME
            }
        }
    };
    // SAFETY: ctx.ipc_buf is the calling thread's IPC buffer.
    unsafe { ipc::ipc_reply(&IpcMessage::new(label), ctx.ipc_buf) }
        .map_err(|_| "fault_syscall_buffer: ipc_reply failed")
}

/// Create the case's helper, the thread `call` reaches, in `case`: never
/// started for a register write, which reaches a thread in that state, and
/// started and suspended for the other calls. Returns its thread cap.
fn case_helper(ctx: &TestContext, case: &mut Case, call: Call) -> Result<u64, &'static str>
{
    let helper = case.helper.insert(
        crate::spawn::new_child(ctx).map_err(|_| "fault_syscall_buffer: new_child failed")?,
    );
    if call != Call::WriteRegs
    {
        start_helper(ctx, helper)?;
        let suspender = case.suspender.insert(Suspender::new(ctx, helper.th)?);
        suspender.suspend(helper.th)?;
    }
    Ok(helper.th)
}

/// Start `helper`, a thread of ktest's address space, which parks on a
/// notification nothing signals, for a case to suspend.
fn start_helper(ctx: &TestContext, helper: &crate::spawn::SpawnedChild) -> TestResult
{
    let park = cap_create_notification(ctx.memory_base)
        .map_err(|_| "fault_syscall_buffer: cap_create_notification (park) failed")?;
    let c_park = cap_copy(park, helper.cs, RIGHTS_ALL);
    cap_delete(park).ok();
    let c_park = c_park.map_err(|_| "fault_syscall_buffer: cap_copy(park) failed")?;
    // SAFETY: `HELPER_STACK` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(HELPER_STACK)) };
    // SAFETY: the stack is `HELPER_STACK`, this test's own `ChildStack`, on
    // which no other live thread runs (`ChildStack`'s rule).
    unsafe { crate::spawn::configure_and_start(helper, helper_entry, stack_top, c_park) }
        .map_err(|_| "fault_syscall_buffer: start the helper failed")
}

/// The helper: park on `park` until the case deletes the thread.
extern "C" fn helper_entry(park: u64) -> !
{
    loop
    {
        notification_wait(park).ok();
    }
}

/// The child: make the call its case names and report whether it returned
/// what the case expects.
extern "C" fn caller_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the `CALLER_ARGS` entry `run_case` published.
    let a: CallerArgs = unsafe { crate::spawn::child_args(arg) };
    // A redirected call never returns here; if it does, the redirect failed.
    let returned_ok = match a.call
    {
        Call::Getrandom =>
        {
            // SAFETY: the span lies on the case's scratch pages, which no
            // Rust object occupies; the kernel writes it once the bound
            // handler backs it, or refuses.
            let r = unsafe { syscall::getrandom_raw(a.buf as *mut u8, a.len) };
            if a.succeed
            {
                r == Ok(a.len as u64) && landed(a.buf, a.len)
            }
            else
            {
                r == Err(SyscallError::InvalidAddress as i64)
            }
        }
        Call::ReadRegs =>
        {
            // SAFETY: as for `Getrandom`.
            let r = unsafe { syscall::thread_read_regs_raw(a.helper, 0, a.buf as *mut u8, a.len) };
            if a.succeed
            {
                r.is_ok_and(|read| {
                    read.copied == FRAME_BYTES as u64 && read.held == syscall_abi::THREAD_REGS_FAULT
                })
            }
            else
            {
                r == Err(SyscallError::InvalidAddress as i64)
            }
        }
        Call::WriteRegs =>
        {
            // SAFETY: the span is a scratch page no Rust object occupies,
            // which the handler fills with this thread's own frame before
            // resuming; the helper it is written to is never started.
            let r = unsafe { syscall::thread_write_regs_raw(a.helper, a.buf as *const u8, a.len) };
            if a.succeed
            {
                r.is_ok()
            }
            else
            {
                r == Err(SyscallError::InvalidAddress as i64)
            }
        }
        Call::ReadMem =>
        {
            // SAFETY: as for `Getrandom`; the helper's thread runs in ktest's
            // own address space, where MEM_SOURCE lies.
            let r = unsafe {
                syscall::thread_read_mem_raw(
                    a.helper,
                    core::ptr::addr_of!(MEM_SOURCE) as u64,
                    a.buf as *mut u8,
                    a.len,
                )
            };
            if a.succeed
            {
                r == Ok(a.len as u64) && landed(a.buf, a.len)
            }
            else
            {
                r == Err(SyscallError::InvalidAddress as i64)
            }
        }
        Call::WriteMem =>
        {
            let target = core::ptr::addr_of_mut!(MEM_TARGET).cast::<u8>();
            // SAFETY: the buffer is a scratch page the handler backs; the
            // write lands in MEM_TARGET, a data static of ktest's own address
            // space (the helper's), which holds no code, to which no reference
            // is live, and for which any byte value is valid. Only this thread
            // accesses it, after the call returns: the harness runs one case's
            // child at a time.
            let r = unsafe {
                syscall::thread_write_mem_raw(a.helper, target as u64, a.buf as *const u8, a.len, 0)
            };
            if a.succeed
            {
                r.is_ok()
                    && (0..a.len).all(|i| {
                        // SAFETY: i < MEM_TARGET's length, so the byte lies inside it.
                        let byte = unsafe { target.add(i) };
                        // SAFETY: MEM_TARGET is read through a raw pointer, at a
                        // byte inside it.
                        unsafe { byte.read_volatile() == MEM_PATTERN }
                    })
            }
            else
            {
                r == Err(SyscallError::InvalidAddress as i64)
            }
        }
        Call::MemoryWrite =>
        {
            // SAFETY: the destination is a pool frame mapped nowhere; the
            // source is a scratch page the handler backs, or declines.
            let r = unsafe { syscall::memory_write(a.memory, 0, 1, a.buf) };
            if a.succeed
            {
                r == Ok(())
            }
            else
            {
                r == Err(SyscallError::InvalidAddress as i64)
            }
        }
        Call::MemoryWriteSecond =>
        {
            // SAFETY: the destination is a piece mapped nowhere; the source
            // is the case's two scratch pages, the first mapped, the second
            // backed by the handler.
            let r = unsafe { syscall::memory_write(a.memory, 0, 2, a.buf) };
            a.succeed && r == Ok(())
        }
    };
    let ok = returned_ok && !a.redirected;
    notification_send(a.done, if ok { BIT_OK } else { BIT_BAD }).ok();
    thread_exit()
}

/// Where a redirect sends the child: report success and exit. Reached only
/// through the instruction pointer the harness wrote.
extern "C" fn landing(_: u64) -> !
{
    notification_send(LANDING_DONE.load(Ordering::Acquire), BIT_OK).ok();
    thread_exit()
}

/// Whether the `len` bytes at `va` hold something other than the zeroes the
/// case wrote when it mapped the page (all zero has probability 2^-256 for 32
/// random bytes).
fn landed(va: u64, len: usize) -> bool
{
    (0..len).any(|i| {
        // SAFETY: i < len, so the byte lies inside the span.
        let byte = unsafe { (va as *const u8).add(i) };
        // SAFETY: the span is mapped (the call that wrote it returned), and
        // the read is volatile through a raw pointer.
        unsafe { byte.read_volatile() != 0 }
    })
}
