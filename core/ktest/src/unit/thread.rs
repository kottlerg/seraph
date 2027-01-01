// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/unit/thread.rs

//! Tier 1 tests for thread management syscalls.
//!
//! Covers: `SYS_THREAD_WRITE_REGS` on a thread that has not started
//! (`thread_configure`), `SYS_THREAD_START`, `SYS_THREAD_YIELD`,
//! `SYS_THREAD_EXIT`, `SYS_THREAD_READ_REGS`, `SYS_THREAD_SET_PRIORITY`,
//! `SYS_THREAD_SET_AFFINITY`, `SYS_THREAD_SLEEP`, `SYS_CAP_BIND_DEATH`, the priority arguments of
//! `SYS_CAP_CREATE_THREAD`, and `SYS_CAP_DERIVE` over part of a priority band.
//!
//! `SYS_THREAD_EXIT` is exercised implicitly — every child thread entry
//! function calls `thread_exit()`. A register write to a thread in a fault
//! delivery is `integration::fault_resume_modifies_pc`'s.

use core::sync::atomic::{AtomicU32, Ordering};

use syscall::{
    RIGHTS_ALL, cap_bind_death, cap_copy, cap_create_cspace, cap_create_notification,
    cap_create_thread, cap_delete, cap_derive, cap_derive_range, notification_send,
    notification_wait, notification_wait_timeout, system_info, thread_configure, thread_exit,
    thread_read_regs, thread_set_affinity, thread_set_priority, thread_sleep, thread_start,
};
use syscall_abi::{MAX_THREAD_MEM_COPY, SyscallError, SystemInfoType, THREAD_REGS_SYSCALL};

use crate::arch::{IP_OFFSET, TRAP_FRAME_BYTES};
use crate::{ChildStack, TestContext, TestResult};

// Notification NOTIFY / WAIT rights. Tests that pin a child in notification_wait give
// the child NOTIFY on the readiness cap and WAIT on a *separate* blocking
// cap, so the child cannot self-deliver its own readiness send before the
// parent has registered as the waiter.
const RIGHTS_NOTIFY: u64 = syscall_abi::RIGHTS_NTF_NOTIFY;
const RIGHTS_WAIT: u64 = syscall_abi::RIGHTS_NTF_WAIT;

/// Register-image buffer size; holds the general registers
/// (`crate::arch::TRAP_FRAME_BYTES`) on every architecture, as the guard
/// below checks.
const BUF_SIZE: usize = 512;
const _: () = assert!(BUF_SIZE as u64 >= TRAP_FRAME_BYTES);

// Child stacks for started children, to avoid aliasing. A stack is reused
// only after its previous child has exited on the passing path:
// `load_balancer_redistributes_skewed` and `load_balancer_skips_pinned` share
// STACK_BALANCE_SPINNERS (each spinner exits).
static mut STACK_CONFIGURE: ChildStack = ChildStack::ZERO;
static mut STACK_READ_REGS: ChildStack = ChildStack::ZERO;
static mut STACK_REWRITE: ChildStack = ChildStack::ZERO;
static mut STACK_CONFIGURE_ERR: ChildStack = ChildStack::ZERO;
static mut STACK_CONFIGURE_NON_USER: ChildStack = ChildStack::ZERO;
static mut STACK_RANGE_ROLLBACK: ChildStack = ChildStack::ZERO;
static mut STACK_SET_PRIORITY: ChildStack = ChildStack::ZERO;
static mut STACK_SET_PRIORITY_QUEUED: ChildStack = ChildStack::ZERO;
static mut STACK_AFFINITY_CPU1: ChildStack = ChildStack::ZERO;
static mut STACK_AFFINITY_RESPECTED: ChildStack = ChildStack::ZERO;
static mut STACK_DEFAULT_AFFINITY: ChildStack = ChildStack::ZERO;
static mut STACK_AFFINITY_MIGRATE_READY: ChildStack = ChildStack::ZERO;
static mut STACK_AFFINITY_MIGRATE_RUNNING: ChildStack = ChildStack::ZERO;
static mut STACK_BALANCE_SPINNERS: [ChildStack; BALANCE_MAX_SPINNERS] = [
    ChildStack::ZERO,
    ChildStack::ZERO,
    ChildStack::ZERO,
    ChildStack::ZERO,
    ChildStack::ZERO,
    ChildStack::ZERO,
    ChildStack::ZERO,
    ChildStack::ZERO,
];

/// Latest CPU index observed by the spinner used in
/// `affinity_migrate_running`. The spinner stores its current CPU id on
/// every iteration; the parent reads this to detect migration.
static MIGRATE_OBSERVED_CPU: AtomicU32 = AtomicU32::new(u32::MAX);

/// Bound, in 1 ms polls, on each of `affinity_migrate_running`'s waits for
/// the spinner's CPU. Applied through [`crate::scaled_bound`], which
/// stretches it past [`crate::UNSCALED_CPUS`] CPUs, where the spinner's
/// vCPU waits for a host core before it runs or migrates.
const MIGRATE_POLLS: u64 = 2_000;

/// Bound, in milliseconds, on `affinity_migrate_ready_queued`'s wait for the
/// migrated child's report. Applied through [`crate::scaled_bound`], which
/// stretches it past [`crate::UNSCALED_CPUS`] CPUs, where CPU 1 waits for a
/// host core before it runs the child.
const READY_MIGRATE_REPORT_MS: u64 = 5_000;

/// Tells the migration spinner to exit cleanly once the parent has
/// observed the migration.
static MIGRATE_SHOULD_EXIT: AtomicU32 = AtomicU32::new(0);

/// Capacity of the load-balancer spinner arrays.
const BALANCE_MAX_SPINNERS: usize = 8;

/// Bound, in 4 ms sleeps, on `load_balancer_redistributes_skewed`'s wait for
/// the balancer to move a spinner off CPU 0. Applied through
/// [`crate::scaled_bound`], which stretches it past [`crate::UNSCALED_CPUS`]
/// CPUs, where CPU 0's tick, which makes the idle push, and the idle CPU that
/// is to run the pushed spinner each wait for a host core.
const BALANCE_CONVERGE_POLLS: u64 = 250;

/// Per-spinner observed CPU index. Indexed by spinner id (0..N). Used by
/// the load-balancer tests. `u32::MAX` indicates "spinner has not run yet".
static BALANCE_OBSERVED_CPU: [AtomicU32; BALANCE_MAX_SPINNERS] = [
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
    AtomicU32::new(u32::MAX),
];

/// Set when the parent wants the balancer spinners to exit.
static BALANCE_SHOULD_EXIT: AtomicU32 = AtomicU32::new(0);

/// [`blocker_entry`]'s two notification caps, handed to it by address: each
/// handle fills a whole `u64`, so the pair does not fit the one argument word.
#[derive(Clone, Copy)]
struct BlockerArgs
{
    /// NOTIFY copy of the readiness notification.
    ready: u64,
    /// WAIT copy of the blocking notification.
    block: u64,
}

/// One [`BlockerArgs`] entry per test that starts a [`blocker_entry`] child,
/// so no entry is rewritten while an earlier test's child may still read it.
static BLOCKER_ARGS: crate::spawn::ArgBlock<BlockerArgs, 3> =
    crate::spawn::ArgBlock::new(BlockerArgs { ready: 0, block: 0 });

/// [`BLOCKER_ARGS`] entry of [`read_regs_windows`].
const BLOCKER_READ_REGS: usize = 0;
/// [`BLOCKER_ARGS`] entry of [`configure_running_thread_err`].
const BLOCKER_CONFIGURE_ERR: usize = 1;
/// [`BLOCKER_ARGS`] entry of [`set_priority_parked_and_exited`].
const BLOCKER_SET_PRIORITY: usize = 2;

/// The harness thread's own priority, the kernel's `INIT_PRIORITY`, which a test
/// that lowers it restores.
const HARNESS_PRIORITY: u8 = syscall_abi::PRIORITY_MAX;

/// Set by [`mark_ran_entry`].
static SET_PRIORITY_RAN: AtomicU32 = AtomicU32::new(0);

/// [`full_cspace_entry`]'s caps, handed to it by address.
#[derive(Clone, Copy)]
struct RangeRollbackArgs
{
    /// The child's copy of the root `SchedControl` cap.
    sched: u64,
    /// NOTIFY copy of the report notification.
    done: u64,
}

static RANGE_ROLLBACK_ARGS: crate::spawn::ArgBlock<RangeRollbackArgs, 1> =
    crate::spawn::ArgBlock::new(RangeRollbackArgs { sched: 0, done: 0 });

/// [`balance_spinner_entry`]'s arguments, handed to it by address.
#[derive(Clone, Copy)]
struct BalanceArgs
{
    /// The spinner's index into [`BALANCE_OBSERVED_CPU`].
    idx: usize,
    /// NOTIFY copy of the spinner's exit notification.
    sig: u64,
}

static BALANCE_ARGS: crate::spawn::ArgBlock<BalanceArgs, BALANCE_MAX_SPINNERS> =
    crate::spawn::ArgBlock::new(BalanceArgs { idx: 0, sig: 0 });

// ── thread_configure / SYS_THREAD_START ──────────────────────────────────────

/// `thread_configure` sets entry, stack, and arg; `thread_start` makes it runnable.
///
/// The child signals 0xBEEF back to confirm it executed.
pub fn configure_start(ctx: &TestContext) -> TestResult
{
    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification for configure_start failed")?;
    let mut child = crate::spawn::new_child(ctx)
        .map_err(|_| "thread::configure_start: spawn::new_child failed")?;
    let child_sig = cap_copy(sig, child.cs, RIGHTS_NOTIFY)
        .map_err(|_| "cap_copy for configure_start failed")?;

    // SAFETY: `STACK_CONFIGURE` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(STACK_CONFIGURE)) };
    // SAFETY: the stack is `STACK_CONFIGURE`, this test's own `ChildStack`,
    // on which no other live thread runs (`ChildStack`'s rule).
    unsafe { crate::spawn::configure_and_start(&child, sender_entry, stack_top, child_sig) }
        .map_err(|_| "thread::configure_start: configure_and_start failed")?;

    let bits = notification_wait(sig).map_err(|_| "notification_wait after thread_start failed")?;
    if bits != 0xBEEF
    {
        return Err("thread did not send expected bits (expected 0xBEEF)");
    }

    child
        .delete_thread()
        .map_err(|_| "cap_delete th after configure_start failed")?;
    cap_delete(sig).map_err(|_| "cap_delete sig after configure_start failed")?;
    child
        .delete_cspace()
        .map_err(|_| "cap_delete cs after configure_start failed")?;
    Ok(())
}

// ── SYS_THREAD_YIELD ─────────────────────────────────────────────────────────

/// `thread_yield` voluntarily cedes the CPU. Must return without error.
pub fn r#yield(_ctx: &TestContext) -> TestResult
{
    syscall::thread_yield().map_err(|_| "thread_yield failed")?;
    Ok(())
}

// ── SYS_THREAD_READ_REGS ─────────────────────────────────────────────────────

/// Bound, in 1 ms polls, on `read_regs_windows`'s wait for its child to
/// block. Applied through [`crate::scaled_polls`].
const READ_REGS_POLLS: u32 = 2_000;

/// `thread_read_regs` copies the window of the register image its offset and
/// length name, and reports the image's size and the state the thread is in.
///
/// A thread that has not started is refused (`InvalidState`), as are a length
/// of 0 and one above `MAX_THREAD_MEM_COPY` (`InvalidArgument`). The child
/// then blocks in `notification_wait`, so its image does not change.
pub fn read_regs_windows(ctx: &TestContext) -> TestResult
{
    let ready = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification (ready) for read_regs_windows failed")?;
    let block = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification (block) for read_regs_windows failed")?;
    let mut child = crate::spawn::new_child(ctx)
        .map_err(|_| "thread::read_regs_windows: spawn::new_child failed")?;
    let result = read_regs_windows_body(&child, ready, block);
    child.delete_thread().ok();
    cap_delete(ready).ok();
    cap_delete(block).ok();
    child.delete_cspace().ok();
    result
}

fn read_regs_windows_body(child: &crate::spawn::SpawnedChild, ready: u64, block: u64)
-> TestResult
{
    let mut general = [0u8; BUF_SIZE];
    if thread_read_regs(child.th, 0, &mut general) != Err(SyscallError::InvalidState as i64)
    {
        return Err("thread_read_regs of a thread that has not started was not refused");
    }

    let args = BlockerArgs {
        ready: cap_copy(ready, child.cs, RIGHTS_NOTIFY)
            .map_err(|_| "cap_copy (ready) for read_regs_windows failed")?,
        block: cap_copy(block, child.cs, RIGHTS_WAIT)
            .map_err(|_| "cap_copy (block) for read_regs_windows failed")?,
    };
    // SAFETY: `STACK_READ_REGS` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(STACK_READ_REGS)) };
    // SAFETY: the entry is this test's own, and no child reads it: any child
    // an earlier run of this test started on it was deleted before it returned.
    let arg = unsafe { BLOCKER_ARGS.publish(BLOCKER_READ_REGS, args) };
    // SAFETY: the stack is `STACK_READ_REGS`, this test's own `ChildStack`,
    // on which no other live thread runs (`ChildStack`'s rule).
    unsafe { crate::spawn::configure_and_start(child, blocker_entry, stack_top, arg) }
        .map_err(|_| "thread::read_regs_windows: configure_and_start failed")?;
    notification_wait(ready).map_err(|_| "notification_wait (readiness) failed")?;

    // The child is refused (`InvalidState`) until it has blocked.
    let mut polls = crate::scaled_polls(READ_REGS_POLLS);
    let whole = loop
    {
        match thread_read_regs(child.th, 0, &mut general)
        {
            Ok(read) => break read,
            Err(e) if e == SyscallError::InvalidState as i64 && polls > 0 =>
            {
                polls = polls.saturating_sub(1);
                thread_sleep(1).ok();
            }
            Err(_) => return Err("thread_read_regs of the blocked child failed"),
        }
    };
    if whole.copied != BUF_SIZE as u64 || whole.held != THREAD_REGS_SYSCALL
    {
        return Err("thread_read_regs did not copy the window of a thread in a syscall");
    }
    if whole.size <= TRAP_FRAME_BYTES
    {
        return Err("the register image does not continue with the extended state");
    }
    if crate::spawn::reg_word(&general, IP_OFFSET)? == 0
    {
        return Err("the blocked child's instruction pointer is zero");
    }

    // Each case: an offset, and the bytes a 64-byte buffer gets from there.
    let size = whole.size;
    let last_word = size.saturating_sub(8);
    for (offset, copied) in [(8, 64), (last_word, 8), (size, 0), (u64::MAX, 0)]
    {
        let mut window = [0u8; 64];
        let read = thread_read_regs(child.th, offset, &mut window)
            .map_err(|_| "thread_read_regs of a window failed")?;
        if (read.copied, read.size, read.held) != (copied, size, THREAD_REGS_SYSCALL)
        {
            return Err("thread_read_regs of a window reported the wrong count, size or state");
        }
        if offset == 8 && general.get(8..72) != Some(&window[..])
        {
            return Err("a window's bytes are not those of the image at its offset");
        }
    }

    let refused = Err(SyscallError::InvalidArgument as i64);
    if thread_read_regs(child.th, 0, &mut []) != refused
    {
        return Err("thread_read_regs of no bytes was not refused");
    }
    // SAFETY: the kernel refuses the length before it reaches the buffer (the
    // test's premise); were it to accept it, the call would write over
    // `LONG_READ`, which no other code uses.
    let long = unsafe {
        syscall::thread_read_regs_raw(
            child.th,
            0,
            core::ptr::addr_of_mut!(LONG_READ).cast(),
            LONG_READ_LEN,
        )
    };
    if long != refused
    {
        return Err("thread_read_regs above MAX_THREAD_MEM_COPY was not refused");
    }
    Ok(())
}

/// One byte more than a register read may ask for, and a buffer that long.
const LONG_READ_LEN: usize = MAX_THREAD_MEM_COPY + 1;
static mut LONG_READ: [u8; LONG_READ_LEN] = [0; LONG_READ_LEN];

// ── SYS_THREAD_START (self) ──────────────────────────────────────────────────

/// A thread starting itself through its own Thread cap gets `InvalidArgument`:
/// it is running, and only a `Created` thread starts.
pub fn start_self_invalid_argument(ctx: &TestContext) -> TestResult
{
    if thread_start(ctx.thread_cap) != Err(SyscallError::InvalidArgument as i64)
    {
        return Err("thread_start on the caller's own Thread cap did not return InvalidArgument");
    }
    Ok(())
}

// ── SYS_THREAD_WRITE_REGS (not started) ──────────────────────────────────────

/// Bound, in milliseconds, on `rewrite_before_start`'s wait for the started
/// child's report. Applied through [`crate::scaled_bound`].
const REWRITE_REPORT_MS: u64 = 5_000;

/// Bits [`first_written_entry`] and [`last_written_entry`] send.
const FIRST_WRITTEN_BITS: u64 = 0x5EED;
const LAST_WRITTEN_BITS: u64 = 0xD1CE;

/// A start is refused until the thread's registers were written, and the thread
/// starts with the last file written.
pub fn rewrite_before_start(ctx: &TestContext) -> TestResult
{
    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification for rewrite_before_start failed")?;
    let mut child = crate::spawn::new_child(ctx)
        .map_err(|_| "thread::rewrite_before_start: spawn::new_child failed")?;
    let result = rewrite_before_start_body(&child, sig);
    child.delete_thread().ok();
    cap_delete(sig).ok();
    child.delete_cspace().ok();
    result
}

fn rewrite_before_start_body(child: &crate::spawn::SpawnedChild, sig: u64) -> TestResult
{
    if thread_start(child.th) != Err(SyscallError::InvalidArgument as i64)
    {
        return Err("start of a thread whose registers were never written was not refused");
    }
    let child_sig = cap_copy(sig, child.cs, RIGHTS_NOTIFY)
        .map_err(|_| "cap_copy for rewrite_before_start failed")?;
    // SAFETY: `STACK_REWRITE` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(STACK_REWRITE)) };
    for (entry, arg) in [
        (first_written_entry as *const () as u64, 0),
        (last_written_entry as *const () as u64, child_sig),
    ]
    {
        // SAFETY: both entries are `extern "C" fn(u64) -> !`, and the stack is
        // `STACK_REWRITE`, this test's own `ChildStack`, on which no other live
        // thread runs (`ChildStack`'s rule).
        unsafe { thread_configure(child.th, entry, stack_top, arg) }
            .map_err(|_| "thread_configure for rewrite_before_start failed")?;
    }
    thread_start(child.th).map_err(|_| "thread_start for rewrite_before_start failed")?;
    let bits = notification_wait_timeout(sig, crate::scaled_bound(REWRITE_REPORT_MS))
        .map_err(|_| "notification_wait for rewrite_before_start failed")?;
    if bits != LAST_WRITTEN_BITS
    {
        return Err("the child did not start with the last registers written");
    }
    Ok(())
}

/// The entry [`rewrite_before_start`] writes first, and overwrites.
extern "C" fn first_written_entry(sig_slot: u64) -> !
{
    notification_send(sig_slot, FIRST_WRITTEN_BITS).ok();
    thread_exit()
}

/// The entry [`rewrite_before_start`] writes last.
extern "C" fn last_written_entry(sig_slot: u64) -> !
{
    notification_send(sig_slot, LAST_WRITTEN_BITS).ok();
    thread_exit()
}

// ── SYS_CAP_DERIVE over part of a priority band ──────────────────────────────

/// Priority levels of ktest's root `SchedControl` band, `[1, PRIORITY_MAX]`.
const BAND_LEVELS: u64 = syscall_abi::PRIORITY_MAX as u64;
/// Offset at which the band tests divide it: the lower part is `[1, 20]` and
/// the upper `[21, PRIORITY_MAX]`.
const BAND_CUT: u64 = 20;

/// The two parts of ktest's band, each a child of its root cap.
fn band_parts(ctx: &TestContext) -> Result<(u64, u64), &'static str>
{
    let lower = cap_derive_range(ctx.sched_control_cap, RIGHTS_ALL, 0, BAND_CUT)
        .map_err(|_| "cap_derive_range of the lower band failed")?;
    if let Ok(upper) = cap_derive_range(
        ctx.sched_control_cap,
        RIGHTS_ALL,
        BAND_CUT,
        BAND_LEVELS - BAND_CUT,
    )
    {
        return Ok((lower, upper));
    }
    cap_delete(lower).ok();
    Err("cap_derive_range of the upper band failed")
}

/// Whether a thread is created at `priority` under `sched`; it is deleted at
/// once.
fn creates_at(ctx: &TestContext, cs: u64, sched: u64, priority: u8) -> bool
{
    cap_create_thread(ctx.memory_base, ctx.aspace_cap, cs, sched, priority, 0)
        .and_then(cap_delete)
        .is_ok()
}

/// A child over part of a priority band authorises the levels of its part and
/// no other, a part of a part included, and its source keeps the whole band.
pub fn derive_band_enforced(ctx: &TestContext) -> TestResult
{
    let cs = cap_create_cspace(ctx.memory_base, 4)
        .map_err(|_| "thread::derive_band_enforced: cap_create_cspace failed")?;
    let (lower, upper) = band_parts(ctx)?;
    // Offsets count from the source's own start: [23, 24].
    let inner = cap_derive_range(upper, RIGHTS_ALL, 2, 2)
        .map_err(|_| "thread::derive_band_enforced: a part of a part failed")?;

    let max = syscall_abi::PRIORITY_MAX;
    let cases = [
        (lower, 1, true),
        (lower, 20, true),
        (lower, 21, false),
        (upper, 20, false),
        (upper, 21, true),
        (upper, max, true),
        (inner, 22, false),
        (inner, 23, true),
        (inner, 24, true),
        (inner, 25, false),
        (ctx.sched_control_cap, 1, true),
        (ctx.sched_control_cap, max, true),
    ];
    let wrong = cases
        .iter()
        .any(|&(sched, level, admitted)| creates_at(ctx, cs, sched, level) != admitted);

    let refused = Err(SyscallError::InvalidArgument as i64);
    let widened = [
        (8, 3),
        (10, 1),
        (u64::MAX, 1),
        (1, u64::MAX),
        (1 << 32, 1),
        (0, 1 << 32),
    ]
    .iter()
    .any(|&(offset, length)| cap_derive_range(upper, RIGHTS_ALL, offset, length) != refused);

    for cap in [inner, lower, upper, cs]
    {
        cap_delete(cap).map_err(|_| "thread::derive_band_enforced: cap_delete failed")?;
    }
    if wrong
    {
        return Err("a part of a priority band did not authorise exactly its own levels");
    }
    if widened
    {
        return Err("a range outside its source's band was not refused");
    }
    Ok(())
}

/// Deriving part of a band from a cap whose slot has been reused (non-zero
/// handle generation) links the child beneath it: revoking the source removes
/// the child and leaves the source.
pub fn derive_band_after_slot_reuse(ctx: &TestContext) -> TestResult
{
    let used = || {
        syscall::cap_info(ctx.cspace_cap, syscall_abi::CAP_INFO_CSPACE_USED)
            .map_err(|_| "thread::derive_band_after_slot_reuse: cap_info(used) failed")
    };
    let used_before = used()?;

    // Occupy a slot, free it (generation bump), and take it again: the
    // slot freed last is handed out next, so the second derive lands on the same index with
    // a fresh generation.
    let first = cap_derive(ctx.sched_control_cap, RIGHTS_ALL)
        .map_err(|_| "thread::derive_band_after_slot_reuse: first cap_derive failed")?;
    cap_delete(first)
        .map_err(|_| "thread::derive_band_after_slot_reuse: cap_delete(first) failed")?;
    let reused = cap_derive(ctx.sched_control_cap, RIGHTS_ALL)
        .map_err(|_| "thread::derive_band_after_slot_reuse: second cap_derive failed")?;
    if syscall_abi::cap_handle_index(reused) != syscall_abi::cap_handle_index(first)
        || syscall_abi::cap_handle_gen(reused) == 0
    {
        cap_delete(reused).ok();
        return Err("thread::derive_band_after_slot_reuse: slot not reused with a new generation");
    }

    let part = cap_derive_range(reused, RIGHTS_ALL, BAND_CUT, 1)
        .map_err(|_| "thread::derive_band_after_slot_reuse: cap_derive_range failed")?;
    syscall::cap_revoke_all(reused)
        .map_err(|_| "thread::derive_band_after_slot_reuse: cap_revoke failed")?;
    if syscall::cap_info(part, syscall_abi::CAP_INFO_TAG_RIGHTS).is_ok()
    {
        return Err("thread::derive_band_after_slot_reuse: the revoke did not reach the child");
    }
    cap_delete(reused)
        .map_err(|_| "thread::derive_band_after_slot_reuse: the source did not survive")?;
    if used()? != used_before
    {
        return Err("thread::derive_band_after_slot_reuse: USED did not return to baseline");
    }
    Ok(())
}

/// Deriving part of a band into a full `CSpace` returns `OutOfMemory` and
/// frees the object it made: the source survives, and the memory the test drew
/// is back at the end.
///
/// A child thread bound to a small `CSpace` derives a part from its
/// `SchedControl` copy and deletes it, which leaves the part's object a free
/// chunk in the `CSpace`'s body arena. It then derives the whole, which makes
/// no object, until the slot-page pool is exhausted, fails to derive a part for
/// want of a slot alone, frees one slot, and derives the part into it: the
/// failed derive gave its chunk back.
pub fn derive_band_full_cspace(ctx: &TestContext) -> TestResult
{
    let baseline = syscall::cap_info(ctx.memory_base, syscall_abi::CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "thread::derive_band_full_cspace: cap_info(baseline) failed")?;
    let done = cap_create_notification(ctx.memory_base)
        .map_err(|_| "thread::derive_band_full_cspace: create done failed")?;
    let mut child = crate::spawn::new_child(ctx)
        .map_err(|_| "thread::derive_band_full_cspace: new_child failed")?;
    let child_sched = cap_copy(ctx.sched_control_cap, child.cs, RIGHTS_ALL)
        .map_err(|_| "thread::derive_band_full_cspace: cap_copy sched failed")?;
    let child_done = cap_copy(done, child.cs, RIGHTS_NOTIFY)
        .map_err(|_| "thread::derive_band_full_cspace: cap_copy done failed")?;
    let args = RangeRollbackArgs {
        sched: child_sched,
        done: child_done,
    };
    // SAFETY: the block is this test's own, and no child reads its entry: any
    // child an earlier run of this test started was deleted before it returned.
    let arg = unsafe { RANGE_ROLLBACK_ARGS.publish(0, args) };
    // SAFETY: `STACK_RANGE_ROLLBACK` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(STACK_RANGE_ROLLBACK)) };
    // SAFETY: the stack is `STACK_RANGE_ROLLBACK`, this test's own `ChildStack`,
    // on which no other live thread runs (`ChildStack`'s rule).
    unsafe { crate::spawn::configure_and_start(&child, full_cspace_entry, stack_top, arg) }
        .map_err(|_| "thread::derive_band_full_cspace: configure_and_start failed")?;

    let bits =
        notification_wait(done).map_err(|_| "thread::derive_band_full_cspace: wait failed")?;
    child
        .delete_thread()
        .map_err(|_| "thread::derive_band_full_cspace: cap_delete(thread) failed")?;
    child
        .delete_cspace()
        .map_err(|_| "thread::derive_band_full_cspace: cap_delete(cspace) failed")?;
    cap_delete(done).ok();
    if bits != 0x1
    {
        crate::log_u64("thread::derive_band_full_cspace: child bits: ", bits);
        return Err("thread::derive_band_full_cspace: a step of the child failed (see its bits)");
    }
    let after = syscall::cap_info(ctx.memory_base, syscall_abi::CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "thread::derive_band_full_cspace: cap_info(after) failed")?;
    if after != baseline
    {
        return Err("thread::derive_band_full_cspace: memory did not return to baseline");
    }
    Ok(())
}

/// Child for [`derive_band_full_cspace`]; reports `0x1` on success, else a
/// bit naming the first failed step.
extern "C" fn full_cspace_entry(arg: u64) -> !
{
    const OUT_OF_MEMORY: i64 = SyscallError::OutOfMemory as i64;
    // SAFETY: `arg` is the `RANGE_ROLLBACK_ARGS` entry the parent published
    // before starting this child, unchanged since.
    let RangeRollbackArgs { sched, done } = unsafe { crate::spawn::child_args(arg) };

    let bits = 'run: {
        // Carve the arena page the parts' objects come from while the pool has
        // one.
        if cap_derive_range(sched, RIGHTS_ALL, BAND_CUT, 1)
            .and_then(cap_delete)
            .is_err()
        {
            break 'run 0x8;
        }
        // Fill the CSpace until the pool is exhausted, keeping the last cap.
        let mut last = None;
        for _ in 0..4096
        {
            match cap_derive(sched, RIGHTS_ALL)
            {
                Ok(c) => last = Some(c),
                Err(e) if e == OUT_OF_MEMORY => break,
                Err(_) => break 'run 0x10,
            }
        }
        let Some(last) = last
        else
        {
            break 'run 0x20;
        };
        if cap_derive_range(sched, RIGHTS_ALL, BAND_CUT, 1) != Err(OUT_OF_MEMORY)
        {
            break 'run 0x40;
        }
        if cap_delete(last).is_err()
        {
            break 'run 0x80;
        }
        // The one free slot takes the part; the `CSpace` is then full again.
        let Ok(part) = cap_derive_range(sched, RIGHTS_ALL, BAND_CUT, 1)
        else
        {
            break 'run 0x100;
        };
        if cap_derive(sched, RIGHTS_ALL) != Err(OUT_OF_MEMORY)
        {
            break 'run 0x200;
        }
        if cap_delete(part).is_err()
        {
            break 'run 0x400;
        }
        0x1
    };
    notification_send(done, bits).ok();
    thread_exit()
}

// ── SYS_CAP_CREATE_THREAD priority arguments ─────────────────────────────────

/// `SYS_CAP_CREATE_THREAD` priority arguments: floor creation needs no
/// `SchedControl`; every above-floor placement is band-gated at creation.
///
/// Rejections: nonzero priority without a `SchedControl` cap; a
/// non-`SchedControl` cap in the sched slot; the reserved level 31; a priority
/// register above 255, whose low byte alone would be in the band; an
/// in-band cap asked for an out-of-band level. Accepted: an explicit
/// in-band level, a band-floor request (`priority = 0` with a cap), and
/// the unauthorised floor `(0, 0)`.
pub fn create_priority_args(ctx: &TestContext) -> TestResult
{
    let cs = cap_create_cspace(ctx.memory_base, 4)
        .map_err(|_| "thread::create_priority_args: cap_create_cspace failed")?;
    let (lower, upper) = band_parts(ctx)?;
    let cases = [
        (0, 5, false),
        (ctx.memory_base, 5, false),
        (ctx.sched_control_cap, 31, false),
        (upper, 5, false),
        (upper, 25, true),
        (lower, 0, true),
        (0, 0, true),
    ];
    let wrong = cases
        .iter()
        .any(|&(sched, level, admitted)| creates_at(ctx, cs, sched, level) != admitted);

    let wide = syscall::raw_cap_create_thread(
        ctx.memory_base,
        ctx.aspace_cap,
        cs,
        ctx.sched_control_cap,
        0x105,
        0,
    );

    for cap in [lower, upper, cs]
    {
        cap_delete(cap).map_err(|_| "thread::create_priority_args: cap_delete failed")?;
    }
    if wrong
    {
        return Err("a thread's creation priority was admitted or refused wrongly");
    }
    if wide != Err(SyscallError::InvalidArgument as i64)
    {
        return Err("a creation priority of 0x105 did not return InvalidArgument");
    }
    Ok(())
}

// ── SYS_THREAD_SET_PRIORITY ───────────────────────────────────────────────────

/// `thread_set_priority` succeeds when the `SchedControl` cap's band covers the
/// requested level. ktest holds the root cap spanning the full range.
pub fn set_priority_in_band(ctx: &TestContext) -> TestResult
{
    let mut child = crate::spawn::new_child(ctx)
        .map_err(|_| "thread::set_priority_in_band: spawn::new_child failed")?;

    // 5 and PRIORITY_MAX (30) are both inside the root band [1, PRIORITY_MAX].
    thread_set_priority(child.th, 5, ctx.sched_control_cap)
        .map_err(|_| "thread_set_priority(5, root) failed")?;
    thread_set_priority(child.th, 30, ctx.sched_control_cap)
        .map_err(|_| "thread_set_priority(30, root) failed")?;

    child
        .delete_thread()
        .map_err(|_| "cap_delete th after set_priority_in_band failed")?;
    child
        .delete_cspace()
        .map_err(|_| "cap_delete cs after set_priority_in_band failed")?;
    Ok(())
}

/// Setting any priority without a `SchedControl` cap fails
/// (`core/kernel/docs/scheduler.md` § Priority Authority). (`sched_idx = 0`
/// holds no `SchedControl`.)
pub fn set_priority_no_cap_err(ctx: &TestContext) -> TestResult
{
    let mut child = crate::spawn::new_child(ctx)
        .map_err(|_| "thread::set_priority_no_cap_err: spawn::new_child failed")?;

    let err = thread_set_priority(child.th, 5, 0);
    if err.is_ok()
    {
        return Err("thread_set_priority(5, no_cap) should fail without SchedControl");
    }

    child
        .delete_thread()
        .map_err(|_| "cap_delete th after no_cap test failed")?;
    child
        .delete_cspace()
        .map_err(|_| "cap_delete cs after no_cap test failed")?;
    Ok(())
}

/// A raw `SYS_THREAD_SET_PRIORITY` whose priority register exceeds 255 returns
/// `InvalidArgument` even when its low byte is a level the `SchedControl` band
/// covers (0x105 would otherwise set priority 5).
pub fn set_priority_wide_arg_err(ctx: &TestContext) -> TestResult
{
    let mut child = crate::spawn::new_child(ctx)
        .map_err(|_| "thread::set_priority_wide_arg_err: spawn::new_child failed")?;

    // SAFETY: raw_syscall3's four conditions hold. SYS_THREAD_SET_PRIORITY takes
    // no pointer and uses no IPC buffer; it changes no mapping; besides the
    // registers the call clobbers in this thread, the only thread it changes is
    // the child, which was never started; and it changes no CSpace slot.
    let ret = unsafe {
        syscall::raw_syscall3(
            syscall_abi::SYS_THREAD_SET_PRIORITY,
            child.th,
            0x105,
            ctx.sched_control_cap,
        )
    };
    if ret != SyscallError::InvalidArgument as i64
    {
        return Err("thread_set_priority(0x105) did not return InvalidArgument");
    }

    child
        .delete_thread()
        .map_err(|_| "cap_delete th after set_priority_wide_arg_err failed")?;
    child
        .delete_cspace()
        .map_err(|_| "cap_delete cs after set_priority_wide_arg_err failed")?;
    Ok(())
}

/// `thread_set_priority(th, 0, 0)` must return `InvalidArgument`.
///
/// Priority 0 is reserved (`core/kernel/docs/scheduler.md` § Priority Levels).
pub fn set_priority_zero_err(ctx: &TestContext) -> TestResult
{
    let mut child = crate::spawn::new_child(ctx)
        .map_err(|_| "thread::set_priority_zero_err: spawn::new_child failed")?;

    let err = thread_set_priority(child.th, 0, 0);
    if err != Err(SyscallError::InvalidArgument as i64)
    {
        return Err("thread_set_priority(0) did not return InvalidArgument");
    }

    child
        .delete_thread()
        .map_err(|_| "cap_delete th after set_priority_zero_err failed")?;
    child
        .delete_cspace()
        .map_err(|_| "cap_delete cs after set_priority_zero_err failed")?;
    Ok(())
}

/// `thread_set_priority(th, 31, 0)` must return `InvalidArgument`.
///
/// Priority 31 is reserved (`core/kernel/docs/scheduler.md` § Priority Levels).
pub fn set_priority_31_err(ctx: &TestContext) -> TestResult
{
    let mut child = crate::spawn::new_child(ctx)
        .map_err(|_| "thread::set_priority_31_err: spawn::new_child failed")?;

    let err = thread_set_priority(child.th, 31, 0);
    if err != Err(SyscallError::InvalidArgument as i64)
    {
        return Err("thread_set_priority(31) did not return InvalidArgument");
    }

    child
        .delete_thread()
        .map_err(|_| "cap_delete th after set_priority_31_err failed")?;
    child
        .delete_cspace()
        .map_err(|_| "cap_delete cs after set_priority_31_err failed")?;
    Ok(())
}

/// `thread_set_priority` succeeds whatever the thread's state: a thread that
/// parked, and one that exited.
pub fn set_priority_parked_and_exited(ctx: &TestContext) -> TestResult
{
    let ready = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification (ready) for set_priority_parked_and_exited failed")?;
    let block = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification (block) for set_priority_parked_and_exited failed")?;
    let mut child = crate::spawn::new_child(ctx)
        .map_err(|_| "thread::set_priority_parked_and_exited: spawn::new_child failed")?;
    let child_ready = cap_copy(ready, child.cs, RIGHTS_NOTIFY)
        .map_err(|_| "cap_copy (ready) for set_priority_parked_and_exited failed")?;
    let child_block = cap_copy(block, child.cs, RIGHTS_WAIT)
        .map_err(|_| "cap_copy (block) for set_priority_parked_and_exited failed")?;

    // SAFETY: `STACK_SET_PRIORITY` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(STACK_SET_PRIORITY)) };
    let args = BlockerArgs {
        ready: child_ready,
        block: child_block,
    };
    // SAFETY: the entry is this test's own, and no child reads it: any child
    // an earlier run of this test started on it was deleted before it returned.
    let blocker_arg = unsafe { BLOCKER_ARGS.publish(BLOCKER_SET_PRIORITY, args) };
    // SAFETY: the stack is `STACK_SET_PRIORITY`, on which no other live thread
    // runs (`ChildStack`'s rule): each test that uses it deletes its child.
    unsafe { crate::spawn::configure_and_start(&child, blocker_entry, stack_top, blocker_arg) }
        .map_err(|_| "thread::set_priority_parked_and_exited: configure_and_start failed")?;
    notification_wait(ready).map_err(|_| "notification_wait for readiness failed")?;

    // The sleep lets the child park after its readiness send.
    thread_sleep(5).ok();
    for level in [20, 30, 1]
    {
        thread_set_priority(child.th, level, ctx.sched_control_cap)
            .map_err(|_| "thread_set_priority on a parked thread failed")?;
    }

    // Woken at the level it was given, it runs and exits.
    notification_send(block, 0x1).map_err(|_| "notification_send to the parked child failed")?;
    thread_sleep(5).ok();
    thread_set_priority(child.th, 5, ctx.sched_control_cap)
        .map_err(|_| "thread_set_priority on an exited thread failed")?;

    child
        .delete_thread()
        .map_err(|_| "cap_delete th after set_priority_parked_and_exited failed")?;
    cap_delete(ready).map_err(|_| "cap_delete ready after set_priority_parked_and_exited")?;
    cap_delete(block).map_err(|_| "cap_delete block after set_priority_parked_and_exited")?;
    child
        .delete_cspace()
        .map_err(|_| "cap_delete cs after set_priority_parked_and_exited failed")?;
    Ok(())
}

/// A thread that lowers itself below a queued thread gives way to it at the
/// return of the call (`core/kernel/docs/scheduler.md` § Changing a Thread's
/// Priority).
///
/// This thread, pinned to CPU 0, starts a child there at a level below its own,
/// so the child is queued and cannot run; it then lowers itself below the child,
/// which must have run by the time the call returns.
pub fn set_priority_lowers_the_caller(ctx: &TestContext) -> TestResult
{
    thread_set_affinity(ctx.thread_cap, 0)
        .map_err(|_| "thread_set_affinity(self, 0) for set_priority_lowers_the_caller failed")?;
    syscall::thread_yield().map_err(|_| "thread_yield to land parent on CPU 0 failed")?;

    let result = set_priority_lowers_the_caller_body(ctx);

    // Both are restored whatever the outcome, so later tests start from the
    // harness's own level and any-CPU placement.
    let level = thread_set_priority(ctx.thread_cap, HARNESS_PRIORITY, ctx.sched_control_cap)
        .map_err(|_| "restoring the harness's priority failed");
    let affinity = thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "restoring parent affinity to AFFINITY_ANY failed");
    result.and(level).and(affinity)
}

fn set_priority_lowers_the_caller_body(ctx: &TestContext) -> TestResult
{
    SET_PRIORITY_RAN.store(0, Ordering::Relaxed);
    let mut child = crate::spawn::new_child_at(ctx, ctx.sched_control_cap, 25, 0)
        .map_err(|_| "thread::set_priority_lowers_the_caller: spawn::new_child_at failed")?;
    // SAFETY: `STACK_SET_PRIORITY` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(STACK_SET_PRIORITY)) };
    // SAFETY: the stack is `STACK_SET_PRIORITY`, on which no other live thread
    // runs (`ChildStack`'s rule): each test that uses it deletes its child.
    unsafe { crate::spawn::configure_and_start_pinned(&child, mark_ran_entry, stack_top, 0, 0) }
        .map_err(|_| "thread::set_priority_lowers_the_caller: start failed")?;
    if SET_PRIORITY_RAN.load(Ordering::Relaxed) != 0
    {
        return Err("a child below the caller ran before the caller was lowered");
    }

    thread_set_priority(ctx.thread_cap, 5, ctx.sched_control_cap)
        .map_err(|_| "thread_set_priority(self, 5) failed")?;
    if SET_PRIORITY_RAN.load(Ordering::Relaxed) == 0
    {
        return Err("a lowered caller returned before the thread that outranks it ran");
    }

    child
        .delete_thread()
        .map_err(|_| "cap_delete th after set_priority_lowers_the_caller failed")?;
    child
        .delete_cspace()
        .map_err(|_| "cap_delete cs after set_priority_lowers_the_caller failed")?;
    Ok(())
}

/// A thread lowered while it runs on another CPU gives way there to a queued
/// thread that then outranks it, and one raised above the running thread takes
/// the CPU from it.
///
/// On CPU 1 a thread spins at 25 and a second is queued at 22, both RT levels,
/// so strict priority keeps the second from running until the first is lowered
/// to 5 (the lowering half) or the second is raised to 28 (the raising half).
/// Requires SMP; skips otherwise.
pub fn set_priority_changes_the_order_on_another_cpu(ctx: &TestContext) -> TestResult
{
    let cpus =
        system_info(SystemInfoType::CpuCount as u64).map_err(|_| "system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log("thread::set_priority_changes_the_order_on_another_cpu SKIP (requires SMP)");
        return Ok(());
    }
    set_priority_order_round(ctx, |spinner, _| {
        thread_set_priority(spinner, 5, ctx.sched_control_cap)
    })?;
    set_priority_order_round(ctx, |_, queued| {
        thread_set_priority(queued, 28, ctx.sched_control_cap)
    })
}

/// One half of [`set_priority_changes_the_order_on_another_cpu`]: `change`
/// takes the spinner and the queued thread.
fn set_priority_order_round(
    ctx: &TestContext,
    change: impl FnOnce(u64, u64) -> Result<(), i64>,
) -> TestResult
{
    MIGRATE_OBSERVED_CPU.store(u32::MAX, Ordering::Relaxed);
    MIGRATE_SHOULD_EXIT.store(0, Ordering::Relaxed);
    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification for set_priority_order_round failed")?;
    let start = |level, entry, stack| {
        let child = crate::spawn::new_child_at(ctx, ctx.sched_control_cap, level, 0)
            .map_err(|_| "set_priority_order_round: spawn::new_child_at failed")?;
        let child_sig = cap_copy(sig, child.cs, RIGHTS_NOTIFY)
            .map_err(|_| "cap_copy for set_priority_order_round failed")?;
        // SAFETY: each stack is a static one, reached only through `addr_of!`.
        let stack_top = unsafe { ChildStack::top(stack) };
        // SAFETY: no other live thread runs on the stack (`ChildStack`'s rule):
        // each test that uses it deletes its child, this one both of its own.
        unsafe { crate::spawn::configure_and_start_pinned(&child, entry, stack_top, child_sig, 1) }
            .map_err(|_| "set_priority_order_round: start failed")?;
        Ok(child)
    };

    let mut spinner = start(
        25,
        migrate_spinner_entry as extern "C" fn(u64) -> !,
        core::ptr::addr_of!(STACK_SET_PRIORITY),
    )?;
    for _ in 0..crate::scaled_bound(MIGRATE_POLLS)
    {
        if MIGRATE_OBSERVED_CPU.load(Ordering::Relaxed) == 1
        {
            break;
        }
        thread_sleep(1).ok();
    }
    if MIGRATE_OBSERVED_CPU.load(Ordering::Relaxed) != 1
    {
        return Err("the spinner never ran on CPU 1");
    }
    let mut queued = start(
        22,
        sender_entry,
        core::ptr::addr_of!(STACK_SET_PRIORITY_QUEUED),
    )?;
    if notification_wait_timeout(sig, 5) != Ok(0)
    {
        return Err("a thread queued below the spinner ran before the change");
    }

    change(spinner.th, queued.th).map_err(|_| "thread_set_priority on CPU 1 failed")?;
    let bits = notification_wait_timeout(sig, crate::scaled_bound(READY_MIGRATE_REPORT_MS))
        .map_err(|_| "notification_wait for set_priority_order_round failed")?;
    if bits != 0xBEEF
    {
        return Err("the thread that outranks the spinner did not take CPU 1");
    }

    // The spinner spins on: it is still current on CPU 1 when it is deleted.
    for child in [&mut spinner, &mut queued]
    {
        child
            .delete_thread()
            .map_err(|_| "cap_delete th after set_priority_order_round failed")?;
        child
            .delete_cspace()
            .map_err(|_| "cap_delete cs after set_priority_order_round failed")?;
    }
    cap_delete(sig).map_err(|_| "cap_delete sig after set_priority_order_round failed")?;
    Ok(())
}

// ── SYS_THREAD_SET_AFFINITY ───────────────────────────────────────────────────

/// `thread_set_affinity` with a valid CPU ID succeeds.
pub fn set_affinity_valid(ctx: &TestContext) -> TestResult
{
    let mut child = crate::spawn::new_child(ctx)
        .map_err(|_| "thread::set_affinity_valid: spawn::new_child failed")?;

    // CPU 0 is always valid on any boot configuration.
    thread_set_affinity(child.th, 0).map_err(|_| "thread_set_affinity(0) failed")?;

    child
        .delete_thread()
        .map_err(|_| "cap_delete th after set_affinity_valid failed")?;
    child
        .delete_cspace()
        .map_err(|_| "cap_delete cs after set_affinity_valid failed")?;
    Ok(())
}

/// `thread_set_affinity` with the first CPU ID past the online CPUs, their
/// count, returns `InvalidArgument`.
pub fn set_affinity_invalid_err(ctx: &TestContext) -> TestResult
{
    let cpus =
        system_info(SystemInfoType::CpuCount as u64).map_err(|_| "system_info(CpuCount) failed")?;
    let past_last = u32::try_from(cpus)
        .map_err(|_| "thread::set_affinity_invalid_err: the CPU count does not fit an ID")?;
    let mut child = crate::spawn::new_child(ctx)
        .map_err(|_| "thread::set_affinity_invalid_err: spawn::new_child failed")?;

    let err = thread_set_affinity(child.th, past_last);
    if err != Err(SyscallError::InvalidArgument as i64)
    {
        return Err("thread_set_affinity(CPU count) did not return InvalidArgument");
    }

    child
        .delete_thread()
        .map_err(|_| "cap_delete th after set_affinity_invalid test failed")?;
    child
        .delete_cspace()
        .map_err(|_| "cap_delete cs after set_affinity_invalid test failed")?;
    Ok(())
}

/// A raw `SYS_THREAD_SET_AFFINITY` whose CPU-id register exceeds `u32::MAX`
/// returns `InvalidArgument`: the kernel validates the whole register rather
/// than its low word (`0x1_0000_0000` would otherwise pin to CPU 0).
pub fn set_affinity_wide_arg_err(ctx: &TestContext) -> TestResult
{
    let mut child = crate::spawn::new_child(ctx)
        .map_err(|_| "thread::set_affinity_wide_arg_err: spawn::new_child failed")?;

    // SAFETY: raw_syscall3's four conditions hold. SYS_THREAD_SET_AFFINITY takes
    // no pointer and uses no IPC buffer; it changes no mapping; besides the
    // registers the call clobbers in this thread, the only thread it changes is
    // the child, which was never started; and it changes no CSpace slot.
    let ret = unsafe {
        syscall::raw_syscall3(
            syscall_abi::SYS_THREAD_SET_AFFINITY,
            child.th,
            0x1_0000_0000,
            0,
        )
    };
    if ret != SyscallError::InvalidArgument as i64
    {
        return Err("thread_set_affinity(0x1_0000_0000) did not return InvalidArgument");
    }

    child
        .delete_thread()
        .map_err(|_| "cap_delete th after set_affinity_wide_arg_err failed")?;
    child
        .delete_cspace()
        .map_err(|_| "cap_delete cs after set_affinity_wide_arg_err failed")?;
    Ok(())
}

/// A raw `SYS_THREAD_SET_FAULT_HANDLER` whose reserved badge word is nonzero
/// returns `InvalidArgument`, and the same call with the word 0 binds: a binder
/// cannot supply the fault badge, which is the bound Endpoint cap's own
/// derivation badge (docs/fault-handling.md § Security).
pub fn set_fault_handler_badge_arg_err(ctx: &TestContext) -> TestResult
{
    let ep = syscall::cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "thread::set_fault_handler_badge_arg_err: cap_create_endpoint failed")?;
    let Ok(mut child) = crate::spawn::new_child(ctx)
    else
    {
        cap_delete(ep).ok();
        return Err("thread::set_fault_handler_badge_arg_err: spawn::new_child failed");
    };

    let bind = |badge: u64| {
        // SAFETY: raw_syscall4's four conditions hold. SYS_THREAD_SET_FAULT_HANDLER
        // takes no pointer and uses no IPC buffer; it changes no mapping; besides
        // the registers the call clobbers in this thread, the only thread it
        // changes is the child, which is never started; and it changes no
        // CSpace slot.
        unsafe {
            syscall::raw_syscall4(
                syscall_abi::SYS_THREAD_SET_FAULT_HANDLER,
                child.th,
                ep,
                badge,
                syscall_abi::FAULT_CLASS_ALL,
            )
        }
    };
    let forged = bind(0xF0_96ED);
    let plain = bind(0);
    let unbound = syscall::thread_set_fault_handler(child.th, 0, syscall_abi::FAULT_CLASS_ALL);

    child.delete_thread().ok();
    child.delete_cspace().ok();
    cap_delete(ep).ok();
    if forged != SyscallError::InvalidArgument as i64
    {
        return Err("thread::set_fault_handler_badge_arg_err: nonzero badge word not refused");
    }
    if plain != 0
    {
        return Err("thread::set_fault_handler_badge_arg_err: zero badge word refused");
    }
    unbound.map_err(|_| "thread::set_fault_handler_badge_arg_err: unbind failed")
}

// ── thread_configure negative ────────────────────────────────────────────────

/// `thread_configure` on a thread that is already Running or Blocked must fail.
///
/// The child signals readiness then blocks in `notification_wait`, giving the parent
/// a stable point at which the thread is no longer in `Created` state.
pub fn configure_running_thread_err(ctx: &TestContext) -> TestResult
{
    let ready = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification (ready) for configure_running_thread_err failed")?;
    let block = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification (block) for configure_running_thread_err failed")?;
    let mut child = crate::spawn::new_child(ctx)
        .map_err(|_| "thread::configure_running_thread_err: spawn::new_child failed")?;
    let child_ready = cap_copy(ready, child.cs, RIGHTS_NOTIFY)
        .map_err(|_| "cap_copy (ready) for configure_running_thread_err failed")?;
    let child_block = cap_copy(block, child.cs, RIGHTS_WAIT)
        .map_err(|_| "cap_copy (block) for configure_running_thread_err failed")?;

    // SAFETY: `STACK_CONFIGURE_ERR` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(STACK_CONFIGURE_ERR)) };
    let args = BlockerArgs {
        ready: child_ready,
        block: child_block,
    };
    // SAFETY: the entry is this test's own, and no child reads it: any child
    // an earlier run of this test started on it was deleted before it returned.
    let blocker_arg = unsafe { BLOCKER_ARGS.publish(BLOCKER_CONFIGURE_ERR, args) };
    // SAFETY: the stack is `STACK_CONFIGURE_ERR`, this test's own `ChildStack`,
    // on which no other live thread runs (`ChildStack`'s rule).
    unsafe { crate::spawn::configure_and_start(&child, blocker_entry, stack_top, blocker_arg) }
        .map_err(|_| "thread::configure_running_thread_err: configure_and_start failed")?;

    // Wait for the child to signal readiness (it is now Running or Blocked).
    notification_wait(ready).map_err(|_| "notification_wait for readiness failed")?;

    // Attempting to configure a non-Created thread must fail. The helper is
    // single-shot for the started-from-Created path; re-configuring uses the
    // raw syscall on purpose to exercise the error case.
    // SAFETY: the thread has started, so the kernel refuses the configure (the
    // test's premise) and its running state is untouched.
    let err =
        unsafe { thread_configure(child.th, blocker_entry as *const () as u64, stack_top, 0) };

    child
        .delete_thread()
        .map_err(|_| "cap_delete th after configure_running_thread_err failed")?;
    cap_delete(ready).map_err(|_| "cap_delete ready after configure_running_thread_err failed")?;
    cap_delete(block).map_err(|_| "cap_delete block after configure_running_thread_err failed")?;
    child
        .delete_cspace()
        .map_err(|_| "cap_delete cs after configure_running_thread_err failed")?;

    if err != Err(SyscallError::InvalidState as i64)
    {
        return Err("thread_configure on a started thread did not return InvalidState");
    }
    Ok(())
}

// ── SYS_THREAD_SET_AFFINITY + SYS_THREAD_START ───────────────────────────────

/// A thread bound to CPU 1 runs and signals back.
///
/// Skips with a log line if only one CPU is online (requires SMP). On SMP
/// builds, the thread is enqueued on CPU 1's run queue and signals `0xC1A1`
/// back to the parent.
pub fn affinity_bind_cpu1(ctx: &TestContext) -> TestResult
{
    // Skip if CPU 1 does not exist.
    let cpus =
        system_info(SystemInfoType::CpuCount as u64).map_err(|_| "system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log("thread::affinity_bind_cpu1 SKIP (requires SMP)");
        return Ok(());
    }

    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification for affinity_bind_cpu1 failed")?;
    let mut child = crate::spawn::new_child(ctx)
        .map_err(|_| "thread::affinity_bind_cpu1: spawn::new_child failed")?;
    let child_sig = cap_copy(sig, child.cs, RIGHTS_NOTIFY)
        .map_err(|_| "cap_copy for affinity_bind_cpu1 failed")?;

    // Bind to CPU 1 before starting.
    // SAFETY: `STACK_AFFINITY_CPU1` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(STACK_AFFINITY_CPU1)) };
    // SAFETY: the stack is `STACK_AFFINITY_CPU1`, this test's own `ChildStack`,
    // on which no other live thread runs (`ChildStack`'s rule).
    unsafe {
        crate::spawn::configure_and_start_pinned(
            &child,
            affinity_sender_entry,
            stack_top,
            child_sig,
            1,
        )
    }
    .map_err(|_| "thread::affinity_bind_cpu1: configure_and_start_pinned failed")?;

    let bits =
        notification_wait(sig).map_err(|_| "notification_wait for affinity_bind_cpu1 failed")?;
    if bits != 0xC1A1
    {
        return Err("affinity thread did not send expected bits (expected 0xC1A1)");
    }

    child
        .delete_thread()
        .map_err(|_| "cap_delete th after affinity_bind_cpu1 failed")?;
    cap_delete(sig).map_err(|_| "cap_delete sig after affinity_bind_cpu1 failed")?;
    child
        .delete_cspace()
        .map_err(|_| "cap_delete cs after affinity_bind_cpu1 failed")?;
    Ok(())
}

// ── Active affinity migration (Issue #22) ─────────────────────────────────────

/// `thread_set_affinity` actively migrates a Ready thread queued on another CPU.
///
/// The precondition this test exercises — T is Ready and queued on CPU 0 at
/// the moment of `thread_set_affinity(T, 1)` — must be made deterministic
/// from userspace. Two invariants combined make it so:
///
/// 1. **Parent pinned to CPU 0.** The harness pins itself to CPU 0 via its
///    own `Thread` cap (`ctx.thread_cap`) and yields, forcing the
///    affinity-aware re-enqueue in `schedule()` to land it on CPU 0. Without
///    this, CPU 0 may be idle when `thread_start(T)` enqueues T, and the
///    wake-IPI lets CPU 0 dispatch T (the only Ready thread there) before
///    the active-migration call.
/// 2. **T at priority 1 (below the parent's `INIT_PRIORITY` of 30).**
///    `cap_create_thread` creates at the floor (`PRIORITY_MIN` = 1) unless
///    a `SchedControl`-validated level is passed, while the harness runs at
///    `INIT_PRIORITY`. Strict-lower priority guarantees CPU 0's
///    `dequeue_highest` always returns parent, leaving T queued.
///
/// Together these make `sys_thread_set_affinity` deterministically observe
/// `state == Ready` for T on CPU 0, exercising `migrate_ready_thread`. When
/// the parent then blocks in `notification_wait`, CPU 1 picks T (its only Ready
/// thread) and T reports CPU 1.
///
/// T reports the CPU it actually ran on via `SystemInfoType::CurrentCpu`,
/// encoded in the notification value. Without active migration, T would stay on
/// CPU 0's run queue and report CPU 0 instead, failing the test.
///
/// Requires SMP; skips otherwise.
pub fn affinity_migrate_ready_queued(ctx: &TestContext) -> TestResult
{
    let cpus =
        system_info(SystemInfoType::CpuCount as u64).map_err(|_| "system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log("thread::affinity_migrate_ready_queued SKIP (requires SMP)");
        return Ok(());
    }

    // Pin the harness to CPU 0 and yield to force migration there. The
    // affinity-recheck branch of `schedule()` (`core/kernel/src/sched/mod.rs` re-enqueue
    // path) routes the yielding parent cross-CPU to CPU 0; when `yield`
    // returns, the parent is running on CPU 0.
    thread_set_affinity(ctx.thread_cap, 0)
        .map_err(|_| "thread_set_affinity(self, 0) for affinity_migrate_ready_queued failed")?;
    syscall::thread_yield().map_err(|_| "thread_yield to land parent on CPU 0 failed")?;

    let result = affinity_migrate_ready_queued_body(ctx);

    // Restore the harness's affinity regardless of test outcome so later
    // tests start from the default any-CPU placement. Preserve the body's
    // error if both fail — the body's failure is the proximate cause.
    let restore = thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "restoring parent affinity to AFFINITY_ANY failed");
    result.and(restore)
}

fn affinity_migrate_ready_queued_body(ctx: &TestContext) -> TestResult
{
    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification for affinity_migrate_ready_queued failed")?;
    let mut child = crate::spawn::new_child(ctx)
        .map_err(|_| "thread::affinity_migrate_ready_queued: spawn::new_child failed")?;
    let child_sig = cap_copy(sig, child.cs, RIGHTS_NOTIFY)
        .map_err(|_| "cap_copy for affinity_migrate_ready_queued failed")?;

    // `new_child` creates T at the floor, below the parent's INIT_PRIORITY of 30, so CPU 0's
    // `dequeue_highest` always selects the parent over T while both are Ready/Running there. Pin to
    // CPU 0 initially so T's first enqueue lands on CPU 0's run queue. SAFETY:
    // `STACK_AFFINITY_MIGRATE_READY` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(STACK_AFFINITY_MIGRATE_READY)) };
    // SAFETY: the stack is `STACK_AFFINITY_MIGRATE_READY`, this test's own `ChildStack`,
    // on which no other live thread runs (`ChildStack`'s rule).
    unsafe {
        crate::spawn::configure_and_start_pinned(&child, report_cpu_entry, stack_top, child_sig, 0)
    }
    .map_err(|_| "thread::affinity_migrate_ready_queued: configure_and_start_pinned failed")?;

    // T is Ready, queued on CPU 0 at priority 1; the parent is Running on
    // CPU 0 at INIT_PRIORITY (pinned by the outer wrapper), so no
    // scheduling event can dispatch T here. Switch T's affinity to CPU 1
    // — the active-migration path must dequeue T from CPU 0 and re-enqueue
    // it on CPU 1.
    thread_set_affinity(child.th, 1)
        .map_err(|_| "active migration thread_set_affinity(1) failed")?;

    // Block on the notification: parent leaves CPU 0, CPU 1 runs T which reports
    // its actual CPU id back through the notification bits. `report_cpu_entry`
    // encodes the CPU id as `1u64.wrapping_shl(cpu)` (always non-zero by
    // the modulo-64 shift semantics), so a `cpu == 0` report from a stale-CPU
    // run is delivered and fails as a wrong-CPU result rather than looking like
    // the timeout; a zero-bit send would be rejected by `notification_send`.
    // The bounded wait catches any missed wake.
    let bits = notification_wait_timeout(sig, crate::scaled_bound(READY_MIGRATE_REPORT_MS))
        .map_err(|_| "notification_wait for affinity_migrate_ready_queued failed")?;
    if bits == 0
    {
        return Err("affinity_migrate_ready_queued timed out — child never notified");
    }
    if bits != (1u64 << 1)
    {
        return Err("Ready-thread migration did not land on CPU 1");
    }

    child
        .delete_thread()
        .map_err(|_| "cap_delete th after affinity_migrate_ready_queued failed")?;
    cap_delete(sig).map_err(|_| "cap_delete sig after affinity_migrate_ready_queued failed")?;
    child
        .delete_cspace()
        .map_err(|_| "cap_delete cs after affinity_migrate_ready_queued failed")?;
    Ok(())
}

/// `thread_set_affinity` migrates a thread Running on a different CPU.
///
/// Spawns T pinned to CPU 1 with a tight `CurrentCpu` read loop that publishes
/// its observed CPU into `MIGRATE_OBSERVED_CPU`. The parent waits until T is
/// observed on CPU 1, calls `thread_set_affinity(T, 0)`, and waits for
/// `MIGRATE_OBSERVED_CPU` to flip to 0. The Running-elsewhere migration path
/// and its one-time-slice latency bound are in `core/kernel/docs/scheduler.md`
/// § Active migration on affinity change.
///
/// Requires SMP; skips otherwise.
pub fn affinity_migrate_running(ctx: &TestContext) -> TestResult
{
    let cpus =
        system_info(SystemInfoType::CpuCount as u64).map_err(|_| "system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log("thread::affinity_migrate_running SKIP (requires SMP)");
        return Ok(());
    }

    MIGRATE_OBSERVED_CPU.store(u32::MAX, Ordering::Relaxed);
    MIGRATE_SHOULD_EXIT.store(0, Ordering::Relaxed);

    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification for affinity_migrate_running failed")?;
    let mut child = crate::spawn::new_child(ctx)
        .map_err(|_| "thread::affinity_migrate_running: spawn::new_child failed")?;
    let child_sig = cap_copy(sig, child.cs, RIGHTS_NOTIFY)
        .map_err(|_| "cap_copy for affinity_migrate_running failed")?;

    // SAFETY: `STACK_AFFINITY_MIGRATE_RUNNING` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(STACK_AFFINITY_MIGRATE_RUNNING)) };
    // SAFETY: the stack is `STACK_AFFINITY_MIGRATE_RUNNING`, this test's own `ChildStack`,
    // on which no other live thread runs (`ChildStack`'s rule).
    unsafe {
        crate::spawn::configure_and_start_pinned(
            &child,
            migrate_spinner_entry,
            stack_top,
            child_sig,
            1,
        )
    }
    .map_err(|_| "thread::affinity_migrate_running: configure_and_start_pinned failed")?;

    // Wait until T has been scheduled on CPU 1 and reported its CPU. Sleep
    // between polls: T runs strictly below this thread's priority, so after
    // the migration below it can only run on a CPU this thread has vacated —
    // a yield would never cede to it.
    let poll_bound = crate::scaled_bound(MIGRATE_POLLS);
    let mut polls: u32 = 0;
    while MIGRATE_OBSERVED_CPU.load(Ordering::Relaxed) != 1
    {
        syscall::thread_sleep(1).ok();
        polls = polls.saturating_add(1);
        if u64::from(polls) > poll_bound
        {
            MIGRATE_SHOULD_EXIT.store(1, Ordering::Relaxed);
            return Err("T never observed on CPU 1 before migration");
        }
    }

    // Trigger migration of a Running thread.
    thread_set_affinity(child.th, 0).map_err(|_| "migration thread_set_affinity(0) failed")?;

    // Wait up to a generous wall-clock bound (seconds, ≫ 1 timer tick) for
    // the migration to land.
    polls = 0;
    while MIGRATE_OBSERVED_CPU.load(Ordering::Relaxed) != 0
    {
        syscall::thread_sleep(1).ok();
        polls = polls.saturating_add(1);
        if u64::from(polls) > poll_bound
        {
            MIGRATE_SHOULD_EXIT.store(1, Ordering::Relaxed);
            return Err("Running-thread migration did not land on CPU 0");
        }
    }

    // Tell T to exit and wait for the exit notification.
    MIGRATE_SHOULD_EXIT.store(1, Ordering::Relaxed);
    notification_wait(sig).map_err(|_| "notification_wait for migrate_spinner exit failed")?;

    child
        .delete_thread()
        .map_err(|_| "cap_delete th after affinity_migrate_running failed")?;
    cap_delete(sig).map_err(|_| "cap_delete sig after affinity_migrate_running failed")?;
    child
        .delete_cspace()
        .map_err(|_| "cap_delete cs after affinity_migrate_running failed")?;
    Ok(())
}

// ── Periodic cross-CPU load balancer (Issue #23) ──────────────────────────────

/// Helper: spawn `n` CPU-bound spinners, initially pinned to `initial_cpu`,
/// then change each one's affinity to `final_affinity`. Returns the
/// (guard, notification) pairs for cleanup.
///
/// Each spinner publishes its current CPU into `BALANCE_OBSERVED_CPU[i]`
/// on every loop iteration and exits when `BALANCE_SHOULD_EXIT` is set.
fn balance_spawn_spinners(
    ctx: &TestContext,
    n: usize,
    initial_cpu: u32,
    final_affinity: u32,
) -> Result<[(crate::spawn::SpawnedChild, u64); BALANCE_MAX_SPINNERS], &'static str>
{
    let mut triples = [const { (crate::spawn::SpawnedChild::EMPTY, 0u64) }; BALANCE_MAX_SPINNERS];

    for i in 0..n
    {
        BALANCE_OBSERVED_CPU
            .get(i)
            .ok_or("balance: spinner index out of range")?
            .store(u32::MAX, Ordering::Relaxed);
        let sig = cap_create_notification(ctx.memory_base)
            .map_err(|_| "balance: cap_create_notification failed")?;
        let child = crate::spawn::new_child(ctx).map_err(|_| "balance: spawn::new_child failed")?;
        let child_sig =
            cap_copy(sig, child.cs, RIGHTS_NOTIFY).map_err(|_| "balance: cap_copy failed")?;

        // Initial pinning to `initial_cpu` forces the first enqueue there.
        // SAFETY: `STACK_BALANCE_SPINNERS` is a static array of stacks, reached only through
        // `addr_of!`.
        let stack_top =
            unsafe { ChildStack::top_at(core::ptr::addr_of!(STACK_BALANCE_SPINNERS), i) }?;
        let args = BalanceArgs {
            idx: i,
            sig: child_sig,
        };
        // SAFETY: i < n <= BALANCE_MAX_SPINNERS, and no child reads entry `i`:
        // the previous spinner on it exited in that test's teardown.
        let arg = unsafe { BALANCE_ARGS.publish(i, args) };
        // SAFETY: the stack is `STACK_BALANCE_SPINNERS[i]`, this test's own `ChildStack`,
        // on which no other live thread runs (`ChildStack`'s rule).
        unsafe {
            crate::spawn::configure_and_start_pinned(
                &child,
                balance_spinner_entry,
                stack_top,
                arg,
                initial_cpu,
            )
        }
        .map_err(|_| "balance: configure_and_start_pinned failed")?;

        *triples
            .get_mut(i)
            .ok_or("balance: spinner index out of range")? = (child, sig);
    }

    // Once started, relax (or fully clear) the affinity. Active migration
    // does NOT trigger here because `AFFINITY_ANY` is the no-migration path
    // — the goal is exactly to leave the threads queued on `initial_cpu`
    // for the periodic balancer to redistribute.
    for (child, _) in triples.iter().take(n)
    {
        thread_set_affinity(child.th, final_affinity)
            .map_err(|_| "balance: relax thread_set_affinity failed")?;
    }
    Ok(triples)
}

/// Helper: tear down the spinners spawned by `balance_spawn_spinners`.
/// Signals exit, drains each spinner's `notification_send`, and deletes the caps.
fn balance_teardown(
    triples: &mut [(crate::spawn::SpawnedChild, u64); BALANCE_MAX_SPINNERS],
    n: usize,
) -> TestResult
{
    BALANCE_SHOULD_EXIT.store(1, Ordering::Relaxed);
    for &(_, sig) in triples.iter().take(n)
    {
        // Each spinner sends 0xC0FE before exiting.
        notification_wait(sig).map_err(|_| "balance: notification_wait teardown failed")?;
    }
    BALANCE_SHOULD_EXIT.store(0, Ordering::Relaxed);
    for (child, sig) in triples.iter_mut().take(n)
    {
        child
            .delete_thread()
            .map_err(|_| "balance: cap_delete th failed")?;
        cap_delete(*sig).map_err(|_| "balance: cap_delete sig failed")?;
        child
            .delete_cspace()
            .map_err(|_| "balance: cap_delete cs failed")?;
    }
    Ok(())
}

/// A skewed workload (every thread initially queued on CPU 0) gets
/// redistributed across all CPUs by the periodic load balancer.
///
/// Spawns N = min(`cpu_count`, `BALANCE_MAX_SPINNERS`) spinners with hard
/// affinity to CPU 0 (forcing them onto CPU 0's run queue), then relaxes
/// affinity to `AFFINITY_ANY`.
/// After a few ticks CPU 0's idle push has moved queued spinners to idle CPUs
/// (core/kernel/docs/scheduler.md § Load Balancing), so at least two distinct
/// CPUs should be observed across the `BALANCE_OBSERVED_CPU` array.
///
/// Requires SMP; skips otherwise.
pub fn load_balancer_redistributes_skewed(ctx: &TestContext) -> TestResult
{
    let cpus =
        system_info(SystemInfoType::CpuCount as u64).map_err(|_| "system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log("thread::load_balancer_redistributes_skewed SKIP (requires SMP)");
        return Ok(());
    }
    let n = core::cmp::min(
        usize::try_from(cpus).unwrap_or(BALANCE_MAX_SPINNERS),
        BALANCE_MAX_SPINNERS,
    );
    // `u32::MAX` is the AFFINITY_ANY sentinel (see SYS_THREAD_SET_AFFINITY).
    let mut triples = balance_spawn_spinners(ctx, n, 0, u32::MAX)?;

    // Sleep in short increments so the parent is Blocked and off CPU 0's run
    // queue, leaving the spinners and CPU 0's per-tick idle push
    // (core/kernel/docs/scheduler.md § Load Balancing) unimpeded.
    //
    // BALANCE_CONVERGE_POLLS × 4 ms = 1 s total budget up to UNSCALED_CPUS
    // CPUs, ample for the idle push to move a spinner while
    // keeping the test fast in the common case (PASS fires on the first
    // observed migration).
    let mut converged = false;
    for _ in 0..crate::scaled_bound(BALANCE_CONVERGE_POLLS)
    {
        let seen_other_cpu = BALANCE_OBSERVED_CPU.iter().take(n).any(|slot| {
            let obs = slot.load(Ordering::Relaxed);
            obs != u32::MAX && obs != 0
        });
        if seen_other_cpu
        {
            converged = true;
            break;
        }
        // 4 ms blocking sleep: parent is OFF every run queue (Blocked),
        // so spinners and idle CPUs both make progress unimpeded.
        syscall::thread_sleep(4).ok();
    }

    balance_teardown(&mut triples, n)?;
    if !converged
    {
        return Err("load balancer did not redistribute work off CPU 0");
    }
    Ok(())
}

/// Pinned threads (hard affinity) are NEVER migrated by the load balancer.
///
/// Spawns N pinned threads on CPU 0 and runs the test for a few ticks. Pinned
/// threads are never migrated by the balancer (`core/kernel/docs/scheduler.md`
/// § Load Balancing), so every spinner MUST report CPU 0 throughout the test.
///
/// Requires SMP; skips otherwise.
pub fn load_balancer_skips_pinned(ctx: &TestContext) -> TestResult
{
    let cpus =
        system_info(SystemInfoType::CpuCount as u64).map_err(|_| "system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log("thread::load_balancer_skips_pinned SKIP (requires SMP)");
        return Ok(());
    }
    let n = 4usize.min(BALANCE_MAX_SPINNERS);

    // Pin to CPU 0 AND keep the pin (final affinity == 0).
    let mut triples = balance_spawn_spinners(ctx, n, 0, 0)?;

    // Give the balancer plenty of wallclock time to misbehave. Sleeping
    // blocks the parent, so the spinners and the idle CPUs both run
    // freely while we wait.
    for _ in 0..50
    {
        syscall::thread_sleep(2).ok();
    }

    // Every observation must be CPU 0.
    let violated = BALANCE_OBSERVED_CPU.iter().take(n).any(|slot| {
        let obs = slot.load(Ordering::Relaxed);
        obs != u32::MAX && obs != 0
    });

    balance_teardown(&mut triples, n)?;
    if violated
    {
        return Err("load balancer migrated a hard-pinned thread off its CPU");
    }
    Ok(())
}

// ── Affinity placement tests ──────────────────────────────────────────────────

/// Thread with explicit CPU affinity starts and executes successfully.
///
/// Hard affinity routes a thread to the named CPU via `select_target_cpu`.
/// This test verifies that a thread with affinity set to CPU 1 can start,
/// execute, and signal back to the parent.
///
/// Skips if only one CPU is online (requires SMP).
pub fn affinity_respected(ctx: &TestContext) -> TestResult
{
    // Skip if CPU 1 does not exist.
    let cpus =
        system_info(SystemInfoType::CpuCount as u64).map_err(|_| "system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log("thread::affinity_respected SKIP (requires SMP)");
        return Ok(());
    }

    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification for affinity_respected failed")?;
    let mut child = crate::spawn::new_child(ctx)
        .map_err(|_| "thread::affinity_respected: spawn::new_child failed")?;
    let child_sig = cap_copy(sig, child.cs, RIGHTS_NOTIFY)
        .map_err(|_| "cap_copy for affinity_respected failed")?;

    // Bind to CPU 1 before starting.
    // SAFETY: `STACK_AFFINITY_RESPECTED` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(STACK_AFFINITY_RESPECTED)) };
    // SAFETY: the stack is `STACK_AFFINITY_RESPECTED`, this test's own `ChildStack`,
    // on which no other live thread runs (`ChildStack`'s rule).
    unsafe {
        crate::spawn::configure_and_start_pinned(
            &child,
            affinity_sender_entry,
            stack_top,
            child_sig,
            1,
        )
    }
    .map_err(|_| "thread::affinity_respected: configure_and_start_pinned failed")?;

    // If the thread successfully signals back, affinity routing worked.
    let bits =
        notification_wait(sig).map_err(|_| "notification_wait for affinity_respected failed")?;
    if bits != 0xC1A1
    {
        return Err("affinity thread did not send expected bits (expected 0xC1A1)");
    }

    child
        .delete_thread()
        .map_err(|_| "cap_delete th after affinity_respected failed")?;
    cap_delete(sig).map_err(|_| "cap_delete sig after affinity_respected failed")?;
    child
        .delete_cspace()
        .map_err(|_| "cap_delete cs after affinity_respected failed")?;
    Ok(())
}

/// A thread left at the default affinity (`AFFINITY_ANY`) starts and signals back.
///
/// Placement of an `AFFINITY_ANY` thread follows
/// `core/kernel/docs/scheduler.md` § Thread Assignment and § Soft Affinity; this
/// test does not check which CPU is chosen, only that the thread is enqueued on
/// a valid CPU, runs, and signals `0xBEEF`.
///
/// Skips if only one CPU is online (requires SMP).
pub fn default_affinity_runs(ctx: &TestContext) -> TestResult
{
    // Skip if CPU 1 does not exist.
    let cpus =
        system_info(SystemInfoType::CpuCount as u64).map_err(|_| "system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log("thread::default_affinity_runs SKIP (requires SMP)");
        return Ok(());
    }

    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification for default_affinity_runs failed")?;
    let mut child = crate::spawn::new_child(ctx)
        .map_err(|_| "thread::default_affinity_runs: spawn::new_child failed")?;
    let child_sig = cap_copy(sig, child.cs, RIGHTS_NOTIFY)
        .map_err(|_| "cap_copy for default_affinity_runs failed")?;

    // Do NOT set affinity — leave it at default (AFFINITY_ANY).
    // Placement follows core/kernel/docs/scheduler.md § Thread Assignment.

    // SAFETY: `STACK_DEFAULT_AFFINITY` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(STACK_DEFAULT_AFFINITY)) };
    // SAFETY: the stack is `STACK_DEFAULT_AFFINITY`, this test's own `ChildStack`,
    // on which no other live thread runs (`ChildStack`'s rule).
    unsafe { crate::spawn::configure_and_start(&child, sender_entry, stack_top, child_sig) }
        .map_err(|_| "thread::default_affinity_runs: configure_and_start failed")?;

    // If the thread successfully signals back, default affinity routing worked.
    let bits =
        notification_wait(sig).map_err(|_| "notification_wait for default_affinity_runs failed")?;
    if bits != 0xBEEF
    {
        return Err("default affinity thread did not send expected bits (expected 0xBEEF)");
    }

    child
        .delete_thread()
        .map_err(|_| "cap_delete th after default_affinity_runs failed")?;
    cap_delete(sig).map_err(|_| "cap_delete sig after default_affinity_runs failed")?;
    child
        .delete_cspace()
        .map_err(|_| "cap_delete cs after default_affinity_runs failed")?;
    Ok(())
}

// ── Child thread entry points ─────────────────────────────────────────────────

/// Affinity test sender: sends 0xC1A1 and exits.
///
/// Used by [`affinity_bind_cpu1`] and [`affinity_respected`] — the child is
/// bound to CPU 1 and confirms it ran by notifying back.
extern "C" fn affinity_sender_entry(sig_slot: u64) -> !
{
    notification_send(sig_slot, 0xC1A1).ok();
    thread_exit()
}

/// Sets [`SET_PRIORITY_RAN`] and exits.
extern "C" fn mark_ran_entry(_: u64) -> !
{
    SET_PRIORITY_RAN.store(1, Ordering::Relaxed);
    thread_exit()
}

/// Simple sender: sends 0xBEEF and exits.
extern "C" fn sender_entry(sig_slot: u64) -> !
{
    notification_send(sig_slot, 0xBEEF).ok();
    thread_exit()
}

/// Signals readiness (0x1), then blocks in `notification_wait` on a cap nothing
/// signals, so the thread stays blocked in a syscall until it is deleted.
extern "C" fn blocker_entry(arg: u64) -> !
{
    // `arg` addresses a `BLOCKER_ARGS` entry naming two distinct caps, so the
    // child cannot self-deliver its own readiness send before the parent has
    // registered as the waiter.
    // SAFETY: `arg` is the `BLOCKER_ARGS` entry the parent published before
    // starting this child, unchanged since.
    let BlockerArgs {
        ready: ready_slot,
        block: block_slot,
    } = unsafe { crate::spawn::child_args(arg) };
    notification_send(ready_slot, 0x1).ok();
    notification_wait(block_slot).ok();
    thread_exit()
}

/// Reports the current CPU id back through the notification value and exits.
///
/// Used by [`affinity_migrate_ready_queued`] — the child is queued on one
/// CPU, then migrated by the parent via `thread_set_affinity`. The CPU id
/// reported here MUST be the post-migration CPU.
///
/// The CPU id is encoded as `1u64 << cpu` (one bit per CPU) rather than
/// the raw integer. Raw encoding fails when `cpu == 0`: `notification_send`
/// rejects zero-bit sends with `InvalidArgument` (see
/// `sys_notification_send` in `core/kernel/src/syscall/ipc.rs`), the child silently exits,
/// and the parent sees only its `notification_wait_timeout` expiry. The
/// bit-per-CPU encoding is always non-zero for any valid CPU id, so the wake
/// always lands; a stale-CPU run fails as "Ready-thread migration did not
/// land on CPU 1" instead of as a timeout.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a CPU id fits in u32, and the `u64::MAX` fallback only feeds `wrapping_shl`, which \
              masks the count modulo 64 anyway"
)]
extern "C" fn report_cpu_entry(sig_slot: u64) -> !
{
    let cpu = system_info(SystemInfoType::CurrentCpu as u64).unwrap_or(u64::MAX);
    // `wrapping_shl` masks the shift count modulo the type width (64),
    // keeping the result non-zero (and therefore acceptable to
    // `notification_send`) even on the defensive `u64::MAX` fallback above —
    // a plain `1u64 << cpu` would shift-overflow and panic in debug.
    notification_send(sig_slot, 1u64.wrapping_shl(cpu as u32)).ok();
    thread_exit()
}

/// Spinner used by the load-balancer tests.
///
/// `arg` addresses a [`BALANCE_ARGS`] entry naming the spinner's index and its
/// exit notification cap. On every iteration the spinner publishes the
/// current CPU id into the per-index slot of [`BALANCE_OBSERVED_CPU`]. When
/// [`BALANCE_SHOULD_EXIT`] is set, the spinner sends `0xC0FE` on its
/// notification cap and exits.
#[expect(clippy::cast_possible_truncation, reason = "CPU ids fit in u32")]
extern "C" fn balance_spinner_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the `BALANCE_ARGS` entry the parent published before
    // starting this spinner, unchanged since.
    let BalanceArgs { idx, sig: sig_slot } = unsafe { crate::spawn::child_args(arg) };
    loop
    {
        let cpu = system_info(SystemInfoType::CurrentCpu as u64).unwrap_or(u64::MAX) as u32;
        if let Some(observed) = BALANCE_OBSERVED_CPU.get(idx)
        {
            observed.store(cpu, Ordering::Relaxed);
        }
        if BALANCE_SHOULD_EXIT.load(Ordering::Relaxed) != 0
        {
            notification_send(sig_slot, 0xC0FE).ok();
            thread_exit();
        }
        for _ in 0..64
        {
            core::hint::spin_loop();
        }
    }
}

/// Tight `CurrentCpu` observation loop used by [`affinity_migrate_running`] and
/// [`set_priority_changes_the_order_on_another_cpu`].
///
/// Publishes the latest observed CPU id into [`MIGRATE_OBSERVED_CPU`] on
/// every iteration. Exits when [`MIGRATE_SHOULD_EXIT`] is set, notifying
/// the parent first so it can complete `notification_wait`.
#[expect(
    clippy::cast_possible_truncation,
    reason = "CPU ids fit comfortably in u32"
)]
extern "C" fn migrate_spinner_entry(sig_slot: u64) -> !
{
    loop
    {
        let cpu = system_info(SystemInfoType::CurrentCpu as u64).unwrap_or(u64::MAX) as u32;
        MIGRATE_OBSERVED_CPU.store(cpu, Ordering::Relaxed);
        if MIGRATE_SHOULD_EXIT.load(Ordering::Relaxed) != 0
        {
            notification_send(sig_slot, 0xC0FE).ok();
            thread_exit();
        }
        // Tiny back-off so the parent gets a chance to run between observations.
        for _ in 0..32
        {
            core::hint::spin_loop();
        }
    }
}

// ── SYS_THREAD_SLEEP ─────────────────────────────────────────────────────────

/// `thread_sleep(50)` blocks the caller for at least ~40 ms wall clock
/// (slack to absorb timer granularity on slow VMs).
pub fn sleep_blocks_ms(_ctx: &TestContext) -> TestResult
{
    let t0 = system_info(SystemInfoType::ElapsedUs as u64)
        .map_err(|_| "thread::sleep_blocks_ms: system_info(ElapsedUs) before failed")?;
    thread_sleep(50).map_err(|_| "thread::sleep_blocks_ms: thread_sleep(50) failed")?;
    let t1 = system_info(SystemInfoType::ElapsedUs as u64)
        .map_err(|_| "thread::sleep_blocks_ms: system_info(ElapsedUs) after failed")?;
    let elapsed_us = t1.wrapping_sub(t0);
    if elapsed_us < 40_000
    {
        return Err("thread::sleep_blocks_ms: returned earlier than requested timeout");
    }
    Ok(())
}

/// `thread_sleep(0)` returns `Ok(())` at once, without blocking:
/// [`ZERO_SLEEPS`] calls in a row take less than half as many timer ticks
/// (1 ms each), where calls that each waited for the next tick would take about
/// one tick each.
pub fn sleep_zero_is_noop(_ctx: &TestContext) -> TestResult
{
    let t0 = system_info(SystemInfoType::ElapsedUs as u64)
        .map_err(|_| "thread::sleep_zero_is_noop: system_info(ElapsedUs) before failed")?;
    for _ in 0..ZERO_SLEEPS
    {
        thread_sleep(0)
            .map_err(|_| "thread::sleep_zero_is_noop: thread_sleep(0) returned error")?;
    }
    let t1 = system_info(SystemInfoType::ElapsedUs as u64)
        .map_err(|_| "thread::sleep_zero_is_noop: system_info(ElapsedUs) after failed")?;
    if t1.wrapping_sub(t0) >= ZERO_SLEEPS * 1000 / 2
    {
        return Err("thread::sleep_zero_is_noop: thread_sleep(0) blocked");
    }
    Ok(())
}

/// The `thread_sleep(0)` calls [`sleep_zero_is_noop`] makes: enough that sleeps
/// that each waited for the next 1 ms tick would take about a second.
const ZERO_SLEEPS: u64 = 1000;

// ── SYS_CAP_BIND_DEATH ─────────────────────────────────────────────

/// Stack for the child of [`bind_death_fires_on_exit`].
static mut BIND_NOTIF_STACK: crate::ChildStack = crate::ChildStack::ZERO;

/// Child that exits immediately so its bound `EventQueue` receives the
/// thread-death payload.
extern "C" fn bind_notif_exit_entry(_arg: u64) -> !
{
    thread_exit()
}

/// `cap_bind_death(child, eq, correlator)` causes a death entry
/// carrying the full `u64` `correlator` to be posted to `eq` when the child
/// thread exits, delivered straight to the receiver blocked on `eq`.
pub fn bind_death_fires_on_exit(ctx: &TestContext) -> TestResult
{
    // Bits in both halves: a correlator truncated to 32 bits, or a tag word
    // lost on the blocked-receiver handoff, fails the compare.
    const CORRELATOR: u64 = 0xCAFE_0000_0000_CAFE;

    let eq = syscall::event_queue_create_observed(ctx.memory_base, 4, 1)
        .map_err(|_| "thread::bind_death_fires_on_exit: event_queue_create failed")?;

    let mut child = crate::spawn::new_child(ctx)
        .map_err(|_| "thread::bind_death_fires_on_exit: spawn::new_child failed")?;

    // Bind BEFORE the child starts so the observer is registered when the
    // thread first becomes Exited.
    cap_bind_death(child.th, eq, CORRELATOR)
        .map_err(|_| "thread::bind_death_fires_on_exit: cap_bind_death failed")?;

    // SAFETY: `BIND_NOTIF_STACK` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { crate::ChildStack::top(core::ptr::addr_of!(BIND_NOTIF_STACK)) };
    // SAFETY: the stack is `BIND_NOTIF_STACK`, this test's own `ChildStack`,
    // on which no other live thread runs (`ChildStack`'s rule).
    unsafe { crate::spawn::configure_and_start(&child, bind_notif_exit_entry, stack_top, 0) }
        .map_err(|_| "thread::bind_death_fires_on_exit: configure_and_start failed")?;

    // Block until the death notification arrives.
    let entry = syscall::event_recv_entry(eq, 0)
        .map_err(|_| "thread::bind_death_fires_on_exit: event_recv failed")?;

    // Entry layout: core/kernel/docs/syscalls.md § SYS_CAP_BIND_DEATH.
    let death = syscall::DeathEvent::from_entry(entry);
    if death.correlator != CORRELATOR || death.exit_reason != 0
    {
        return Err("thread::bind_death_fires_on_exit: wrong correlator on death payload");
    }

    child.delete_thread().ok();
    child.delete_cspace().ok();
    cap_delete(eq).ok();
    Ok(())
}

/// Death-observer bindings are funded by the observing queue's node pool:
/// one thread takes more bindings than the former fixed per-thread ceiling of
/// four, every one fires exactly once, a bind beyond a queue's nodes returns
/// `OutOfMemory`, and destroying the bound thread returns its nodes for a new
/// binding. Fails if the kernel still caps observers per thread, drops or
/// repeats a post from a chained node, over-commits a pool, or leaks a node at
/// teardown.
pub fn bind_death_nodes_come_from_the_queue(ctx: &TestContext) -> TestResult
{
    const NODES: u32 = 6;
    let eq = syscall::event_queue_create_observed(ctx.memory_base, 8, NODES)
        .map_err(|_| "thread::bind_nodes: event_queue_create failed")?;
    let result = bind_nodes_on(ctx, eq, NODES);
    cap_delete(eq).ok();
    result
}

/// Body of [`bind_death_nodes_come_from_the_queue`] on `eq`, a queue
/// of capacity 8 with `nodes` observer nodes.
fn bind_nodes_on(ctx: &TestContext, eq: u64, nodes: u32) -> TestResult
{
    let mut child =
        crate::spawn::new_child(ctx).map_err(|_| "thread::bind_nodes: spawn::new_child failed")?;
    for i in 0..u64::from(nodes)
    {
        cap_bind_death(child.th, eq, 0x0B5E_0000_0000_0000 | i)
            .map_err(|_| "thread::bind_nodes: a bind within the pool failed")?;
    }
    if cap_bind_death(child.th, eq, 0) != Err(SyscallError::OutOfMemory as i64)
    {
        return Err("thread::bind_nodes: a bind past the pool did not return OutOfMemory");
    }

    // SAFETY: `BIND_NOTIF_STACK` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { crate::ChildStack::top(core::ptr::addr_of!(BIND_NOTIF_STACK)) };
    // SAFETY: the stack is `BIND_NOTIF_STACK`, which this test and
    // `bind_death_fires_on_exit` use one at a time, each receiving its
    // child's death entry before returning; the kernel posts it after the
    // child's `Exited` commit, past which the child never runs on the stack
    // again, so no other live thread runs on it.
    unsafe { crate::spawn::configure_and_start(&child, bind_notif_exit_entry, stack_top, 0) }
        .map_err(|_| "thread::bind_nodes: configure_and_start failed")?;

    // Every chained node posted once, its own correlator, a clean exit. The
    // exit path walks the observer chain after it commits `Exited`, so each
    // entry is awaited, bounded, rather than read once the thread is `Exited`.
    let bound_ms = crate::scaled_bound(2000);
    let mut seen = 0u64;
    for _ in 0..nodes
    {
        let entry = syscall::event_recv_entry(eq, bound_ms)
            .map_err(|_| "thread::bind_nodes: a chained observer posted nothing")?;
        let death = syscall::DeathEvent::from_entry(entry);
        let i = death.correlator ^ 0x0B5E_0000_0000_0000;
        if i >= u64::from(nodes) || death.exit_reason != 0 || seen & (1 << i) != 0
        {
            return Err("thread::bind_nodes: wrong or duplicate death entry");
        }
        seen |= 1 << i;
    }

    // Destroying the thread returns its nodes: a fresh thread binds again.
    // The teardown waits until the thread runs on no CPU, so its walk has
    // ended: an entry still queued is a post beyond one per node.
    let deleted = child.delete_thread();
    child.delete_cspace().ok();
    if deleted.is_ok() && syscall::event_try_recv(eq) != Err(SyscallError::WouldBlock as i64)
    {
        return Err("thread::bind_nodes: a chained observer posted more than once");
    }
    let mut next = crate::spawn::new_child(ctx)
        .map_err(|_| "thread::bind_nodes: spawn::new_child (second) failed")?;
    let rebound = cap_bind_death(next.th, eq, 1);
    next.delete_thread().ok();
    next.delete_cspace().ok();
    rebound.map_err(|_| "thread::bind_nodes: teardown did not return the nodes to the pool")
}

/// `cap_bind_death` with a null thread cap must return
/// `InvalidCapability`.
pub fn bind_death_invalid_cap_err(_ctx: &TestContext) -> TestResult
{
    let err = cap_bind_death(0, 0, 0);
    if err != Err(SyscallError::InvalidCapability as i64)
    {
        return Err("thread::bind_death_invalid_cap_err: did not return InvalidCapability");
    }
    Ok(())
}

/// `thread_configure` rejects an entry point outside the user half with
/// `InvalidArgument`, and a stack or TLS base outside it as the architecture
/// says ([`crate::arch::NON_USER_STACK_AND_TLS_REFUSED`]).
pub fn configure_non_user_address_err(ctx: &TestContext) -> TestResult
{
    /// At or above the user top in every supported paging mode (RISC-V Sv57's is
    /// `1 << 56`), and non-canonical under x86-64 4-level paging.
    const NON_CANONICAL: u64 = 1 << 56;
    /// In the upper half: outside user space in every supported paging mode.
    const UPPER_HALF: u64 = 1 << 63;

    let mut child = crate::spawn::new_child(ctx)
        .map_err(|_| "thread::configure_non_user_address_err: spawn::new_child failed")?;
    // SAFETY: `STACK_CONFIGURE_NON_USER` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(STACK_CONFIGURE_NON_USER)) };
    let entry = blocker_entry as *const () as u64;

    let cases = [
        (
            // SAFETY: the thread is never started.
            unsafe { thread_configure(child.th, UPPER_HALF, stack_top, 0) },
            "upper-half entry",
            true,
        ),
        (
            // SAFETY: the thread is never started.
            unsafe { thread_configure(child.th, NON_CANONICAL, stack_top, 0) },
            "non-canonical entry",
            true,
        ),
        (
            // SAFETY: the thread is never started.
            unsafe { thread_configure(child.th, entry, UPPER_HALF, 0) },
            "upper-half stack",
            crate::arch::NON_USER_STACK_AND_TLS_REFUSED,
        ),
        (
            // SAFETY: the thread is never started.
            unsafe {
                syscall::thread_configure_with_tls(child.th, entry, stack_top, 0, NON_CANONICAL)
            },
            "non-canonical TLS base",
            crate::arch::NON_USER_STACK_AND_TLS_REFUSED,
        ),
    ];

    child
        .delete_thread()
        .map_err(|_| "cap_delete th after configure_non_user_address_err failed")?;
    child
        .delete_cspace()
        .map_err(|_| "cap_delete cs after configure_non_user_address_err failed")?;

    for (result, case, refused) in cases
    {
        let expected = if refused
        {
            Err(SyscallError::InvalidArgument as i64)
        }
        else
        {
            Ok(())
        };
        if result != expected
        {
            crate::log("thread::configure_non_user_address_err: wrong result for:");
            crate::log(case);
            return Err("thread_configure with a non-user address was admitted or refused wrongly");
        }
    }
    Ok(())
}
