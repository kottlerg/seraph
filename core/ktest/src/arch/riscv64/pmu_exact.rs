// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/arch/riscv64/pmu_exact.rs

//! Tier I (`icount::pmu_exact`): a bound `Instructions` counter in user mode counts exactly the
//! user-mode instructions its CPU retires, under icount
//! (core/kernel/docs/perfmon.md § What a value means, § Testing).
//!
//! The case pins this thread to [`CPU`], configures one `Instructions` counter
//! in `PmuMode::User` there, binds itself, and reads the counter around two
//! windows. Each window is one inline-assembly block whose every instruction
//! between the two reads is written out, so the user-mode instructions it
//! retires are known exactly:
//!
//! - **Solo** ([`solo_window`]): a loop of [`SOLO_LOOPS`] iterations, then
//!   [`SOLO_CALLS`] `SYS_SYSTEM_INFO` calls. No other user thread exists on the
//!   CPU, so the count excludes another thread's work by having none.
//! - **Switch** ([`switch_window`]): this thread wakes a child parked on the
//!   same CPU and waits for it; the child, bound too, runs a loop of
//!   [`SWITCH_LOOPS`] iterations and wakes this thread. The count includes the
//!   child's user-mode instructions, since a counter counts every thread its CPU
//!   runs, and none of the kernel's two switches.
//!
//! At one CPU each count is held to its window's instructions within the
//! margin [`Window::margin`] derives; at more than one, where QEMU's icount is
//! shared by the vCPUs and a count also takes the other vCPUs' instructions
//! (docs/testing.md § Benchmarks), only from below.
//!
//! The case is riscv64's: x86-64 under QEMU's TCG has no counters (CPUID 0AH
//! reads zero; core/kernel/docs/perfmon.md § Testing). A hart with none fails
//! it, since QEMU's `virt` harts have Sscofpmf.

use core::sync::atomic::{AtomicU64, Ordering};

use pmu::client::Pmu;
use pmu::{PmuEvent, PmuMode};
use syscall::{cap_copy, cap_create_notification, cap_delete, thread_set_affinity, thread_sleep};
use syscall_abi::{
    RIGHTS_NTF_NOTIFY, RIGHTS_NTF_WAIT, SYS_NOTIFICATION_SEND, SYS_NOTIFICATION_WAIT,
    SYS_SYSTEM_INFO, SYS_THREAD_EXIT, SyscallError, SystemInfoType,
};

use crate::ChildStack;
use crate::{TestContext, TestResult};

/// The CPU the case measures on.
const CPU: u32 = 0;

/// The affinity that names no CPU.
const AFFINITY_ANY: u32 = u32::MAX;

/// Iterations of the solo window's loop, two instructions each.
const SOLO_LOOPS: u64 = 100_000;

/// `SYS_SYSTEM_INFO` calls of the solo window, five user-mode instructions
/// each.
const SOLO_CALLS: u64 = 1_000;

/// Iterations of the switch window child's loop, two instructions each.
const SWITCH_LOOPS: u64 = 100_000;

/// The kernel's register saves and restores on one trap, `trap_entry`'s 31
/// general-purpose stores and 31 loads (core/kernel/src/arch/riscv64/interrupts.rs):
/// the fewest kernel-mode instructions one `ecall` adds to a counter that
/// counts kernel mode.
const KERNEL_PER_TRAP_MIN: u64 = 62;

/// How long this thread sleeps so that the child, the only other thread on
/// the CPU, runs to its wait and parks.
const PARK_MS: u64 = 1;

/// How long this thread waits for the child's wake in the switch window,
/// in milliseconds; at most 2047, the immediate of one `li`.
const SWITCH_WAIT_MS: u64 = 2000;

/// Poll bound for the child's exit, through [`crate::scaled_polls`].
const MAX_POLLS: u32 = 2000;

/// The child's slot of the notification it waits on.
static CHILD_GO: AtomicU64 = AtomicU64::new(0);

/// The child's slot of the notification it wakes this thread with.
static CHILD_DONE: AtomicU64 = AtomicU64::new(0);

static mut SWITCH_STACK: ChildStack = ChildStack::ZERO;

/// The solo and switch windows on [`CPU`].
pub fn run(ctx: &TestContext) -> TestResult
{
    if ctx.pmu_control_cap == 0
    {
        return Err("icount::pmu_exact: no PmuControl capability in the initial cap set");
    }
    let pmu = Pmu::new(ctx.pmu_control_cap);
    let info = match pmu.info()
    {
        Ok(info) => info,
        Err(code) if code == SyscallError::NotSupported as i64 =>
        {
            return Err("icount::pmu_exact: CAP_INFO_PMU_COUNTERS reports no counters on riscv64");
        }
        Err(_) => return Err("icount::pmu_exact: CAP_INFO_PMU_COUNTERS failed"),
    };
    if !info.supports(PmuEvent::Instructions)
    {
        return Err("icount::pmu_exact: the CPU does not count Instructions");
    }
    let cpus = syscall::system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "icount::pmu_exact: system_info(CpuCount) failed")?;

    thread_set_affinity(ctx.thread_cap, CPU)
        .map_err(|_| "icount::pmu_exact: thread_set_affinity failed")?;
    syscall::thread_yield().map_err(|_| "icount::pmu_exact: thread_yield failed")?;
    let bound = if cpus == 1
    {
        Bound::Exact
    }
    else
    {
        Bound::Floor
    };
    let result = measure(ctx, pmu, bound);
    // Teardown on every path: this thread's grant, the counters, the affinity.
    pmu.unbind(ctx.thread_cap).ok();
    let released = pmu.release();
    let restored = thread_set_affinity(ctx.thread_cap, AFFINITY_ANY);
    result?;
    released.map_err(|_| "icount::pmu_exact: release of the counters failed")?;
    restored.map_err(|_| "icount::pmu_exact: restoring this thread's affinity failed")?;
    Ok(())
}

/// What a window's count is held to.
#[derive(Clone, Copy)]
enum Bound
{
    /// At one CPU: within the window's margin.
    Exact,
    /// At more than one: at least its low end.
    Floor,
}

/// Configure and bind the counter, then measure both windows.
fn measure(ctx: &TestContext, pmu: Pmu, bound: Bound) -> TestResult
{
    let counters = pmu
        .configure(&[PmuEvent::Instructions], PmuMode::User)
        .map_err(|_| "icount::pmu_exact: configure of Instructions failed")?;
    let handle = counters
        .handles()
        .first()
        .copied()
        .ok_or("icount::pmu_exact: configure returned no handle")?;
    pmu.bind(ctx.thread_cap)
        .map_err(|_| "icount::pmu_exact: bind of this thread failed")?;

    let solo = solo_window(handle).ok_or("icount::pmu_exact: the read handle names no counter")?;
    let solo = SOLO.check(solo, bound);
    // The switch window runs whatever the solo window found, so a failing
    // boot logs both counts.
    let switch = switch(ctx, pmu, handle).and_then(|count| SWITCH.check(count, bound));
    solo?;
    switch
}

/// The solo window: the loop's two instructions per iteration and each call's
/// five (`li`, `li`, `ecall`, `addi`, `bnez`).
const SOLO: Window = Window {
    name: "solo",
    instructions: 2 * SOLO_LOOPS + 5 * SOLO_CALLS,
    tail: 0,
    calls: SOLO_CALLS,
};

/// The switch window: this thread's eight (`li`, `mv`, `li`, `ecall` for the
/// wake and for the wait), the child's loop and its four for its wake; then
/// the child's two for its exit (`li`, `ecall`), which run inside the window
/// only when its wake does not switch back to this thread at once. Its
/// `ecall`s: this thread's two, the child's wake and its exit.
const SWITCH: Window = Window {
    name: "switch",
    instructions: 8 + 2 * SWITCH_LOOPS + 4,
    tail: 2,
    calls: 4,
};

// Each window's margin is smaller than the kernel-mode instructions its
// `ecall`s alone would add to a counter that counted kernel mode.
const _: () = assert!(SOLO.margin() + SOLO.tail < KERNEL_PER_TRAP_MIN * SOLO.calls);
const _: () = assert!(SWITCH.margin() + SWITCH.tail < KERNEL_PER_TRAP_MIN * (SWITCH.calls - 1));

// The switch window's margin is smaller than the child's loop, which a counter
// that stopped, restarted or was kept per thread across the switch would lose.
const _: () = assert!(SWITCH.margin() + SWITCH.tail < 2 * SWITCH_LOOPS);

/// A window's user-mode instructions and its margin.
struct Window
{
    name: &'static str,
    /// The user-mode instructions every run of the window retires between the
    /// two counter reads.
    instructions: u64,
    /// The instructions it may retire there besides.
    tail: u64,
    /// The `ecall`s retired in the window, each a change of privilege mode
    /// out of user mode and back.
    calls: u64,
}

impl Window
{
    /// The margin: one instruction for each of the two reads and for each
    /// `ecall`. An instruction at which the hart changes privilege mode, or
    /// that reads the counter, is counted on one side of that change or of
    /// that read, which the window's assembly does not fix.
    ///
    /// It excludes kernel-mode instructions: counting them would add at least
    /// [`KERNEL_PER_TRAP_MIN`] per `ecall`, more than the margin (the const
    /// assertions above; the solo window's 1000 `SYS_SYSTEM_INFO` calls add at
    /// least 62000 against a margin of 1002, and the switch window adds two
    /// context switches besides). It includes the user-mode work of every
    /// thread the CPU runs in the window (core/kernel/docs/perfmon.md § What a
    /// value means): the switch window's child, whose loop is 200000 of its
    /// instructions.
    const fn margin(&self) -> u64
    {
        self.calls.saturating_add(2)
    }

    /// Hold `count` to the window as `bound` says, logging it.
    fn check(&self, count: u64, bound: Bound) -> TestResult
    {
        let low = self.instructions.saturating_sub(self.margin());
        let high = self
            .instructions
            .saturating_add(self.tail)
            .saturating_add(self.margin());
        crate::log_args(format_args!(
            "icount::pmu_exact {} window count={count} low={low} high={high}",
            self.name
        ));
        let within = match bound
        {
            Bound::Exact => (low..=high).contains(&count),
            Bound::Floor => count >= low,
        };
        if !within
        {
            return Err("icount::pmu_exact: a window's count is outside its margin");
        }
        Ok(())
    }
}

/// Read counter `handle` (its CSR offset from `cycle`, 3 to 31) around the
/// solo window: its count, or `None` for a handle no counter CSR has.
fn solo_window(handle: u8) -> Option<u64>
{
    macro_rules! window {
        ($($n:literal),*) => {
            match handle
            {
                $($n => {
                    let start: u64;
                    let end: u64;
                    // SAFETY: the block reads counter $n, which the caller's
                    // grant lets user mode read, counts two registers down to
                    // zero, and makes `SYS_SYSTEM_INFO` calls, which take no
                    // pointer and change no mapping; the kernel preserves every
                    // register across an `ecall` but a0 and a1, which with a7
                    // are declared clobbered.
                    unsafe {
                        core::arch::asm!(
                            concat!("csrr {start}, hpmcounter", $n),
                            "2:",
                            "addi {loops}, {loops}, -1",
                            "bnez {loops}, 2b",
                            "3:",
                            "li a7, {nr}",
                            "li a0, {which}",
                            "ecall",
                            "addi {calls}, {calls}, -1",
                            "bnez {calls}, 3b",
                            concat!("csrr {end}, hpmcounter", $n),
                            start = out(reg) start,
                            end = lateout(reg) end,
                            loops = inout(reg) SOLO_LOOPS => _,
                            calls = inout(reg) SOLO_CALLS => _,
                            nr = const SYS_SYSTEM_INFO,
                            which = const SystemInfoType::CurrentCpu as u64,
                            out("a0") _,
                            out("a1") _,
                            out("a7") _,
                            options(nostack),
                        );
                    }
                    Some(end.wrapping_sub(start))
                })*
                _ => None,
            }
        };
    }
    window!(
        3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
        27, 28, 29, 30, 31
    )
}

/// Set up the child of the switch window, parked in its wait on this CPU, run
/// the window, and reap the child: the window's count.
fn switch(ctx: &TestContext, pmu: Pmu, handle: u8) -> Result<u64, &'static str>
{
    let go = cap_create_notification(ctx.memory_base)
        .map_err(|_| "icount::pmu_exact: cap_create_notification failed")?;
    let Ok(done) = cap_create_notification(ctx.memory_base)
    else
    {
        cap_delete(go).ok();
        return Err("icount::pmu_exact: cap_create_notification failed");
    };
    let result = (|| {
        let mut child = crate::spawn::new_child(ctx)
            .map_err(|_| "icount::pmu_exact: spawn::new_child failed")?;
        let child_go = cap_copy(go, child.cs, RIGHTS_NTF_WAIT)
            .map_err(|_| "icount::pmu_exact: cap_copy into the child failed")?;
        let child_done = cap_copy(done, child.cs, RIGHTS_NTF_NOTIFY)
            .map_err(|_| "icount::pmu_exact: cap_copy into the child failed")?;
        CHILD_GO.store(child_go, Ordering::Release);
        CHILD_DONE.store(child_done, Ordering::Release);
        pmu.bind(child.th)
            .map_err(|_| "icount::pmu_exact: bind of the child failed")?;
        // SAFETY: `SWITCH_STACK` is a static stack, reached only through `addr_of!`.
        let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(SWITCH_STACK)) };
        // SAFETY: the stack is `SWITCH_STACK`, this case's own `ChildStack`, on
        // which no other live thread runs: the one child runs here and is reaped
        // below.
        unsafe {
            crate::spawn::configure_and_start_pinned(&child, switch_child, stack_top, 0, CPU)
        }
        .map_err(|_| "icount::pmu_exact: configure_and_start_pinned failed")?;
        // The child, created below this thread's priority and the only other
        // thread on the CPU, runs while this one sleeps, and parks in its wait.
        thread_sleep(PARK_MS).map_err(|_| "icount::pmu_exact: thread_sleep failed")?;

        let window = switch_window(handle, go, done);

        let exited = crate::spawn::wait_until_exited(child.th, crate::scaled_polls(MAX_POLLS));
        child.delete_thread().ok();
        child.delete_cspace().ok();
        let (count, woken) = window.ok_or("icount::pmu_exact: the read handle names no counter")?;
        if !woken
        {
            return Err("icount::pmu_exact: the child did not wake this thread");
        }
        exited.map_err(|_| "icount::pmu_exact: the child did not exit")?;
        Ok(count)
    })();
    cap_delete(done).ok();
    cap_delete(go).ok();
    result
}

/// Read counter `handle` around the switch window: wake `go`, then wait on
/// `done` for at most [`SWITCH_WAIT_MS`]. Its count and whether the wait was
/// woken, or `None` for a handle no counter CSR has.
fn switch_window(handle: u8, go: u64, done: u64) -> Option<(u64, bool)>
{
    macro_rules! window {
        ($($n:literal),*) => {
            match handle
            {
                $($n => {
                    let start: u64;
                    let end: u64;
                    let status: i64;
                    let bits: u64;
                    // SAFETY: the block reads counter $n, which the caller's
                    // grant lets user mode read, and makes a notification send
                    // and a bounded notification wait, which take no pointer
                    // and change no mapping; the kernel preserves every
                    // register across an `ecall` but a0 and a1, which with a7
                    // are declared as outputs or clobbered. a0 and a1 are
                    // `out`, not `lateout`, since the block writes them before
                    // it reads `done`: no input may share them.
                    unsafe {
                        core::arch::asm!(
                            concat!("csrr {start}, hpmcounter", $n),
                            "li a7, {send}",
                            "mv a0, {go}",
                            "li a1, 1",
                            "ecall",
                            "li a7, {wait}",
                            "mv a0, {done}",
                            "li a1, {timeout}",
                            "ecall",
                            concat!("csrr {end}, hpmcounter", $n),
                            start = out(reg) start,
                            end = lateout(reg) end,
                            go = in(reg) go,
                            done = in(reg) done,
                            send = const SYS_NOTIFICATION_SEND,
                            wait = const SYS_NOTIFICATION_WAIT,
                            timeout = const SWITCH_WAIT_MS,
                            out("a0") status,
                            out("a1") bits,
                            out("a7") _,
                            options(nostack),
                        );
                    }
                    Some((end.wrapping_sub(start), status == 0 && bits != 0))
                })*
                _ => None,
            }
        };
    }
    window!(
        3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
        27, 28, 29, 30, 31
    )
}

/// The switch window's child: park in a wait on its `go` slot, then run
/// [`SWITCH_LOOPS`] iterations, wake its `done` slot and exit. Every
/// instruction after the wait's `ecall` is in the assembly, so the window
/// counts a known number of them.
extern "C" fn switch_child(_arg: u64) -> !
{
    let go = CHILD_GO.load(Ordering::Acquire);
    let done = CHILD_DONE.load(Ordering::Acquire);
    // SAFETY: the block makes a notification wait and a notification send,
    // which take no pointer and change no mapping, and exits the thread; its
    // operands are in t0 to t2, which no instruction of it but the loop's
    // writes, and which the kernel preserves across an `ecall`.
    unsafe {
        core::arch::asm!(
            "li a7, {wait}",
            "mv a0, t1",
            "li a1, 0",
            "ecall",
            "2:",
            "addi t0, t0, -1",
            "bnez t0, 2b",
            "li a7, {send}",
            "mv a0, t2",
            "li a1, 1",
            "ecall",
            "li a7, {exit}",
            "ecall",
            wait = const SYS_NOTIFICATION_WAIT,
            send = const SYS_NOTIFICATION_SEND,
            exit = const SYS_THREAD_EXIT,
            in("t0") SWITCH_LOOPS,
            in("t1") go,
            in("t2") done,
            options(noreturn, nostack),
        );
    }
}
