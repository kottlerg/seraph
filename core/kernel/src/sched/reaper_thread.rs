// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/reaper_thread.rs

//! The reaper's thread: the one kernel thread besides the idle threads.
//!
//! It runs [`crate::cap::reaper::run`], which tears down the objects handed to
//! it. To the scheduler it is a fair thread like any service's: it is queued,
//! balanced and pulled between CPUs, preempted at its slice's end and charged
//! for its time. It differs from a user thread in three ways:
//!
//! - It never returns to user mode, so nothing it owes a CPU is done at a
//!   return. It runs with interrupts masked, as a syscall does, and gives up
//!   its CPU itself, at each interrupt window of a teardown
//!   ([`yield_if_outranked`]) and when its queue is empty.
//! - It is bound to no address space and no `CSpace`, has no trap frame, no
//!   extended state and no I/O permission table: every such pointer in its TCB
//!   is null, as an idle thread's is, so no object's teardown stops it.
//! - No capability names it. It is never freed, held, or given another
//!   priority or affinity. It is on the thread registry, for the watchdog's
//!   dump.
//!
//! Design: [scheduling-internals.md](../../docs/scheduling-internals.md)
//! § Reaper Thread.

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicU64, Ordering};

use super::thread::{ThreadControlBlock, ThreadState};
use super::{idle_shadow_pages, idle_tcb, kernel_stack_floor};
use crate::arch::current::{context, shadow_stack};
use crate::mm::BuddyAllocator;

/// The reaper's level: the middle of the fair range, at which a service is
/// spawned by default (`shared/ipc`'s `sched_policy::DEFAULT_SPAWN_PRIORITY`),
/// so what clients leave to it takes one service's share of a contended CPU.
/// A tuning value; it bounds no capacity.
const PRIORITY: u8 = 10;
const _: () = assert!(super::is_fair_level(PRIORITY));

/// The reaper's TCB, a static: the reaper is never freed.
struct Tcb(UnsafeCell<MaybeUninit<ThreadControlBlock>>);

// SAFETY: `start` writes the TCB once on the single boot thread; from then on
// the scheduler reaches it by pointer, under the rules of every TCB.
unsafe impl Sync for Tcb {}

static TCB: Tcb = Tcb(UnsafeCell::new(MaybeUninit::uninit()));

/// The top of the reaper's kernel stack, which Phase 4 allocates; 0 before.
static STACK_TOP: AtomicU64 = AtomicU64::new(0);

/// The reaper's TCB, valid from [`start`] on.
fn tcb() -> *mut ThreadControlBlock
{
    TCB.0.get().cast()
}

/// The shadow-stack page of the reaper's stack block, a direct-map address.
fn shadow_page(stack_top: u64) -> u64
{
    idle_shadow_pages(stack_top, 1)
}

/// Allocate the reaper's kernel stack and, with shadow stacks on, its shadow
/// stack. Halts on buddy exhaustion.
///
/// # Safety
/// Phase 4, on the boot CPU, once, before the buddy is sealed.
pub(super) unsafe fn init_storage(allocator: &mut BuddyAllocator)
{
    let lay_out = |page| {
        // SAFETY: `alloc_boot_stack` gives the block's own page, still ordinary
        // memory. The stack is the one `shadow_stack::idle_stack` names in
        // `start`.
        let _ = unsafe { shadow_stack::init_stack(page, entry as *const () as u64) };
    };
    // SAFETY: the caller's contract; the block's spare holds a CPU's
    // shadow-stack pages (`init_per_cpu_storage`), and so this one.
    let top = unsafe { super::alloc_boot_stack(allocator, 1, lay_out) };
    STACK_TOP.store(top, Ordering::Relaxed);
}

/// Build the reaper's thread and queue it on the boot CPU, where it first runs
/// when init, which outranks it, waits, or on the CPU that pulls it first.
///
/// # Safety
/// Phase 9, on the single boot thread, once, before `sched::enter`.
pub unsafe fn start()
{
    let stack_top = STACK_TOP.load(Ordering::Relaxed);
    let mut saved_state = context::new_state(
        entry as *const () as u64,
        stack_top,
        0,
        crate::arch::ThreadKind::Kernel,
    );
    context::set_stack_floor(&mut saved_state, kernel_stack_floor(stack_top));
    if shadow_stack::enabled()
    {
        context::set_shadow_stack(
            &mut saved_state,
            shadow_stack::idle_stack(shadow_page(stack_top)),
        );
    }
    let tcb = tcb();
    // SAFETY: the static is this function's alone until the thread is queued.
    unsafe { tcb.write(idle_tcb(0, stack_top)) };
    // SAFETY: as above; the reference ends before the thread is queued.
    let built = unsafe { &mut *tcb };
    built.state = ThreadState::Ready;
    *built.priority.get_mut() = PRIORITY;
    built.slice_remaining = super::quantum_ticks(PRIORITY);
    built.cpu_affinity = super::AFFINITY_ANY;
    *built.dispatched.get_mut() = false;
    built.saved_state = saved_state;
    // SAFETY: a fresh TCB on no registry list, whose `registry_cpu` is 0.
    unsafe { super::thread_registry::register(tcb) };
    // SAFETY: CPU 0 is below CPU_COUNT, and Phase 8 initialised its scheduler.
    let sched = unsafe { super::scheduler_for(0) };
    // SAFETY: the TCB just built, `Ready` and on no queue. The single boot
    // thread; the idle APs reach CPU 0's queue only through the load balancer,
    // which does not run before `sched::enter` ends the boot transient.
    let linked = unsafe { sched.enqueue(tcb, PRIORITY) };
    debug_assert!(linked, "boot: reaper enqueue skipped");
}

/// The reaper's first and only function. `schedule` switched to it with
/// interrupts masked, and it keeps them so.
extern "C" fn entry() -> !
{
    // SAFETY: the reaper's thread on its own kernel stack, interrupts disabled.
    unsafe { crate::cap::reaper::run(tcb()) }
}

/// For the reaper: give up the CPU to a queued thread that outranks it, or to
/// one owed the CPU for its expired slice, as a return to user mode does
/// (`sched::preempt_if_outranked`). It may resume on another CPU. Nothing for
/// any other thread, or while preemption is disabled.
///
/// Called with interrupts masked by the thread itself, or by the idle thread,
/// with no lock held (`cap::object::interrupt_window`).
pub fn yield_if_outranked()
{
    if crate::percpu::preemption_disabled()
    {
        return;
    }
    // SAFETY: thread context on a CPU whose per-CPU pointer is installed.
    let sched = unsafe { crate::percpu::current_scheduler() };
    // The idle thread can be here with interrupts enabled; it never leaves its
    // CPU, and its `current` is never the reaper while it runs.
    if !core::ptr::eq(sched.current(), tcb())
    {
        return;
    }
    // SAFETY: the reaper on its own kernel stack, interrupts masked and no
    // lock held; preemption is enabled.
    let _ = unsafe { super::preempt_if_outranked() };
}
