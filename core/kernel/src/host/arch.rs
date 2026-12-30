// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/host/arch.rs

//! What the host stands in for of `arch::current`: each architecture's module
//! re-exports these in the test build, under the names of its own functions.

use super::world;
use crate::arch::current::context::SavedState;
use core::cell::Cell;
use core::sync::atomic::Ordering;

/// Stands in for the read of a pointer field of this CPU's `PerCpuData`.
///
/// # Safety
/// `OFFSET` is that of a pointer field, and the caller runs in a world.
pub unsafe fn read_percpu_ptr<T, const OFFSET: usize>() -> *const T
{
    let entry = crate::percpu::per_cpu_ptr(current_cpu() as usize);
    // SAFETY: the entry is this CPU's, live as long as the world, and the field
    // holds a pointer (contract).
    unsafe { entry.wrapping_byte_add(OFFSET).cast::<*const T>().read() }
}

/// Stands in for the read of a 32-bit field of this CPU's `PerCpuData`.
///
/// # Safety
/// As [`read_percpu_ptr`], of a `u32` field.
pub unsafe fn read_percpu_u32<const OFFSET: usize>() -> u32
{
    let entry = crate::percpu::per_cpu_ptr(current_cpu() as usize);
    // SAFETY: as in read_percpu_ptr.
    unsafe { entry.wrapping_byte_add(OFFSET).cast::<u32>().read() }
}

/// The CPU the calling host thread runs on: 0 with no world.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a world has a handful of CPUs"
)]
pub fn current_cpu() -> u32
{
    world::current_cpu() as u32
}

/// The world's clock, in timer ticks.
pub fn current_tick() -> u64
{
    world::now()
}

/// Interrupts are taken where a test's thread takes them, so the flag is not
/// kept.
///
/// # Safety
/// None: it does nothing.
pub unsafe fn save_and_disable_interrupts() -> u64
{
    0
}

/// See [`save_and_disable_interrupts`].
///
/// # Safety
/// None: it does nothing.
pub unsafe fn restore_interrupts(_saved: u64) {}

/// Interrupts are not modelled: a timer interrupt comes where a test asks for
/// one (`World::take_tick`).
///
/// # Safety
/// None; `unsafe` as the kernel's is.
pub unsafe fn enable() {}

/// A CPU that waits sees a thread queued on it without a wake-up interrupt.
///
/// # Safety
/// None: it does nothing.
pub unsafe fn send_wakeup_ipi(_target: u32) {}

/// Stands in for `context::switch`: publish the save of the thread switched
/// out, then give the CPU to `next`'s host thread.
///
/// # Safety
/// `next` is the saved state of a thread of the world, dispatched here, and
/// `save_flag` is null or the live flag of the running thread.
pub unsafe fn switch(
    _current: *mut SavedState,
    next: *const SavedState,
    save_flag: *const crate::sync::atomic::AtomicU32,
)
{
    if !save_flag.is_null()
    {
        // SAFETY: the flag is live (contract).
        unsafe { (*save_flag).store(1, Ordering::Release) };
    }
    world::switch_to(next);
}

/// The host has no trap stack to name.
///
/// # Safety
/// None: it does nothing.
pub unsafe fn set_kernel_trap_stack(_stack_top: u64) {}

/// The host has no I/O bitmap.
///
/// # Safety
/// None: it does nothing.
pub unsafe fn load_iopb(_iopb: Option<&crate::arch::current::gdt::ThreadIopb>) {}

/// The host has no translation root.
///
/// # Safety
/// None: it does nothing.
pub unsafe fn write_satp_no_fence(_root_phys: u64) {}

/// The host keeps ticks, not microseconds.
pub fn elapsed_us() -> Option<u64>
{
    None
}

/// A drain's interrupt window: a CPU of the tests takes its interrupts between
/// the operations of its thread only. A drain can wait here for another CPU to
/// take a thread off its queue, so this is one turn of a busy-wait.
pub fn interrupt_window()
{
    plain_window();
}

/// The window of an event between two holds of a lock, as [`interrupt_window`], in
/// which the interrupts of [`with_interrupts`] come.
pub fn plain_window()
{
    // Taken out for the call, so a window of the interrupt's own has none.
    let interrupt = INTERRUPT.take();
    if let Some(mut interrupt) = interrupt
    {
        interrupt();
        INTERRUPT.set(Some(interrupt));
    }
    crate::sync::spin_loop();
}

thread_local! {
    /// What comes in each [`plain_window`] of this test thread.
    static INTERRUPT: Cell<Option<Box<dyn FnMut()>>> = const { Cell::new(None) };
}

/// Run `run` with `interrupt` called in each [`plain_window`] it opens.
pub fn with_interrupts<T>(interrupt: impl FnMut() + 'static, run: impl FnOnce() -> T) -> T
{
    INTERRUPT.set(Some(Box::new(interrupt)));
    let out = run();
    INTERRUPT.set(None);
    out
}
