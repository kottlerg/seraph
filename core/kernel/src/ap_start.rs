// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/ap_start.rs

//! Starting an application processor: at boot (core/kernel/docs/initialization.md
//! § Phase 8) and again after a stop (`cpu_stop`), and the start of the boot CPU at
//! the wake from a sleep (`system_sleep`), which the firmware makes.
//!
//! Every start runs the startup page, which the bootloader allocated and the
//! kernel keeps: no capability covers it. The page holds its code and
//! data at the physical address the processor starts at, so it is mapped at
//! that address, writable and executable, only while a start is under way: from
//! Phase 3 until every AP is online, during each [`restart`], and from just before a
//! sleep to its wake ([`prepare_wake`], [`end_wake`]). One start runs at a time, since
//! every CPU reads its parameters from the same block of the page.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Time one AP may take, from its start request to its bit in the online set
/// (`cpu_online`), before the CPU that starts it halts the system naming it. A
/// healthy AP answers in milliseconds; the budget covers a host that runs the
/// guest's vCPUs at 32x oversubscription (a 512-vCPU guest on a 16-core host),
/// where every step of the AP's bringup waits for a host core. It bounds no
/// capacity.
const AP_ONLINE_BUDGET_US: u64 = 10_000_000;

/// The physical address of the startup page; 0 before [`init`], and always where the
/// bootloader found no page for it, which only a system of one CPU boots without.
static STARTUP_PAGE: AtomicU64 = AtomicU64::new(0);

/// Whether the start under way is one after a stop or a sleep.
static RESTART: AtomicBool = AtomicBool::new(false);

/// Whether the start under way is one after a stop or a sleep: `kernel_entry_ap`
/// asks, for what a CPU does only at boot. The start request orders the starting
/// CPU's store before the AP's read, as it does the start parameters.
pub fn is_restart() -> bool
{
    RESTART.load(Ordering::Relaxed)
}

/// Copy the startup code into the startup page at `page` and keep its address
/// for every start.
///
/// # Safety
/// The boot CPU, once, before the first [`start`], with the direct map active;
/// `page` is `BootInfo::ap_trampoline_page`, which nothing else uses.
pub unsafe fn init(page: u64)
{
    // SAFETY: the caller's contract is the callee's.
    unsafe {
        crate::arch::current::ap_trampoline::setup_trampoline(page);
    }
    STARTUP_PAGE.store(page, Ordering::Relaxed);
}

/// Whether the kernel has a startup page, without which the boot CPU cannot wake.
pub fn has_page() -> bool
{
    STARTUP_PAGE.load(Ordering::Relaxed) != 0
}

/// Write the start parameters of CPU `cpu` into the startup page at `page`.
///
/// # Safety
/// After [`init`], with no other start under way; `cpu` is below `CPU_COUNT`.
unsafe fn write_parameters(page: u64, cpu: usize)
{
    // SAFETY: the idle stacks and their tops slab come from Phase 4 storage
    // (sched::init_storage), and the idle TCBs were initialised in Phase 8
    // (sched::init); cpu is below CPU_COUNT (contract).
    let stack_top = unsafe { crate::sched::idle_stack_top_for(cpu) };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a CPU index is below MAX_CPUS, which u32 holds"
    )]
    let index = cpu as u32;
    // SAFETY: `init` copied the startup code into the page, and no CPU reads the
    // parameters of an earlier start any more (contract).
    unsafe {
        crate::arch::current::ap_trampoline::prepare_start(
            page,
            index,
            crate::kernel_entry_ap as *const () as u64,
            stack_top,
        );
    }
}

/// Make the startup page ready for the boot CPU, which the firmware starts at it on
/// the wake: map it at its physical address, which this returns, and write the boot
/// CPU's parameters.
///
/// # Safety
/// The boot CPU, with every AP stopped, where [`has_page`] holds; [`end_wake`]
/// follows, at the wake or when the machine did not sleep.
pub unsafe fn prepare_wake() -> u64
{
    let page = STARTUP_PAGE.load(Ordering::Relaxed);
    // SAFETY: no start is under way, so nothing else maps or unmaps the page
    // (contract).
    unsafe { map_page(page) };
    // SAFETY: CPU 0, and no start is under way (contract).
    unsafe { write_parameters(page, 0) };
    page
}

/// Unmap the startup page after [`prepare_wake`].
///
/// # Safety
/// The boot CPU, online and outside the page, with every AP stopped.
pub unsafe fn end_wake()
{
    // SAFETY: no CPU runs in the page, and no start is under way (contract); the
    // boot CPU's idle thread does not change its CPU.
    unsafe { crate::mm::paging::unmap_identity_page(STARTUP_PAGE.load(Ordering::Relaxed)) };
}

/// Map the startup page `page` for a start after a stop or a sleep, and note that the
/// start is one.
///
/// # Safety
/// The caller makes the one start under way.
unsafe fn map_page(page: u64)
{
    RESTART.store(true, Ordering::Relaxed);
    // SAFETY: the startup page, whose maps and unmaps the one start under way
    // serialises (contract).
    if !unsafe { crate::mm::paging::map_identity_page(page) }
    {
        crate::fatal("smp: the startup page has no leaf table to be mapped in");
    }
}

/// Start CPU `cpu`, whose hardware id is `hw_id`, and wait until it is in the
/// online set. A CPU that cannot be started is fatal
/// (core/kernel/docs/initialization.md § Phase 8).
///
/// # Safety
/// After [`init`], with the startup page mapped at its physical address and no
/// other start under way; `cpu` is below `CPU_COUNT`, not the boot CPU, and
/// not running: never started, or stopped. Preemption is disabled, or the
/// scheduler not entered. Phases 2 to 8 of the boot are complete as far as an AP
/// needs them.
pub unsafe fn start(cpu: usize, hw_id: u32)
{
    // The previous AP's records precede its online bit, which its start
    // observed (`ap_step` module doc).
    crate::ap_step::clear();

    let page = STARTUP_PAGE.load(Ordering::Relaxed);
    // SAFETY: this function's contract: after `init`, the one start under way.
    unsafe { write_parameters(page, cpu) };
    // Arch-specific: send SIPI / SBI hart_start.
    // SAFETY: `init` copied the startup code into the page, which is mapped
    // (contract) and holds this AP's parameters; the shared kernel state the AP
    // uses is initialised.
    let sent = unsafe { crate::arch::current::ap_trampoline::start_ap(page, hw_id) };
    // On x86-64 SIPI delivery is unacknowledged, so `start_ap` cannot report a
    // failure, and a CPU that never answers is caught by the bounded wait below.
    if !sent
    {
        crate::fatal("smp: start_ap failed; a listed CPU cannot be brought online");
    }

    // Bounded in time, not spins: an AP that never answers (an unacknowledged
    // SIPI, a hart the SBI started into a fault) halts the system naming it
    // instead of hanging it. At a restart this CPU's ticks run, and the all-idle
    // softlockup detector allows it less time without a dispatch than the wait
    // may take, so the wait records its progress.
    let online = crate::bounded_wait::spin_until(
        || {
            crate::sched::note_progress();
            crate::cpu_online::is_online(cpu)
        },
        crate::arch::current::timer::elapsed_us,
        AP_ONLINE_BUDGET_US,
    );
    if !online
    {
        report_not_online(cpu, hw_id);
        crate::fatal("smp: a listed CPU did not come online");
    }
}

/// Start the stopped CPU `cpu` again: map the startup page at its physical
/// address, [`start`], and unmap it.
///
/// # Safety
/// [`start`]'s, but for the mapping, which this makes: `cpu` is stopped, no
/// other start is under way, and preemption is disabled with interrupts
/// enabled, since the unmap waits for the other CPUs.
pub unsafe fn restart(cpu: usize)
{
    let page = STARTUP_PAGE.load(Ordering::Relaxed);
    // SAFETY: the one start under way (contract).
    unsafe { map_page(page) };
    // SAFETY: cpu is below CPU_COUNT (contract), and the id slab was filled in
    // Phase 4.
    let hw_id = unsafe { crate::percpu::apic_id_for(cpu) };
    // SAFETY: the page is mapped above; the rest is this function's contract.
    unsafe { start(cpu, hw_id) };
    // SAFETY: the CPU is online, so it left the page, and no other start is
    // under way; preemption is disabled, so this CPU does not change.
    unsafe { crate::mm::paging::unmap_identity_page(page) };
}

/// Report an AP that did not come online within `AP_ONLINE_BUDGET_US`: its
/// index and hardware id, the last bring-up step it recorded (`ap_step`), and,
/// where the firmware records a start (riscv64 SBI HSM), its state of the
/// hart (core/kernel/docs/initialization.md § Phase 8).
fn report_not_online(cpu_idx: usize, hw_id: u32)
{
    let step = crate::ap_step::last().map_or("unknown", crate::ap_step::Step::name);
    let waited_ms = AP_ONLINE_BUDGET_US / 1_000;
    match crate::arch::current::ap_trampoline::firmware_start_status(hw_id)
    {
        Some(Ok(status)) => crate::kprintln!(
            emergency: "smp: CPU did not come online, cpu={} hardware_id={:#x} waited={} ms step={} hart_status={:#x}",
            cpu_idx,
            hw_id,
            waited_ms,
            step,
            status
        ),
        Some(Err(error)) => crate::kprintln!(
            emergency: "smp: CPU did not come online, cpu={} hardware_id={:#x} waited={} ms step={} hart_status_err={}",
            cpu_idx,
            hw_id,
            waited_ms,
            step,
            error
        ),
        None => crate::kprintln!(
            emergency: "smp: CPU did not come online, cpu={} hardware_id={:#x} waited={} ms step={}",
            cpu_idx,
            hw_id,
            waited_ms,
            step
        ),
    }
}
