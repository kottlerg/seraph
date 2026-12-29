// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/riscv64/sse.rs

//! The hardlockup detector's delivery on riscv64: the SBI Supervisor Software
//! Events extension's local PMU overflow event (`0x00010000`,
//! core/kernel/docs/scheduling-internals.md § Softlockup Watchdog, detector
//! 4).
//!
//! Registering the event on a hart has the firmware take the counter overflow
//! interrupt back from S-mode delegation and deliver each overflow as the
//! event, which interrupts S-mode and U-mode whatever `sstatus.SIE` holds. The
//! firmware enters [`sse_entry`] with `a7` the hart's [`SseHart`] record
//! (the registration's entry argument), `a6` the hart id, `sepc` the
//! interrupted pc and `sstatus.SPP`/`SPIE` the interrupted mode and `SIE`,
//! every other register the interrupted context's; `sbi_sse_complete`
//! resumes that context with `a6`, `a7`, `sepc`, `SPP` and `SPIE` as the
//! firmware saved them.
//!
//! The handler may interrupt any kernel code, its trap entry and exit
//! included, so it trusts no register: [`sse_entry`] runs on the hart's own
//! SSE stack, whose top the record holds, saves every register, and loads the
//! kernel's `tp` from the record. It takes no trap: a trap taken inside it
//! would overwrite `sepc`, `SPP` and `SPIE`, which `sbi_sse_complete` reads,
//! so the stub saves and restores them besides.
//!
//! Each SSE stack is a kernel stack above a guard page the direct map leaves
//! unmapped (core/kernel/docs/memory-internals.md § Kernel Stack Guards), and
//! the stub sets the hart's stack floor (`PerCpuData::kernel_stack_floor`) to
//! its base for the handler's run and restores the interrupted context's
//! after, so an overflow faults on the guard and the trap entry's floor check
//! halts it.

use crate::sched::PerCpuSlab;
use crate::sched::hardlockup::NotArmed;

/// The SSE extension's id (`"SSE"`).
pub const EXT_SSE: u64 = 0x0053_5345;
/// `sbi_sse_register`.
const FID_REGISTER: u64 = 2;
/// `sbi_sse_unregister`.
const FID_UNREGISTER: u64 = 3;
/// `sbi_sse_enable`.
const FID_ENABLE: u64 = 4;
/// `sbi_sse_disable`.
const FID_DISABLE: u64 = 5;
/// `sbi_sse_complete`.
const FID_COMPLETE: u64 = 6;
/// `sbi_sse_hart_unmask`.
const FID_HART_UNMASK: u64 = 8;
/// `sbi_sse_hart_mask`.
const FID_HART_MASK: u64 = 9;
/// The local PMU overflow event.
const EVENT_LOCAL_PMU_OVERFLOW: u64 = 0x0001_0000;

/// `sstatus.SPP`: the interrupted context ran in S-mode.
const SSTATUS_SPP: u64 = 1 << 8;
/// `sstatus.SPIE`: the interrupted context's `SIE`.
const SSTATUS_SPIE: u64 = 1 << 5;

/// The CSR number of `scountovf` (Sscofpmf), written by number since the
/// kernel's target feature set does not name it.
const CSR_SCOUNTOVF: u16 = 0xDA0;

/// One hart's detector state, which the registration names as the event's
/// entry argument. Its stack top is written in Phase 4 ([`init_storage`]), the
/// rest by its hart at arming, before the event is enabled; after that it is
/// read only by that hart.
#[repr(C, align(16))]
pub struct SseHart
{
    /// The hart's `PerCpuData`, the kernel's `tp`; at offset 0, where
    /// [`sse_entry`] loads it.
    percpu: u64,
    /// The top of the hart's SSE stack, a direct-map address; at offset 8,
    /// where [`sse_entry`] loads it.
    stack_top: u64,
    /// The reserved counter's SBI index.
    index: u64,
    /// The reserved counter's bit in `scountovf`.
    overflow_bit: u64,
    /// The value the counter starts from to overflow after the period
    /// (`hardlockup::initial_value`).
    initial: u64,
    /// Whether the detector is armed on this hart: set once arming
    /// completes, cleared when a configuration loses the counter
    /// ([`disarm`]). Read by the handler, which may interrupt either.
    armed: core::sync::atomic::AtomicBool,
}

/// An SSE stack's size: a kernel stack's.
const STACK_BYTES: usize = crate::sched::KERNEL_STACK_PAGES * crate::mm::PAGE_SIZE;

/// The per-CPU SSE record slab.
const SSE_HARTS_SLAB: PerCpuSlab = PerCpuSlab::of::<SseHart>("SSE_HARTS");
const _: () = assert!(
    SSE_HARTS_SLAB.sized_at_every_width(),
    "SSE_HARTS slab overflows"
);

/// Base of the SSE record slab, one [`SseHart`] per CPU; null until
/// [`init_storage`].
static SSE_HARTS_PTR: core::sync::atomic::AtomicPtr<SseHart> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// The registers [`sse_entry`] saves, in its frame on the SSE stack: `x`
/// indexed by register number (`x[0]`, and `a6` and `a7`, which the
/// firmware's entry overwrote and `sbi_sse_complete` restores, unused), then
/// `sepc` and `sstatus` as the firmware left them, the interrupted pc and
/// mode, then the interrupted context's stack floor.
#[repr(C, align(16))]
pub struct SseFrame
{
    x: [u64; 32],
    sepc: u64,
    sstatus: u64,
    floor: u64,
}

/// The frame's size, a multiple of 16 so the stack stays aligned.
const FRAME_BYTES: usize = core::mem::size_of::<SseFrame>();
const _: () = assert!(FRAME_BYTES == 288 && FRAME_BYTES % 16 == 0);
const _: () = assert!(core::mem::offset_of!(SseHart, percpu) == 0);
const _: () = assert!(core::mem::offset_of!(SseHart, stack_top) == 8);
const _: () = assert!(core::mem::offset_of!(SseFrame, sepc) == 256);
const _: () = assert!(core::mem::offset_of!(SseFrame, sstatus) == 264);
const _: () = assert!(core::mem::offset_of!(SseFrame, floor) == 272);

/// Allocate, where the firmware has the SBI SSE extension, without which no
/// hart arms and nothing is allocated, the record slab for `cpu_count` CPUs
/// and each CPU's SSE stack, carved as an idle stack is from its own buddy
/// block above a guard page the direct map leaves unmapped
/// (`sched::idle_block_layout`, `mm::stack_guard`), the pages below the guard
/// given back. Called from `init_ap_percpu_storage` in Phase 4, while only the
/// boot CPU runs and before the Phase-7 drain, before any hart arms. Halts
/// when the buddy has no block or the guard cannot be unmapped.
pub fn init_storage(cpu_count: usize, allocator: &mut crate::mm::BuddyAllocator)
{
    if !super::pmu::probe(EXT_SSE)
    {
        return;
    }
    let harts = crate::sched::alloc_per_cpu_slab::<SseHart>(SSE_HARTS_SLAB, cpu_count, allocator);
    let order = crate::sched::idle_block_order();
    for cpu in 0..cpu_count
    {
        let block = allocator
            .alloc(order)
            .unwrap_or_else(|| crate::fatal("sse::init_storage: out of memory for an SSE stack"));
        let (guard, stack_phys, spare) = crate::sched::idle_block_layout(block, order)
            .unwrap_or_else(|| crate::fatal("sse::init_storage: SSE stack block too small"));
        // SAFETY: the pages below the guard are this fresh block's, never
        // reached, and the buddy is unsealed until Phase 7.
        unsafe { allocator.free_range(block, spare) };
        // SAFETY: Phase 4, only the boot CPU runs; the guard is this block's
        // page, which nothing reaches through the direct map from here on.
        if unsafe { crate::mm::stack_guard::hole_on_boot_cpu(guard) }.is_err()
        {
            crate::fatal("sse::init_storage: cannot unmap an SSE stack's guard page");
        }
        let stack_top =
            crate::mm::paging::phys_to_virt(stack_phys).wrapping_add(STACK_BYTES as u64);
        // SAFETY: the slab covers cpu_count records; cpu < cpu_count.
        let slot = unsafe { harts.add(cpu) };
        // SAFETY: slot is an aligned record of the fresh slab, which nothing
        // reads before SSE_HARTS_PTR is published below.
        unsafe {
            slot.write(SseHart {
                percpu: 0,
                stack_top,
                index: 0,
                overflow_bit: 0,
                initial: 0,
                armed: core::sync::atomic::AtomicBool::new(false),
            });
        }
    }
    SSE_HARTS_PTR.store(harts, core::sync::atomic::Ordering::Release);
}

/// Halt unless the direct map leaves out the guard page below each of the
/// `cpu_count` SSE stacks, where [`init_storage`] allocated them. Called from
/// the Phase-8 stack-guard check.
#[cfg(not(test))]
pub fn check_guards(cpu_count: usize)
{
    let harts = SSE_HARTS_PTR.load(core::sync::atomic::Ordering::Acquire);
    if harts.is_null()
    {
        return;
    }
    for cpu in 0..cpu_count
    {
        // SAFETY: the slab holds one record for each of the boot's CPUs, and
        // cpu is below their count.
        let slot = unsafe { harts.add(cpu) };
        // SAFETY: slot is a live record; stack_top was written in Phase 4 and
        // is never written again.
        let top = unsafe { (*slot).stack_top };
        // The guard page lies directly below the stack's pages, inside the
        // block init_storage allocated, so the subtraction does not wrap.
        let guard = crate::mm::paging::virt_to_phys(top)
            .wrapping_sub(STACK_BYTES as u64)
            .wrapping_sub(crate::mm::PAGE_SIZE as u64);
        if crate::mm::stack_guard::is_mapped(guard)
        {
            crate::fatal("an SSE stack's guard page is mapped");
        }
    }
}

/// This hart's record, or null before [`init_storage`].
fn this_hart() -> *mut SseHart
{
    let base = SSE_HARTS_PTR.load(core::sync::atomic::Ordering::Acquire);
    if base.is_null()
    {
        return core::ptr::null_mut();
    }
    let cpu = super::cpu::current_cpu() as usize;
    // SAFETY: the slab holds one SseHart for each of the boot's CPUs, and
    // current_cpu is below their count.
    unsafe { base.add(cpu) }
}

/// Arm the detector on this hart for the reserved counter of SBI index
/// `index`, CSR offset `offset` and `width` bits, which the caller claimed
/// for the `Cycles` event, at `period` cycles: record them, register the
/// event at [`sse_entry`] with the record as its argument, enable it,
/// unmask the hart, and start the counter. On a refusal the event is
/// released ([`release_event`]), which gives the overflow interrupt back to
/// S-mode.
///
/// # Errors
/// The step the firmware refused, and its error.
///
/// # Safety
/// S-mode on this hart with interrupts disabled, its per-CPU pointer
/// installed, after [`init_storage`]; once per hart.
pub unsafe fn arm(index: u8, offset: u16, width: u8, period: u64) -> Result<(), NotArmed>
{
    use super::sbi::{sbi_call, sbi_call5};
    use pmu::riscv::{EXT_PMU, FID_COUNTER_START, START_SET_INIT_VALUE};

    let hart = this_hart();
    if hart.is_null()
    {
        return Err(NotArmed::because("no-sse-stack"));
    }
    // SAFETY: the per-CPU pointer is installed (contract).
    let percpu = unsafe { crate::percpu::this_cpu() };
    let initial = crate::sched::hardlockup::initial_value(period, width);
    // SAFETY: hart is this hart's record, which nothing else reaches before
    // the event is enabled below; the reference ends before that.
    let record = unsafe { &mut *hart };
    // Its stack top, written in Phase 4, is kept.
    record.percpu = percpu as u64;
    record.index = u64::from(index);
    record.overflow_bit = 1 << offset;
    record.initial = initial;
    let entry = sse_entry as *const () as u64;
    let refused = |reason, error| {
        release_event();
        Err(NotArmed { reason, error })
    };
    // SAFETY: SSE register names two addresses, both in the form the event's
    // delivery uses, S-mode virtual addresses under the kernel's translation:
    // the entry, `sse_entry`, in kernel text, and its argument, this hart's
    // record in the slab `init_storage` allocated in Phase 4, which is never
    // freed. Both stay valid for the kernel's lifetime. The record is written
    // above and the `record` borrow has ended, so no live reference aliases
    // it; the firmware writes neither, and the entry reads the record only
    // once the event is enabled below. This module manages the event.
    let ret = unsafe {
        sbi_call(
            EXT_SSE,
            FID_REGISTER,
            EVENT_LOCAL_PMU_OVERFLOW,
            entry,
            hart as u64,
        )
    };
    if ret.error != 0
    {
        return Err(NotArmed {
            reason: "sse-register",
            error: ret.error,
        });
    }
    // SAFETY: SSE enable takes an event ID and names no address; the event it
    // lets the firmware deliver was registered above, with its entry and
    // record complete and live for the kernel's lifetime.
    let ret = unsafe { sbi_call(EXT_SSE, FID_ENABLE, EVENT_LOCAL_PMU_OVERFLOW, 0, 0) };
    if ret.error != 0
    {
        return refused("sse-enable", ret.error);
    }
    // SAFETY: SSE hart_unmask takes no argument and names no address; it lets
    // this hart take the event registered and enabled above.
    let ret = unsafe { sbi_call(EXT_SSE, FID_HART_UNMASK, 0, 0, 0) };
    if ret.error != 0
    {
        return refused("sse-unmask", ret.error);
    }
    // SAFETY: PMU counter_start takes a counter index, a mask, flags and an
    // initial value; without the snapshot flag it names no address. The
    // counter is the one the caller claimed for the detector.
    let ret = unsafe {
        sbi_call5(
            EXT_PMU,
            FID_COUNTER_START,
            [u64::from(index), 1, START_SET_INIT_VALUE, initial, 0],
        )
    };
    if ret.error != 0
    {
        return refused("counter-start", ret.error);
    }
    // SAFETY: hart is this hart's record, written above; `armed` is an
    // atomic.
    unsafe {
        (*hart)
            .armed
            .store(true, core::sync::atomic::Ordering::Relaxed);
    }
    Ok(())
}

/// Restart the reserved counter at its initial value: stop it, which with the
/// event registered also clears the pending overflow interrupt (`mip.LCOFIP`),
/// then start it with `SET_INIT_VALUE`, which clears its overflow bit.
fn rearm(hart: &SseHart)
{
    use super::sbi::{sbi_call, sbi_call5};
    use pmu::riscv::{EXT_PMU, FID_COUNTER_START, FID_COUNTER_STOP, START_SET_INIT_VALUE};
    // SAFETY: PMU counter_stop takes a counter index, a mask and flags, names
    // no address, and stops the detector's own counter.
    let _ = unsafe { sbi_call(EXT_PMU, FID_COUNTER_STOP, hart.index, 1, 0) };
    // SAFETY: as for the counter start in `arm`: scalar arguments, no
    // snapshot flag, and the detector's own counter.
    let _ = unsafe {
        sbi_call5(
            EXT_PMU,
            FID_COUNTER_START,
            [hart.index, 1, START_SET_INIT_VALUE, hart.initial, 0],
        )
    };
}

/// `scountovf`: the overflow bit of each counter, by CSR offset.
fn scountovf() -> u64
{
    let value: u64;
    // SAFETY: an S-mode read of a read-only CSR, present on a hart with
    // Sscofpmf (the only kind that arms) and readable while the firmware's
    // `mcounteren` grants the counters to S-mode, which the SBI PMU extension
    // the reserved counter was claimed through needs as well.
    unsafe {
        core::arch::asm!(
            "csrr {value}, {csr}",
            value = out(reg) value,
            csr = const CSR_SCOUNTOVF,
            options(nostack, nomem),
        );
    }
    value
}

/// This hart's armed record, or `None` where the detector is not armed.
fn armed_hart<'a>() -> Option<&'a SseHart>
{
    let hart = this_hart();
    if hart.is_null()
    {
        return None;
    }
    // SAFETY: hart is this hart's record in the live slab, written whole at
    // arming before `armed` is set and otherwise only through `armed`, an
    // atomic.
    let hart = unsafe { &*hart };
    hart.armed
        .load(core::sync::atomic::Ordering::Relaxed)
        .then_some(hart)
}

/// The kernel's counter's SBI index where the detector is armed on this hart.
/// A configuration releases it before it claims the user counters and claims
/// it again after (`pmu::configure`).
pub fn armed_counter() -> Option<u64>
{
    armed_hart().map(|hart| hart.index)
}

/// Start the kernel's counter again at its initial value, after a
/// configuration claimed it again; whether it runs. An overflow event
/// delivered between the claim and this start has started it already.
pub fn restart() -> bool
{
    use super::sbi::sbi_call5;
    use pmu::riscv::{EXT_PMU, FID_COUNTER_START, START_SET_INIT_VALUE};
    /// `SBI_ERR_ALREADY_STARTED`.
    const ALREADY_STARTED: i64 = -7;
    let Some(hart) = armed_hart()
    else
    {
        return false;
    };
    // SAFETY: as for the counter start in `arm`: scalar arguments, no
    // snapshot flag, and the detector's own counter.
    let ret = unsafe {
        sbi_call5(
            EXT_PMU,
            FID_COUNTER_START,
            [hart.index, 1, START_SET_INIT_VALUE, hart.initial, 0],
        )
    };
    ret.error == 0 || ret.error == ALREADY_STARTED
}

/// Mask the hart, disable the event and unregister it, the order the SSE state
/// machine takes an enabled event back to unused in (an enabled event refuses
/// unregistering); a step the state makes moot, disabling an event never
/// enabled, is refused and changes nothing. The mask undoes [`arm`]'s unmask,
/// which the firmware refuses on an unmasked hart, and which `OpenSBI` keeps over
/// the hart's stop and start: without it a hart that starts again could not arm.
fn release_event()
{
    use super::sbi::sbi_call;
    // SAFETY: SSE hart_mask takes no argument and names no address; the one event
    // this kernel registers is released below.
    let _ = unsafe { sbi_call(EXT_SSE, FID_HART_MASK, 0, 0, 0) };
    // SAFETY: SSE disable takes an event ID, names no address, and stops the
    // delivery of the event this module registered.
    let _ = unsafe { sbi_call(EXT_SSE, FID_DISABLE, EVENT_LOCAL_PMU_OVERFLOW, 0, 0) };
    // SAFETY: SSE unregister takes an event ID and names no address; after it
    // the firmware holds neither the entry nor the record.
    let _ = unsafe { sbi_call(EXT_SSE, FID_UNREGISTER, EVENT_LOCAL_PMU_OVERFLOW, 0, 0) };
}

/// Stop the detector on this hart after its counter was lost: release the
/// event ([`release_event`]), which gives the overflow interrupt back to
/// S-mode, where it stays disabled, so a user counter's overflow raises
/// nothing that a handler would have to clear.
///
/// # Safety
/// S-mode on this hart with interrupts disabled, outside the event's handler.
pub unsafe fn disarm()
{
    if let Some(hart) = armed_hart()
    {
        hart.armed
            .store(false, core::sync::atomic::Ordering::Relaxed);
        release_event();
    }
}

// A naked function takes no `#[expect]` (E0736), so the `too_many_lines` expectation
// sits on this module, which holds `sse_entry` alone.
mod entry
{
    #![expect(
        clippy::too_many_lines,
        reason = "sse_entry is a single naked-asm block; the register save/restore sequence \
                  cannot be meaningfully split"
    )]

    use super::{EXT_SSE, FID_COMPLETE, FRAME_BYTES, SSTATUS_SPP, STACK_BYTES, sse_handler};

    /// The SSE entry: switch to the hart's SSE stack, whose top its record in
    /// `a7` holds, save every register and `sepc`/`sstatus`, load the kernel's
    /// `tp` from the record, set the hart's stack floor to the SSE stack's base,
    /// run [`sse_handler`], restore the floor and the rest, and complete the
    /// event, which resumes the interrupted context.
    ///
    /// # Safety
    /// Entered only by the firmware's delivery of the event this module
    /// registers, never called.
    #[unsafe(naked)]
    pub(super) unsafe extern "C" fn sse_entry() -> !
    {
        core::arch::naked_asm!(
            // a6 = the frame's base, below the stack top the record holds (a6, the
            // hart id, and a7 are the firmware's, restored at completion).
            "ld a6, 8(a7)",
            "addi a6, a6, -{frame}",
            "sd x1, 8(a6)",
            "sd x2, 16(a6)",
            "sd x3, 24(a6)",
            "sd x4, 32(a6)",
            "sd x5, 40(a6)",
            "sd x6, 48(a6)",
            "sd x7, 56(a6)",
            "sd x8, 64(a6)",
            "sd x9, 72(a6)",
            "sd x10, 80(a6)",
            "sd x11, 88(a6)",
            "sd x12, 96(a6)",
            "sd x13, 104(a6)",
            "sd x14, 112(a6)",
            "sd x15, 120(a6)",
            "sd x18, 144(a6)",
            "sd x19, 152(a6)",
            "sd x20, 160(a6)",
            "sd x21, 168(a6)",
            "sd x22, 176(a6)",
            "sd x23, 184(a6)",
            "sd x24, 192(a6)",
            "sd x25, 200(a6)",
            "sd x26, 208(a6)",
            "sd x27, 216(a6)",
            "sd x28, 224(a6)",
            "sd x29, 232(a6)",
            "sd x30, 240(a6)",
            "sd x31, 248(a6)",
            "mv sp, a6",
            // a1 = the record; tp = its PerCpuData.
            "mv a1, a7",
            "ld tp, 0(a1)",
            // The interrupted context's floor goes to the frame, the SSE stack's
            // base to the hart's floor.
            "ld t0, {floor}(tp)",
            "sd t0, 272(sp)",
            "ld t0, 8(a1)",
            "li t1, {stack_bytes}",
            "sub t0, t0, t1",
            "sd t0, {floor}(tp)",
            "csrr t0, sepc",
            "sd t0, 256(sp)",
            // The addresses the event resumes by, copied to the interrupted
            // context's shadow stack and checked below.
            super::super::shadow_stack::sspush_t0_asm!(),
            super::super::shadow_stack::sspush_ra_asm!(),
            "csrr t0, sstatus",
            "sd t0, 264(sp)",
            "mv a0, sp",
            "call {handler}",
            "ld t0, 272(sp)",
            "sd t0, {floor}(tp)",
            "ld x1, 8(sp)",
            super::super::shadow_stack::sspopchk_ra_asm!(),
            "ld t0, 256(sp)",
            super::super::shadow_stack::sspopchk_t0_asm!(),
            "csrw sepc, t0",
            "ld t0, 264(sp)",
            "csrw sstatus, t0",
            // An event that interrupted U-mode (SPP clear) resumes it at the
            // saved sepc: store that as this hart's resume PC
            // (`interrupts::user_resume_store_asm`). One that interrupted S-mode
            // stores nothing: it may have come between a return's store and its
            // sret. t1 is restored from the frame below.
            "andi t1, t0, {spp}",
            "bnez t1, 1f",
            "ld t1, 256(sp)",
            super::super::interrupts::user_resume_store_asm!("t1"),
            "1:",
            "ld x3, 24(sp)",
            "ld x4, 32(sp)",
            "ld x5, 40(sp)",
            "ld x6, 48(sp)",
            "ld x7, 56(sp)",
            "ld x8, 64(sp)",
            "ld x9, 72(sp)",
            "ld x10, 80(sp)",
            "ld x11, 88(sp)",
            "ld x12, 96(sp)",
            "ld x13, 104(sp)",
            "ld x14, 112(sp)",
            "ld x15, 120(sp)",
            "ld x18, 144(sp)",
            "ld x19, 152(sp)",
            "ld x20, 160(sp)",
            "ld x21, 168(sp)",
            "ld x22, 176(sp)",
            "ld x23, 184(sp)",
            "ld x24, 192(sp)",
            "ld x25, 200(sp)",
            "ld x26, 208(sp)",
            "ld x27, 216(sp)",
            "ld x28, 224(sp)",
            "ld x29, 232(sp)",
            "ld x30, 240(sp)",
            "ld x31, 248(sp)",
            "ld x2, 16(sp)",
            // sbi_sse_complete restores a6 and a7 and resumes the interrupted
            // context; it does not return.
            "li a7, {ext}",
            "li a6, {complete}",
            "ecall",
            "unimp",
            frame = const FRAME_BYTES,
            floor = const crate::percpu::PERCPU_KERNEL_STACK_FLOOR_OFFSET,
            stack_bytes = const STACK_BYTES,
            handler = sym sse_handler,
            ext = const EXT_SSE,
            spp = const SSTATUS_SPP,
            resume_pc = const crate::percpu::PERCPU_USER_RESUME_PC_OFFSET,
            complete = const FID_COMPLETE,
        );
    }
}
use entry::sse_entry;

/// The event's handler, on the hart's SSE stack with interrupts disabled:
/// when the reserved counter overflowed, run the detector's check on the
/// interrupted context (`hardlockup::on_overflow`); then re-arm the counter
/// whatever overflowed, which also clears the pending interrupt of a user
/// counter's overflow (that counter's overflow bit stays set, so it raises
/// none again). An event delivered while a configuration has released the
/// counter finds no overflow bit of it and a counter that does not restart,
/// which the configuration's own restart starts ([`restart`]).
extern "C" fn sse_handler(frame: *const SseFrame, hart: *const SseHart)
{
    // SAFETY: sse_entry passes its frame, on this hart's SSE stack and live
    // for the call.
    let frame = unsafe { &*frame };
    // SAFETY: sse_entry passes the record the registration named, this
    // hart's, written before the event was enabled.
    let hart = unsafe { &*hart };
    if !hart.armed.load(core::sync::atomic::Ordering::Relaxed)
    {
        return;
    }
    if scountovf() & hart.overflow_bit != 0
    {
        crate::sched::hardlockup::on_overflow(
            frame.sstatus & SSTATUS_SPP != 0,
            frame.sstatus & SSTATUS_SPIE == 0,
            &|| print_frame(frame),
        );
    }
    rearm(hart);
}

/// Print the interrupted context's frame through `kprintln_nmi!`.
fn print_frame(f: &SseFrame)
{
    crate::kprintln_nmi!(
        critical: "SSE FRAME: cpu={} pc={:#018x} ra={:#018x} sp={:#018x} sstatus={:#018x}",
        super::cpu::current_cpu(),
        f.sepc,
        f.x[1],
        f.x[2],
        f.sstatus
    );
    for (name, first) in [("gp tp t0 t1", 3), ("t2 s0 s1 a0", 7), ("a1 a2 a3 a4", 11)]
    {
        print_four(name, &f.x, first);
    }
    crate::kprintln_nmi!(
        critical: "  a5={:#018x} s2={:#018x} s3={:#018x} s4={:#018x}",
        f.x[15],
        f.x[18],
        f.x[19],
        f.x[20]
    );
    for (name, first) in [("s5 s6 s7 s8", 21), ("s9 s10 s11 t3", 25), ("t4 t5 t6", 29)]
    {
        print_four(name, &f.x, first);
    }
}

/// One line of up to four registers from `x[first..]`, named by `names`.
fn print_four(names: &str, x: &[u64; 32], first: usize)
{
    let mut names = names.split(' ');
    let mut reg = |i: usize| {
        (
            names.next().unwrap_or(""),
            x.get(first.saturating_add(i)).copied().unwrap_or(0),
        )
    };
    let (n0, v0) = reg(0);
    let (n1, v1) = reg(1);
    let (n2, v2) = reg(2);
    let (n3, v3) = reg(3);
    if n3.is_empty()
    {
        crate::kprintln_nmi!(
            critical: "  {}={:#018x} {}={:#018x} {}={:#018x}",
            n0,
            v0,
            n1,
            v1,
            n2,
            v2
        );
    }
    else
    {
        crate::kprintln_nmi!(
            critical: "  {}={:#018x} {}={:#018x} {}={:#018x} {}={:#018x}",
            n0,
            v0,
            n1,
            v1,
            n2,
            v2,
            n3,
            v3
        );
    }
}
