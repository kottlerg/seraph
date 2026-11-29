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
//! SSE stack (the record sits at its top), saves every register, and loads the
//! kernel's `tp` from the record. It takes no trap: a trap taken inside it
//! would overwrite `sepc`, `SPP` and `SPIE`, which `sbi_sse_complete` reads,
//! so the stub saves and restores them besides.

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
/// The local PMU overflow event.
const EVENT_LOCAL_PMU_OVERFLOW: u64 = 0x0001_0000;

/// `sstatus.SPP`: the interrupted context ran in S-mode.
const SSTATUS_SPP: u64 = 1 << 8;
/// `sstatus.SPIE`: the interrupted context's `SIE`.
const SSTATUS_SPIE: u64 = 1 << 5;

/// The CSR number of `scountovf` (Sscofpmf), written by number since the
/// kernel's target feature set does not name it.
const CSR_SCOUNTOVF: u16 = 0xDA0;

/// One hart's detector state, at the top of its SSE stack, which the
/// registration names as the event's entry argument. Written by its hart at
/// arming, before the event is enabled, and read only by that hart after.
#[repr(C, align(16))]
pub struct SseHart
{
    /// The hart's `PerCpuData`, the kernel's `tp`; at offset 0, where
    /// [`sse_entry`] loads it.
    percpu: u64,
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

/// One hart's SSE stack, its record at the top.
#[repr(C, align(16))]
pub struct SseStack
{
    stack: [u8; crate::sched::KERNEL_STACK_PAGES * crate::mm::PAGE_SIZE],
    hart: SseHart,
}

/// The per-CPU SSE stack slab.
const SSE_STACKS_SLAB: PerCpuSlab = PerCpuSlab::of::<SseStack>("SSE_STACKS");
const _: () = assert!(
    SSE_STACKS_SLAB.sized_at_every_width(),
    "SSE_STACKS slab overflows"
);

/// Base of the SSE stack slab, one [`SseStack`] per CPU; null until
/// [`init_storage`].
static SSE_STACKS_PTR: core::sync::atomic::AtomicPtr<SseStack> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// The registers [`sse_entry`] saves, in its frame on the SSE stack: `x`
/// indexed by register number (`x[0]`, and `a6` and `a7`, which the
/// firmware's entry overwrote and `sbi_sse_complete` restores, unused), then `sepc` and `sstatus` as
/// the firmware left them, the interrupted pc and mode.
#[repr(C)]
pub struct SseFrame
{
    x: [u64; 32],
    sepc: u64,
    sstatus: u64,
}

/// The frame's size, a multiple of 16 so the stack stays aligned.
const FRAME_BYTES: usize = core::mem::size_of::<SseFrame>();
const _: () = assert!(FRAME_BYTES == 272 && FRAME_BYTES % 16 == 0);
const _: () = assert!(core::mem::offset_of!(SseHart, percpu) == 0);
const _: () = assert!(core::mem::offset_of!(SseFrame, sepc) == 256);
const _: () = assert!(core::mem::offset_of!(SseFrame, sstatus) == 264);
const _: () = assert!(core::mem::offset_of!(SseStack, hart) % 16 == 0);

/// Allocate the SSE stack slab for `cpu_count` CPUs where the firmware has
/// the SBI SSE extension, without which no hart arms and nothing is allocated.
/// Called from `init_ap_percpu_storage` in Phase 4, before any hart arms.
pub fn init_storage(cpu_count: usize, allocator: &mut crate::mm::BuddyAllocator)
{
    if !super::pmu::probe(EXT_SSE)
    {
        return;
    }
    let ptr = crate::sched::alloc_per_cpu_slab::<SseStack>(SSE_STACKS_SLAB, cpu_count, allocator);
    SSE_STACKS_PTR.store(ptr, core::sync::atomic::Ordering::Release);
}

/// This hart's record, or null before [`init_storage`].
fn this_hart() -> *mut SseHart
{
    let base = SSE_STACKS_PTR.load(core::sync::atomic::Ordering::Acquire);
    if base.is_null()
    {
        return core::ptr::null_mut();
    }
    let cpu = super::cpu::current_cpu() as usize;
    // SAFETY: the slab holds one SseStack for each of the boot's CPUs, and
    // current_cpu is below their count.
    let stack = unsafe { base.add(cpu) };
    // SAFETY: stack is this hart's element of the live slab; the projection
    // makes no reference.
    unsafe { &raw mut (*stack).hart }
}

/// Arm the detector on this hart for the reserved counter of SBI index
/// `index`, CSR offset `offset` and `width` bits, which the caller claimed
/// for the `Cycles` event, at `period` cycles: record them, register the
/// event at [`sse_entry`] with the record as its argument, enable it,
/// unmask the hart, and start the counter. On a refusal the event is
/// unregistered, which gives the overflow interrupt back to S-mode.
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
    // SAFETY: hart is this hart's record, which nothing else reads before the
    // event is enabled below.
    unsafe {
        hart.write(SseHart {
            percpu: percpu as u64,
            index: u64::from(index),
            overflow_bit: 1 << offset,
            initial,
            armed: core::sync::atomic::AtomicBool::new(false),
        });
    }
    let entry = sse_entry as *const () as u64;
    let refused = |reason, error| {
        let _ = sbi_call(EXT_SSE, FID_UNREGISTER, EVENT_LOCAL_PMU_OVERFLOW, 0, 0);
        Err(NotArmed { reason, error })
    };
    let ret = sbi_call(
        EXT_SSE,
        FID_REGISTER,
        EVENT_LOCAL_PMU_OVERFLOW,
        entry,
        hart as u64,
    );
    if ret.error != 0
    {
        return Err(NotArmed {
            reason: "sse-register",
            error: ret.error,
        });
    }
    let ret = sbi_call(EXT_SSE, FID_ENABLE, EVENT_LOCAL_PMU_OVERFLOW, 0, 0);
    if ret.error != 0
    {
        return refused("sse-enable", ret.error);
    }
    let ret = sbi_call(EXT_SSE, FID_HART_UNMASK, 0, 0, 0);
    if ret.error != 0
    {
        return refused("sse-unmask", ret.error);
    }
    let ret = sbi_call5(
        EXT_PMU,
        FID_COUNTER_START,
        [u64::from(index), 1, START_SET_INIT_VALUE, initial, 0],
    );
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
    let _ = sbi_call(EXT_PMU, FID_COUNTER_STOP, hart.index, 1, 0);
    let _ = sbi_call5(
        EXT_PMU,
        FID_COUNTER_START,
        [hart.index, 1, START_SET_INIT_VALUE, hart.initial, 0],
    );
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
    let ret = sbi_call5(
        EXT_PMU,
        FID_COUNTER_START,
        [hart.index, 1, START_SET_INIT_VALUE, hart.initial, 0],
    );
    ret.error == 0 || ret.error == ALREADY_STARTED
}

/// Stop the detector on this hart after its counter was lost: unregister the
/// event, which gives the overflow interrupt back to S-mode, where it stays
/// disabled, so a user counter's overflow raises nothing that a handler would
/// have to clear.
///
/// # Safety
/// S-mode on this hart with interrupts disabled, outside the event's handler.
pub unsafe fn disarm()
{
    use super::sbi::sbi_call;
    if let Some(hart) = armed_hart()
    {
        hart.armed
            .store(false, core::sync::atomic::Ordering::Relaxed);
        let _ = sbi_call(EXT_SSE, FID_DISABLE, EVENT_LOCAL_PMU_OVERFLOW, 0, 0);
        let _ = sbi_call(EXT_SSE, FID_UNREGISTER, EVENT_LOCAL_PMU_OVERFLOW, 0, 0);
    }
}

/// The SSE entry: switch to the hart's SSE stack, whose record is in `a7`,
/// save every register and `sepc`/`sstatus`, load the kernel's `tp` from
/// the record, run [`sse_handler`], restore them all, and complete the event,
/// which resumes the interrupted context.
///
/// # Safety
/// Entered only by the firmware's delivery of the event this module
/// registers, never called.
#[unsafe(naked)]
unsafe extern "C" fn sse_entry() -> !
{
    core::arch::naked_asm!(
        "addi a7, a7, -{frame}",
        "sd x1, 8(a7)",
        "sd x2, 16(a7)",
        "sd x3, 24(a7)",
        "sd x4, 32(a7)",
        "sd x5, 40(a7)",
        "sd x6, 48(a7)",
        "sd x7, 56(a7)",
        "sd x8, 64(a7)",
        "sd x9, 72(a7)",
        "sd x10, 80(a7)",
        "sd x11, 88(a7)",
        "sd x12, 96(a7)",
        "sd x13, 104(a7)",
        "sd x14, 112(a7)",
        "sd x15, 120(a7)",
        "sd x18, 144(a7)",
        "sd x19, 152(a7)",
        "sd x20, 160(a7)",
        "sd x21, 168(a7)",
        "sd x22, 176(a7)",
        "sd x23, 184(a7)",
        "sd x24, 192(a7)",
        "sd x25, 200(a7)",
        "sd x26, 208(a7)",
        "sd x27, 216(a7)",
        "sd x28, 224(a7)",
        "sd x29, 232(a7)",
        "sd x30, 240(a7)",
        "sd x31, 248(a7)",
        "mv sp, a7",
        // a1 = the record, at the stack's top; tp = its PerCpuData.
        "addi a1, sp, {frame}",
        "ld tp, 0(a1)",
        "csrr t0, sepc",
        "sd t0, 256(sp)",
        "csrr t0, sstatus",
        "sd t0, 264(sp)",
        "mv a0, sp",
        "call {handler}",
        "ld t0, 256(sp)",
        "csrw sepc, t0",
        "ld t0, 264(sp)",
        "csrw sstatus, t0",
        "ld x1, 8(sp)",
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
        handler = sym sse_handler,
        ext = const EXT_SSE,
        complete = const FID_COMPLETE,
    );
}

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
    // SAFETY: sse_entry passes the record the registration named, at the top
    // of this hart's SSE stack, written before the event was enabled.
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
        "SSE FRAME: cpu={} pc={:#018x} ra={:#018x} sp={:#018x} sstatus={:#018x}",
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
        "  a5={:#018x} s2={:#018x} s3={:#018x} s4={:#018x}",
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
            "  {}={:#018x} {}={:#018x} {}={:#018x}",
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
            "  {}={:#018x} {}={:#018x} {}={:#018x} {}={:#018x}",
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
