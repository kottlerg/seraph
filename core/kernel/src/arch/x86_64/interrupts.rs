// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/x86_64/interrupts.rs

//! x86-64 interrupt controller (xAPIC / x2APIC) and Phase 5 interrupt
//! initialisation.
//!
//! Orchestrates SMEP/SMAP, XSAVE, GDT, IDT, the local APIC, and the I/O APIC in this order
//! (numbers match the inline step comments in [`init`]):
//!
//! 1. Enable SMEP + SMAP (fatal if CPU lacks support).
//!    1a. Enable XSAVE, with CR0.TS clear (the switch-in loads FPU/SIMD state).
//! 2. Carve IST stacks (2 × [`IST_STACK_SIZE`]) out of the [`BSP_IST_STACKS`] BSS array.
//! 3. Load GDT + TSS with the IST stack pointers.
//! 4. Load IDT.
//!    4a. Set the user-visible MSR controls.
//!    4b. Switch to x2APIC mode when CPUID.01H:ECX[21] advertises it.
//! 5. Software-enable the local APIC: set SVR bit 8, spurious vector 255, and clear bit 12
//!    (EOI-broadcast suppression).
//! 6. Mask all LVT entries.
//! 7. Initialise the I/O APICs (`ioapic::init`): read pin counts, mask every entry.
//!
//! Interrupts are **not** enabled here; `timer::init()` enables them once the
//! TSC rate is known and the tick is configured.
//!
//! # Local APIC access
//! Two access modes share a single accessor pair ([`apic_read`] /
//! [`apic_write`]), gated on [`X2APIC_ENABLED`]:
//! - **xAPIC** (MMIO): registers live at `DIRECT_MAP_BASE + lapic_base() +
//!   offset`, where `lapic_base` comes from the bootloader through
//!   `BootInfo.kernel_mmio.lapic_base` (see [`super::platform::lapic_base`]).
//! - **x2APIC** (MSR): the CPU advertises x2APIC via CPUID.01H:ECX[21]; Phase
//!   5 sets `IA32_APIC_BASE.EXTD` and each register maps to MSR
//!   `0x800 + (offset >> 4)`. The ICR collapses to one 64-bit MSR write (see
//!   [`apic_send_icr`]). Enabling x2APIC disables the xAPIC MMIO window, so
//!   every local-APIC access must route through the accessor — the I/O APIC
//!   (separate hardware) is unaffected and stays MMIO.
//!
//! # Modification notes
//! - Device IRQs are routed generically: `SYS_IRQ_ROUTE` (`syscall::hw::sys_irq_route`)
//!   calls `irq::route`, which calls [`route_device_irq`] (choose a destination CPU,
//!   assign a device vector of it, install the I/O APIC entry masked) for a line not yet
//!   routed; `SYS_IRQ_REGISTER` (`irq::register`) records a Notification on a routed
//!   line; the line's release, once neither a route holder nor a binding remains, calls
//!   [`unroute_device_irq`]. `SYS_IRQ_ACK` (`syscall::hw::sys_irq_ack`) calls [`unmask`].
//! - `SYS_IRQ_REMAP` (`irq::set_remap`) selects the formats through [`set_remap`]; while
//!   remapping is on, [`route_device_irq`] and [`message_address`] name a handle
//!   ([`super::remap`]) and [`remap_entry`] reports the entry the IOMMU needs.
//! - Message-signaled targets (`SYS_IRQ_MSG_ALLOC`, `irq::alloc_message`) take a device
//!   vector of a CPU through [`alloc_message_target`] and release it through
//!   [`free_message_target`]; the vector's slot entry ([`slot_entry`]) anchors the target,
//!   and [`message_address`] and [`message_data`] give the message a device writes to
//!   raise one.

#![cfg_attr(
    not(test),
    expect(
        clippy::cast_possible_truncation,
        reason = "u64→usize/u8 APIC address arithmetic; bounded by APIC layout; the code it covers \
                  is compiled out of the host test build, so the lint fires outside it alone"
    )
)]
#![cfg_attr(
    not(test),
    expect(
        clippy::cast_lossless,
        reason = "u8→u32 vector casts are always widening; the code it covers is compiled out of \
                  the host test build, so the lint fires outside it alone"
    )
)]

#[cfg(not(test))]
use super::{cpu, fpu, gdt, idt};

// ── xAPIC constants ───────────────────────────────────────────────────────────

/// Spurious Interrupt Vector Register offset.
const APIC_SVR: usize = 0xF0;
/// SVR bit 12, EOI-broadcast suppression: cleared at every local APIC's setup, so an EOI
/// reaches the I/O APICs and clears a level-triggered entry's Remote IRR (`ioapic` module doc
/// § Trigger and polarity), whatever the firmware left set.
const SVR_SUPPRESS_EOI_BROADCAST: u32 = 1 << 12;
/// End-of-Interrupt register offset (write 0 to acknowledge).
const APIC_EOI: usize = 0xB0;
/// In-Service Register offset: eight 32-bit banks, 0x10 apart, bit `v % 32` of bank
/// `v / 32` set while vector `v` is in service.
const APIC_ISR: usize = 0x100;
/// Interrupt Request Register offset: banked as [`APIC_ISR`], bit set while vector `v`
/// is accepted and not yet taken.
const APIC_IRR: usize = 0x200;
/// LVT Timer register offset.
const APIC_LVT_TIMER: usize = 0x320;
/// LVT LINT0 register offset.
const APIC_LVT_LINT0: usize = 0x350;
/// LVT LINT1 register offset.
const APIC_LVT_LINT1: usize = 0x360;
/// LVT Error register offset.
const APIC_LVT_ERROR: usize = 0x370;
/// LVT Thermal monitor register offset.
const APIC_LVT_THERMAL: usize = 0x330;
/// LVT Performance counter register offset.
const APIC_LVT_PERF: usize = 0x340;

/// Bit to mask an LVT entry (prevent delivery).
const LVT_MASK: u32 = 1 << 16;

/// The LVT performance-counter entry that delivers the counter overflow
/// interrupt as an NMI: delivery mode NMI (100b in bits 10:8), not masked,
/// the vector ignored.
const LVT_PERF_NMI: u32 = 0b100 << 8;

/// IST stack size: one kernel stack, [`crate::sched::KERNEL_STACK_PAGES`] pages (16 KiB), so
/// no stack the kernel's code runs on is smaller than a thread's, the size the
/// `large_stack_frames` threshold of `core/kernel/clippy.toml` derives from. The stacks carry
/// the NMI path (`idt::nmi_handler`: the watchdog backtrace, the hardlockup detector's report,
/// or an unclaimed NMI's fatal diagnostics) on IST2 and the `#DF` / `#MC` fatal path on IST1.
/// A static call-graph bound of the backtrace and fatal paths (frame sizes from the
/// disassembly, every indirect formatting call taken as its deepest candidate) stays under
/// 3.7 KiB in both the debug and the release build, a quarter of the stack. The hardlockup
/// report runs the watchdog dump and the kernel-log flush that the softlockup checks run from
/// the timer interrupt on a thread's kernel stack, of this size too, below that thread's own
/// frames; on IST2 it has the whole stack.
pub(super) const IST_STACK_SIZE: usize = crate::sched::KERNEL_STACK_PAGES * crate::mm::PAGE_SIZE;

/// BSP IST stacks, in BSS. The BSP installs these at Phase-5 init.
///
/// Two stacks: IST1 for double-fault and machine-check, IST2 for NMI. AP IST
/// stacks live in the per-CPU slab allocated by
/// [`crate::arch::x86_64::ap_trampoline::init_ap_ist_storage`].
///
/// `static mut` is written only at single-threaded boot init.
#[cfg(not(test))]
static mut BSP_IST_STACKS: [u8; IST_STACK_SIZE * 2] = [0u8; IST_STACK_SIZE * 2];

/// The tops of the boot CPU's IST stacks, IST1's and IST2's: for [`init`], and for its
/// wake from a sleep (`ap_trampoline::prepare_start`).
#[cfg(not(test))]
pub(super) fn boot_ist_tops() -> (u64, u64)
{
    let base = core::ptr::addr_of!(BSP_IST_STACKS) as u64;
    (
        base.wrapping_add(IST_STACK_SIZE as u64),
        base.wrapping_add((IST_STACK_SIZE * 2) as u64),
    )
}

// ── x2APIC mode ───────────────────────────────────────────────────────────────

/// `IA32_APIC_BASE` MSR: bit 10 (EXTD) selects x2APIC mode, bit 11 (EN) is the
/// global APIC enable.
const IA32_APIC_BASE: u32 = 0x1B;
const APIC_BASE_GLOBAL_ENABLE: u64 = 1 << 11;
const APIC_BASE_X2APIC_ENABLE: u64 = 1 << 10;

/// `IA32_X2APIC_ICR` MSR. In x2APIC mode the ICR is a single 64-bit register:
/// destination in bits [63:32], command word in bits [31:0].
const IA32_X2APIC_ICR: u32 = 0x830;

/// CPUID.01H:ECX bit 21 — x2APIC supported.
const CPUID_ECX_X2APIC: u32 = 1 << 21;

/// True once the local APIC is driven through x2APIC MSRs rather than the
/// xAPIC MMIO window. Decided once on the BSP at Phase 5 from CPUID.01H:ECX[21];
/// each AP mirrors the mode by setting `IA32_APIC_BASE.EXTD` in [`init_ap`]
/// (EXTD is per-CPU MSR state). x2APIC support is uniform across a package, so a
/// single global flag is correct. The write happens before any AP exists, so
/// `Relaxed` ordering suffices.
#[cfg(not(test))]
static X2APIC_ENABLED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Whether this CPU drives the APIC through x2APIC MSRs.
#[cfg(not(test))]
#[inline]
fn x2apic_enabled() -> bool
{
    X2APIC_ENABLED.load(core::sync::atomic::Ordering::Relaxed)
}

/// Returns true when the CPU advertises x2APIC (CPUID.01H:ECX[21]).
#[cfg(not(test))]
fn x2apic_supported() -> bool
{
    let (_eax, _ebx, ecx, _edx) = cpu::cpuid(1);
    ecx & CPUID_ECX_X2APIC != 0
}

/// Switch the executing CPU into x2APIC mode by setting `IA32_APIC_BASE.EXTD`
/// (preserving the global-enable bit firmware already set).
///
/// # Safety
/// Ring 0. The CPU must advertise x2APIC (caller checks [`x2apic_supported`]).
#[cfg(not(test))]
unsafe fn enable_x2apic_this_cpu()
{
    // SAFETY: IA32_APIC_BASE exists on every x86-64 local APIC; ring 0.
    let base = unsafe { cpu::read_msr(IA32_APIC_BASE) };
    // SAFETY: as for the read; the CPU advertises x2APIC (caller's contract),
    // so setting EXTD beside the firmware's global enable is valid.
    unsafe {
        cpu::write_msr(
            IA32_APIC_BASE,
            base | APIC_BASE_GLOBAL_ENABLE | APIC_BASE_X2APIC_ENABLE,
        );
    }
}

// ── APIC register access ──────────────────────────────────────────────────────

/// The x2APIC MSR index of the local-APIC register at `offset` bytes from the
/// xAPIC base. A register offset is below `0x1000`, so the sum does not wrap.
#[cfg(not(test))]
fn x2apic_msr(offset: usize) -> u32
{
    0x800u32.wrapping_add((offset >> 4) as u32)
}

/// The direct-map address of the local-APIC register at `offset` bytes from the
/// xAPIC base. Address arithmetic: wraps, as a release build already did.
#[cfg(not(test))]
fn xapic_register(offset: usize) -> usize
{
    (super::paging::direct_map_base().wrapping_add(super::platform::lapic_base()) as usize)
        .wrapping_add(offset)
}

/// Write `val` to the local-APIC register at `offset` bytes from the xAPIC
/// base (an x2APIC MSR index of `0x800 + (offset >> 4)` in x2APIC mode).
///
/// The ICR is sent via [`apic_send_icr`] and must not pass through here.
///
/// # Safety
/// Must only be called after Phase 3 (direct map active) and with a valid
/// 16-byte-aligned APIC register offset.
#[cfg(not(test))]
pub(super) unsafe fn apic_write(offset: usize, val: u32)
{
    if x2apic_enabled()
    {
        // SAFETY: offset names a valid 16-byte-aligned APIC register; ring 0.
        unsafe { cpu::write_msr(x2apic_msr(offset), u64::from(val)) };
        return;
    }
    let vaddr = xapic_register(offset);
    // SAFETY: vaddr is within the direct-mapped APIC MMIO region.
    unsafe {
        core::ptr::write_volatile(vaddr as *mut u32, val);
    }
}

/// Read the local-APIC register at `offset` bytes from the xAPIC base (an
/// x2APIC MSR index of `0x800 + (offset >> 4)` in x2APIC mode).
#[cfg(not(test))]
pub(super) fn apic_read(offset: usize) -> u32
{
    if x2apic_enabled()
    {
        // SAFETY: offset names a valid 16-byte-aligned APIC register; ring 0.
        return unsafe { cpu::read_msr(x2apic_msr(offset)) as u32 };
    }
    let vaddr = xapic_register(offset);
    // SAFETY: vaddr is within the direct-mapped APIC MMIO region.
    unsafe { core::ptr::read_volatile(vaddr as *const u32) }
}

// ── Public interface ──────────────────────────────────────────────────────────

/// Initialise interrupt infrastructure for x86-64, allocating the I/O APICs' kept
/// redirection-entry words from `allocator` once their pins are discovered
/// (`ioapic::init_entry_storage`).
///
/// Must be called once during Phase 5, after per-CPU storage is allocated (Phase 4)
/// and before `timer::init()`.
///
/// # Safety
/// Must execute at ring 0 from a single-threaded context.
#[cfg(not(test))]
pub unsafe fn init(allocator: &mut crate::mm::BuddyAllocator)
{
    // 1. Enable SMEP + SMAP — fatal if CPU lacks support.
    // SAFETY: ring-0 single-threaded boot.
    unsafe {
        cpu::enable_smep_smap();
    }

    // 1a. Enable XSAVE (x87 | SSE | AVX in XCR0) and clear CR0.TS. The kernel
    //     never touches FP/SIMD (soft-float); each user thread's state is
    //     loaded at its switch-in (`fpu::switch_in_restore`).
    // SAFETY: ring-0 boot; IDT is loaded a few steps below — until then a
    // CR4/XCR0 fault would triple-fault the boot CPU. enable_xsave only
    // executes architected register writes that succeed when CPUID
    // advertises XSAVE; we fatal cleanly if the advertisement is absent.
    unsafe {
        fpu::enable_xsave();
    }

    // 2. Carve the BSP IST stacks out of [`BSP_IST_STACKS`] (BSS).
    let (ist1_top, ist2_top) = boot_ist_tops();

    // Derive the current kernel stack top from RSP for the initial TSS RSP0.
    // This is updated on each context switch in later phases.
    let rsp0: u64;
    // SAFETY: RSP is always readable at ring 0.
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) rsp0, options(nostack, nomem));
    }

    // 3. Load GDT + TSS.
    // SAFETY: single-threaded boot; IST stacks just allocated.
    unsafe {
        gdt::init(rsp0, ist1_top, ist2_top);
    }

    // 4. Load IDT.
    // SAFETY: GDT is loaded; KERNEL_CS selector is valid.
    unsafe {
        idt::init();
    }

    // 4a. Set the user-visible MSR controls (TSC_AUX, CPUID faulting, U_CET), with
    //     the IDT loaded so the probe table copies its NMI and #MC gates.
    // SAFETY: ring 0 on the kernel's GDT, interrupts off, before
    //     `shadow_stack::enable` (`msr_recovering`'s contract).
    unsafe {
        cpu::set_user_msr_controls();
    }

    // 4b. Switch into x2APIC mode when the CPU advertises it, before any APIC
    //     register access below: once EXTD is set the xAPIC MMIO window is
    //     gone, so the SVR/LVT writes must route through the x2APIC MSRs.
    // SAFETY: ring-0 boot; the MSR write is gated on CPUID advertisement.
    unsafe {
        if x2apic_supported()
        {
            enable_x2apic_this_cpu();
            X2APIC_ENABLED.store(true, core::sync::atomic::Ordering::Relaxed);
        }
    }
    crate::kprintln!(
        "apic: {} mode",
        if x2apic_enabled() { "x2APIC" } else { "xAPIC" }
    );

    // 5. Software-enable the local APIC.
    // Set SVR bit 8 (APIC Software Enable), program spurious vector 255, and clear bit 12
    // (EOI-broadcast suppression).
    // SAFETY: direct map / x2APIC MSRs active; SVR write is architecture-defined.
    unsafe {
        apic_write(
            APIC_SVR,
            (apic_read(APIC_SVR) | 0x100 | 0xFF) & !SVR_SUPPRESS_EOI_BROADCAST,
        );
    }

    // 6. Mask all LVT entries to prevent unexpected interrupts before the
    //    timer is configured.
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every access is to a register of this CPU's local APIC, at a constant offset"
    )]
    // SAFETY: direct map / x2APIC MSRs active; LVT mask writes are architecture-defined.
    unsafe {
        apic_write(APIC_LVT_TIMER, LVT_MASK);
        apic_write(APIC_LVT_LINT0, LVT_MASK);
        apic_write(APIC_LVT_LINT1, LVT_MASK);
        apic_write(APIC_LVT_ERROR, LVT_MASK);
        apic_write(APIC_LVT_THERMAL, LVT_MASK);
        apic_write(APIC_LVT_PERF, LVT_MASK);
    }

    // 7. Initialise the I/O APIC: discover entry count and mask all entries, then
    //    allocate the kept entry of each discovered GSI.
    // SAFETY: direct map is active; per-IOAPIC MMIO bases are mapped via the
    // arch platform layer's contribution to Phase 3 direct-map regions.
    unsafe {
        super::ioapic::init();
    }
    super::ioapic::init_entry_storage(allocator);
}

/// No-op test stub: interrupt initialisation cannot run in host unit tests.
///
/// # Safety
/// No preconditions; `unsafe` only for signature parity with the non-test item.
#[cfg(test)]
pub unsafe fn init(_allocator: &mut crate::mm::BuddyAllocator) {}

/// Initialise the BSP's own state that needs its per-CPU pointer: turn its machine
/// checks on, whose report names the CPU. Its local APIC is up since [`init`].
///
/// # Safety
/// Ring 0 on the BSP with interrupts disabled, after [`init`] and
/// `percpu::init_bsp`.
#[cfg(not(test))]
pub unsafe fn init_bsp_local()
{
    // SAFETY: ring 0 with interrupts disabled (contract); `init` loaded the GDT,
    // TSS and IDT, and `percpu::init_bsp` installed the per-CPU pointer.
    unsafe {
        super::machine_check::enable_this_cpu();
    }
}

/// No-op test stub: a CPU's control registers cannot be written in host unit
/// tests.
///
/// # Safety
/// No preconditions; `unsafe` only for signature parity with the non-test item.
#[cfg(test)]
pub unsafe fn init_bsp_local() {}

// ── APIC ID and ICR ───────────────────────────────────────────────────────────

/// Interrupt Command Register low word (bits 31:0).
const APIC_ICR_LOW: usize = 0x300;
/// Interrupt Command Register high word (bits 63:32).
const APIC_ICR_HIGH: usize = 0x310;

/// ICR delivery pending bit (bit 12 of `ICR_LOW`).
const ICR_PENDING: u32 = 1 << 12;
/// ICR value for INIT IPI: level-assert, trigger=level, delivery=INIT.
const ICR_INIT_ASSERT: u32 = 0x0000_C500;
/// ICR value for INIT de-assert (clears INIT notification).
const ICR_INIT_DEASSERT: u32 = 0x0000_8500;
/// ICR base value for STARTUP IPI: delivery=STARTUP, vector in bits[7:0].
const ICR_SIPI_BASE: u32 = 0x0000_4600;
/// IPI vector for TLB shootdown requests.
pub const IPI_VECTOR_TLB_SHOOTDOWN: u8 = 250;
/// IPI vector for waking idle CPUs.
pub const IPI_VECTOR_WAKEUP: u8 = 251;

/// Base pointer for the per-CPU `[AtomicU32; cpu_count]` NMI-backtrace request-count slab,
/// allocated by [`init_nmi_backtrace_storage`] before AP bringup and read through
/// [`nmi_backtrace_request`]. Sized to `cpu_count` rather than `MAX_CPUS`. The count
/// protocol is specified in core/kernel/docs/scheduling-internals.md
/// § `nmi_stub` / `nmi_handler`.
#[cfg(not(test))]
static NMI_BACKTRACE_PTR: core::sync::atomic::AtomicPtr<core::sync::atomic::AtomicU32> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// The NMI-backtrace request slab: one request count per CPU.
const NMI_BACKTRACE_SLAB: crate::sched::PerCpuSlab =
    crate::sched::PerCpuSlab::of::<core::sync::atomic::AtomicU32>("NMI_BACKTRACE");
const _: () = assert!(
    NMI_BACKTRACE_SLAB.sized_at_every_width(),
    "NMI_BACKTRACE slab overflows"
);

/// Allocate the per-CPU NMI-backtrace request slab sized to `cpu_count`,
/// zero-filled (each count starts at 0). Called from [`super::init_ap_percpu_storage`]
/// (reached from `sched::init_per_cpu_storage` in Phase 4), before AP bringup.
#[cfg(not(test))]
pub fn init_nmi_backtrace_storage(cpu_count: usize, allocator: &mut crate::mm::BuddyAllocator)
{
    let ptr = crate::sched::alloc_per_cpu_slab::<core::sync::atomic::AtomicU32>(
        NMI_BACKTRACE_SLAB,
        cpu_count,
        allocator,
    );
    NMI_BACKTRACE_PTR.store(ptr, core::sync::atomic::Ordering::Release);
}

/// Return CPU `cpu`'s pending NMI-backtrace request count, or `None` if `cpu` is out of
/// range or the slab is not yet allocated.
#[cfg(not(test))]
pub fn nmi_backtrace_request(cpu: usize) -> Option<&'static core::sync::atomic::AtomicU32>
{
    let cpu_count = crate::sched::CPU_COUNT.load(core::sync::atomic::Ordering::Relaxed) as usize;
    if cpu >= cpu_count
    {
        return None;
    }
    let base = NMI_BACKTRACE_PTR.load(core::sync::atomic::Ordering::Acquire);
    if base.is_null()
    {
        return None;
    }
    // SAFETY: cpu < cpu_count; the slab covers cpu_count slots.
    let slot = unsafe { base.add(cpu) };
    // SAFETY: every slot is a zero-initialised AtomicU32, live for the kernel's
    // lifetime.
    Some(unsafe { &*slot })
}

/// ICR delivery-mode + level encoding for an NMI IPI (`delivery_mode`=4 = NMI,
/// level=assert, trigger=edge, `dest_shorthand`=none, vector=0/ignored).
const ICR_NMI: u32 = 0x0000_4400;

/// Issue one ICR command targeting hardware APIC ID `dest`.
///
/// xAPIC mode waits for the ICR to be idle ([`wait_icr_idle`]), then writes
/// `ICR_HIGH` (destination) and `ICR_LOW` (command), all with interrupts
/// disabled: writing `ICR_LOW` sends to whatever `ICR_HIGH` holds, so an
/// interrupt handler that sent its own IPI between the two writes would
/// redirect this command to its destination, and one that sent between the
/// wait and the writes would leave a send pending under them. x2APIC mode
/// writes the single 64-bit `IA32_X2APIC_ICR` MSR with the full 32-bit
/// destination in the high dword, one write that no interrupt can split.
///
/// The caller's earlier stores (a shootdown request, the NMI-backtrace count)
/// are visible to the target before the IPI arrives: the x2APIC MSR write is not
/// serializing, so this function fences first ([`cpu::x2apic_wrmsr_fence`]),
/// and in xAPIC mode the MMIO store to the ICR is ordered after earlier stores
/// by x86 store ordering.
///
/// # Safety
/// Ring 0; `dest` must be a valid APIC ID and `cmd` a valid ICR command word.
#[cfg(not(test))]
unsafe fn apic_send_icr(dest: u32, cmd: u32)
{
    if x2apic_enabled()
    {
        cpu::x2apic_wrmsr_fence();
        // SAFETY: IA32_X2APIC_ICR is writable in x2APIC mode; ring 0.
        unsafe { cpu::write_msr(IA32_X2APIC_ICR, (u64::from(dest) << 32) | u64::from(cmd)) };
        return;
    }
    // xAPIC destinations are 8-bit; a wider ID would truncate and deliver the
    // IPI (possibly INIT/SIPI) to the wrong CPU. IDs > 255 only exist on
    // x2APIC systems, so reaching here means a mode-selection bug.
    if dest > 0xFF
    {
        crate::fatal("apic_send_icr: APIC ID > 255 requires x2APIC");
    }
    // SAFETY: ring 0 (this function's contract); restored below.
    let saved = unsafe { cpu::save_and_disable_interrupts() };
    // SAFETY: xAPIC mode (checked above); polls ICR_LOW only.
    unsafe { wait_icr_idle() };
    // SAFETY: APIC MMIO is valid; ICR_HIGH takes the destination in bits [31:24].
    unsafe {
        apic_write(APIC_ICR_HIGH, dest << 24);
    }
    // SAFETY: APIC MMIO is valid; cmd is a valid ICR command word (caller's
    // contract), and writing ICR_LOW sends it to the destination set above,
    // which no interrupt could overwrite with interrupts disabled.
    unsafe {
        apic_write(APIC_ICR_LOW, cmd);
    }
    // SAFETY: saved came from save_and_disable_interrupts on this CPU.
    unsafe { cpu::restore_interrupts(saved) };
}

/// Wall-clock budget for the ICR delivery-status bit to clear, in microseconds. A healthy
/// local APIC clears it within microseconds, so the budget only separates a stuck APIC from
/// a slow one: a tuning value that bounds no capacity.
const ICR_IDLE_BUDGET_US: u64 = 1_000_000;

/// Spin until the ICR delivery status bit clears (IPI accepted by hardware); a no-op in x2APIC
/// mode, which has no delivery-status bit. Time bound and fatal policy:
/// core/kernel/docs/scheduling-internals.md § `wait_icr_idle` discipline.
#[cfg(not(test))]
unsafe fn wait_icr_idle()
{
    if x2apic_enabled()
    {
        return;
    }
    let idle = crate::bounded_wait::spin_until(
        || apic_read(APIC_ICR_LOW) & ICR_PENDING == 0,
        super::timer::elapsed_us,
        ICR_IDLE_BUDGET_US,
    );
    if !idle
    {
        crate::fatal("wait_icr_idle: APIC ICR delivery-status stuck for 1 s");
    }
}

/// Send an INIT IPI to the AP identified by `target_apic_id`.
///
/// Follows the Intel SDM sequence: assert INIT, wait for delivery, then
/// de-assert INIT.
#[cfg(not(test))]
unsafe fn send_init_ipi(target_apic_id: u32)
{
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every call is a step of the one INIT assert/de-assert sequence to \
                  `target_apic_id`"
    )]
    // SAFETY: ICR writes follow the Intel SDM INIT assert/de-assert sequence.
    unsafe {
        apic_send_icr(target_apic_id, ICR_INIT_ASSERT);
        wait_icr_idle();
        apic_send_icr(target_apic_id, ICR_INIT_DEASSERT);
        wait_icr_idle();
    }
}

/// Send a STARTUP IPI (SIPI) to the AP identified by `target_apic_id`.
///
/// `vector` is the SIPI vector byte: the AP starts executing at physical
/// address `vector << 12`. Must be < 256 (< 1 MiB physical address).
#[cfg(not(test))]
unsafe fn send_sipi(target_apic_id: u32, vector: u8)
{
    // SAFETY: ICR SIPI write follows the Intel SDM STARTUP sequence.
    unsafe {
        apic_send_icr(target_apic_id, ICR_SIPI_BASE | vector as u32);
    }
    // SAFETY: wait_icr_idle polls ICR_LOW until delivery status clears.
    unsafe {
        wait_icr_idle();
    }
}

/// Send a TLB shootdown IPI to a target CPU.
///
/// # Safety
/// - `target_apic_id` must be a valid APIC ID of an online CPU
/// - Caller must ensure the TLB shootdown protocol state is set up correctly
#[cfg(not(test))]
pub unsafe fn send_tlb_shootdown_ipi(target_apic_id: u32)
{
    // SAFETY: fixed delivery mode (0), vector 250, level=0, trigger=edge.
    unsafe {
        apic_send_icr(target_apic_id, u32::from(IPI_VECTOR_TLB_SHOOTDOWN));
    }
}

// The host tests' machine stands in for it.
#[cfg(test)]
pub use crate::host::arch::send_wakeup_ipi;

/// Send a wakeup IPI to a target CPU.
///
/// Used to break an idle CPU out of `hlt` when work is enqueued on its run queue.
/// The handler itself just sends EOI; the interrupt breaks the halt state.
///
/// # Safety
/// `target_apic_id` must be a valid APIC ID of an online CPU.
#[cfg(not(test))]
pub unsafe fn send_wakeup_ipi(target_apic_id: u32)
{
    // SAFETY: fixed delivery mode (0), vector 251, level=0, trigger=edge.
    unsafe {
        apic_send_icr(target_apic_id, u32::from(IPI_VECTOR_WAKEUP));
    }
}

/// Send an NMI (vector 2) to a target CPU. Used by [`request_nmi_backtrace`]
/// (core/kernel/docs/scheduling-internals.md § IPI Watchdog Ladder and
/// § `nmi_stub` / `nmi_handler`).
///
/// # Safety
/// `target_apic_id` must be a valid APIC ID of an online CPU.
#[cfg(not(test))]
pub unsafe fn send_nmi_to(target_apic_id: u32)
{
    // SAFETY: ICR_NMI encodes delivery_mode=NMI (4), level=assert, trigger=edge.
    unsafe {
        apic_send_icr(target_apic_id, ICR_NMI);
    }
}

// ── NMI backtraces ────────────────────────────────────────────────────────────

/// Number of NMI backtraces any CPU has finished printing: `idt::nmi_handler` increments it
/// after its last line, and [`dump_remote_frame`] waits for it to move. The count protocol is
/// specified in core/kernel/docs/scheduling-internals.md § `nmi_stub` / `nmi_handler`.
#[cfg(not(test))]
pub static NMI_BACKTRACES_PRINTED: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

/// Wall-clock budget, in microseconds, for a CPU sent an NMI backtrace request to finish
/// printing its frame ([`dump_remote_frame`]). The NMI is taken at once whatever the target's
/// interrupt state, and the frame is five lines of serial output, so the budget only bounds
/// the wait for a CPU that no NMI reaches: a tuning value that bounds no capacity.
#[cfg(not(test))]
const REMOTE_FRAME_BUDGET_US: u64 = 1_000_000;

/// Ask CPU `cpu` to print its interrupted frame: add one to its NMI-backtrace request count
/// and send it an NMI. Returns false, sending nothing, when `cpu` is past the boot CPUs or the
/// request slab is not yet allocated. The senders are the synchronous-IPI watchdog's Phase C
/// ([`wait_for_ack`]) and [`dump_remote_frame`].
#[cfg(not(test))]
pub fn request_nmi_backtrace(cpu: usize) -> bool
{
    let Some(pending) = nmi_backtrace_request(cpu)
    else
    {
        return false;
    };
    pending.fetch_add(1, core::sync::atomic::Ordering::Release);
    // SAFETY: `cpu` is below CPU_COUNT (`nmi_backtrace_request` checked it), and the APIC id
    // slab is read-only after boot.
    let apic_id = unsafe { crate::percpu::apic_id_for(cpu) };
    // SAFETY: apic_id is the hardware LAPIC id of a boot CPU.
    unsafe {
        send_nmi_to(apic_id);
    }
    true
}

/// Have CPU `cpu`, which the softlockup watchdog's heartbeat checks found silent, print its
/// own interrupted frame through an NMI ([`request_nmi_backtrace`]), and wait up to
/// [`REMOTE_FRAME_BUDGET_US`] for a backtrace to finish printing, so the caller's report does
/// not interleave with it. Returns whether one finished within the budget. Another sender's
/// backtrace finishing in the window also ends the wait; the frame lines name their CPU.
///
/// The NMI handler's output does not wait for the console lock (`console::nmi_write_fmt`
/// takes it by swap), so this wait, before the caller prints anything, is what keeps the
/// two apart.
#[cfg(not(test))]
pub fn dump_remote_frame(cpu: usize) -> bool
{
    let before = NMI_BACKTRACES_PRINTED.load(core::sync::atomic::Ordering::Acquire);
    if !request_nmi_backtrace(cpu)
    {
        return false;
    }
    crate::bounded_wait::spin_until(
        || NMI_BACKTRACES_PRINTED.load(core::sync::atomic::Ordering::Acquire) != before,
        super::timer::elapsed_us,
        REMOTE_FRAME_BUDGET_US,
    )
}

// ── Synchronous-IPI watchdog ──────────────────────────────────────────────────

/// Context passed to [`wait_for_ack`] by every synchronous IPI sender: `op_name` and
/// `target_cpu` are diagnostic, `resend` re-emits the IPI at Phase B. Field semantics are
/// specified in core/kernel/docs/scheduling-internals.md § IPI Watchdog Ladder.
pub struct IpiWaitCtx<'a>
{
    pub op_name: &'static str,
    pub target_cpu: usize,
    pub resend: &'a dyn Fn(),
}

/// Synchronous-IPI ack wait with re-send and NMI-backtrace escalation, bounded in the time it
/// spends listening (`bounded_wait::PassClock`). The phase ladder (A-D) and its stall report
/// are specified in core/kernel/docs/scheduling-internals.md § IPI Watchdog Ladder.
///
/// # Safety
/// Ring 0, inside the call envelope (preemption disabled, `IF=1`, side-effect-free `cond`) that
/// core/kernel/docs/scheduling-internals.md § IPI Watchdog Ladder specifies; the caller saves
/// and restores the surrounding interrupt state.
#[cfg(not(test))]
pub unsafe fn wait_for_ack(mut cond: impl FnMut() -> bool, ctx: &IpiWaitCtx<'_>)
{
    use crate::bounded_wait::{ACK_PASS_BOUND_US, AckLadder, AckStep, PassClock};

    // A clock-less wait (`elapsed_us` not yet calibrated) runs on the spin-count estimate,
    // so it is bounded too.
    let mut clock = PassClock::start(super::timer::elapsed_us(), ACK_PASS_BOUND_US);
    let mut ladder = AckLadder::new();
    loop
    {
        if cond()
        {
            return;
        }
        core::hint::spin_loop();
        let time = clock.pass(super::timer::elapsed_us());
        let step = ladder.step(&time);
        // A pass that nested a long handler may have missed an ack that landed meanwhile:
        // look again before acting.
        if step == AckStep::Wait || cond()
        {
            continue;
        }
        match step
        {
            AckStep::Wait =>
            {}
            AckStep::Resend => (ctx.resend)(),
            AckStep::Backtrace =>
            {
                request_nmi_backtrace(ctx.target_cpu);
            }
            AckStep::ReportStall => crate::kprintln!(
                warn: "ipi: ack wait stalled, target_cpu={} op={} waited={} ms wall={} ms \
                       longest_pass={} ms",
                ctx.target_cpu,
                ctx.op_name,
                time.listened / 1_000,
                time.wall / 1_000,
                time.longest_pass / 1_000
            ),
            AckStep::Fatal =>
            {
                crate::kprintln_direct!(
                    emergency: "ipi: never acked, target_cpu={} op={} waited={} ms wall={} ms",
                    ctx.target_cpu,
                    ctx.op_name,
                    time.listened / 1_000,
                    time.wall / 1_000
                );
                crate::fatal("ipi: target CPU never acked");
            }
        }
    }
}

/// Start an AP, at boot or after its stop, using the INIT + 2×SIPI sequence (Intel
/// SDM Vol. 3A §8.4.4.1).
///
/// Waits ~10 ms after INIT and ~200 µs after each SIPI.
/// `target_apic_id`: hardware LAPIC ID of the target AP.
/// `trampoline_phys`: 4 KiB-aligned physical address < 1 MiB of the AP trampoline.
///
/// # Safety
/// Ring 0 on any other online CPU, with its IDT loaded and its local APIC enabled,
/// after `timer::init` found the TSC rate `timer::delay_us` needs. No other start is
/// under way, and `ap_trampoline::prepare_start` wrote the target's parameters to the
/// page, which `ap_trampoline::setup_trampoline` filled.
#[cfg(not(test))]
pub unsafe fn start_ap(target_apic_id: u32, trampoline_phys: u64)
{
    let vector = (trampoline_phys >> 12) as u8;
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every call is a step of the one Intel SDM INIT-SIPI-SIPI sequence to \
                  `target_apic_id`"
    )]
    // SAFETY: this CPU's local APIC is enabled, the page holds the target's start code
    // and parameters, and the TSC rate is known (contract).
    unsafe {
        send_init_ipi(target_apic_id);
        super::timer::delay_us(10_000); // 10 ms after INIT (Intel SDM §8.4.4.1)
        send_sipi(target_apic_id, vector);
        super::timer::delay_us(200); // 200 µs after first SIPI
        send_sipi(target_apic_id, vector); // second SIPI per Intel spec
        super::timer::delay_us(200);
    }
}

/// CPU `cpu`'s device-interrupt slots, for `irq::redeliver`.
#[cfg(not(test))]
pub fn device_slots(cpu: usize) -> &'static [crate::irq::SlotEntry]
{
    super::ioapic::slots_of(cpu)
}

/// Initialise the local APIC for an AP.
///
/// Also sets the CPU's control registers and MSRs, and turns its machine checks
/// on. Software-enables the LAPIC and masks all LVT entries.
/// Call before `timer::init_ap` so the APIC is active before the timer starts.
///
/// # Safety
/// Ring 0, interrupts disabled. The AP must have loaded its GDT, TSS and IDT, and
/// `percpu::init_ap` must have installed its per-CPU pointer. It must have no
/// supervisor shadow stack yet: the call comes before `shadow_stack::enable`. The
/// boot CPU has run [`init`], which chooses the APIC mode, with the direct map
/// active.
#[cfg(not(test))]
pub unsafe fn init_ap()
{
    // Per-CPU CR4/CR0/XCR0 setup. The AP trampoline only sets CR4.PAE (plus
    // CR4.LA57 under 5-level paging); SMEP, SMAP, OSXSAVE, and CR0 (TS clear) are per-CPU
    // state that must be re-established on each hart.
    // SAFETY: ring-0 AP boot; IDT loaded by caller (kernel_entry_ap); CPUID
    // gates the enable so a missing feature halts cleanly.
    unsafe {
        cpu::enable_smep_smap();
    }
    // SAFETY: as for SMEP/SMAP: ring-0 AP boot, IDT loaded, CPUID-gated.
    unsafe {
        fpu::enable_xsave();
    }
    // SAFETY: ring 0 on the AP's GDT and TSS, IDT loaded, its per-CPU pointer
    // installed, interrupts off.
    unsafe {
        super::machine_check::enable_this_cpu();
    }
    // SAFETY: ring 0 on the AP's GDT, IDT loaded, interrupts off, before
    // `shadow_stack::enable` (`msr_recovering`'s contract).
    unsafe {
        cpu::set_user_msr_controls();
    }

    // Mirror the BSP's APIC mode: EXTD is per-CPU MSR state that must be set on
    // each CPU before any APIC register access. The mode is decided once on
    // the BSP in `init`.
    // SAFETY: ring-0 AP boot; only writes EXTD when the BSP chose x2APIC.
    unsafe {
        if x2apic_enabled()
        {
            enable_x2apic_this_cpu();
        }
    }

    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every access is to a register of this CPU's local APIC, at a constant offset"
    )]
    // SAFETY: AP has loaded GDT/IDT; direct map / x2APIC MSRs active; SVR and LVT writes are architecture-defined.
    unsafe {
        apic_write(
            APIC_SVR,
            (apic_read(APIC_SVR) | 0x100 | 0xFF) & !SVR_SUPPRESS_EOI_BROADCAST,
        );
        apic_write(APIC_LVT_TIMER, LVT_MASK);
        apic_write(APIC_LVT_LINT0, LVT_MASK);
        apic_write(APIC_LVT_LINT1, LVT_MASK);
        apic_write(APIC_LVT_ERROR, LVT_MASK);
        apic_write(APIC_LVT_THERMAL, LVT_MASK);
        apic_write(APIC_LVT_PERF, LVT_MASK);
    }
}

/// No-op test stub.
#[cfg(test)]
pub unsafe fn init_ap() {}

/// Deliver this CPU's performance-counter overflow interrupt as an NMI
/// ([`LVT_PERF_NMI`]): the hardlockup detector's arming, and its re-arm after
/// each overflow, since a delivery masks the entry
/// (`pmu::arm_hardlockup`, `pmu::rearm_hardlockup`).
///
/// # Safety
/// Ring 0 on a CPU whose local APIC is initialised; NMI context included.
#[cfg(not(test))]
pub(super) unsafe fn deliver_perf_as_nmi()
{
    // SAFETY: direct map / x2APIC MSRs active (contract); the LVT write is
    // architecture-defined and touches only the performance-counter entry.
    unsafe { apic_write(APIC_LVT_PERF, LVT_PERF_NMI) };
}

/// Disable interrupts and return the previous IF state.
///
/// Returns `true` if interrupts were enabled before the call.
#[expect(
    dead_code,
    reason = "required by the arch interface (core/kernel/docs/arch-interface.md § `interrupts`); \
              no in-tree caller"
)]
pub fn disable() -> bool
{
    let rflags: u64;
    // SAFETY: pushfq/cli are always safe at ring 0; disables interrupts via x86 primitives.
    // `nostack` is intentionally absent: `pushfq` writes 8 bytes below RSP.
    // See `cpu::save_and_disable_interrupts` for the full rationale.
    unsafe {
        core::arch::asm!(
            "pushfq",
            "pop {0}",
            "cli",
            out(reg) rflags,
        );
    }
    rflags & (1 << 9) != 0 // IF is bit 9
}

/// Enable interrupts.
///
/// # Safety
/// IDT must be loaded before calling this function.
#[cfg(not(test))]
pub unsafe fn enable()
{
    // SAFETY: `sti` sets RFLAGS.IF, which lies outside the set
    // `preserves_flags` covers (the status flags, DF, and the floating-point
    // state); it touches no memory and no register. Caller guarantees the
    // IDT is valid. `nomem` is omitted so no memory operation is reordered
    // across the enable (see `cpu::disable_interrupts`).
    unsafe {
        core::arch::asm!("sti", options(nostack, preserves_flags));
    }
}

#[cfg(test)]
pub use crate::host::arch::enable;

/// Return `true` if the interrupt flag (IF) is set in RFLAGS.
pub fn are_enabled() -> bool
{
    let rflags: u64;
    // SAFETY: pushfq is always safe at ring 0; reads RFLAGS non-destructively.
    // `nostack` is intentionally absent: `pushfq` writes 8 bytes below RSP.
    // See `cpu::save_and_disable_interrupts` for the full rationale.
    unsafe {
        core::arch::asm!(
            "pushfq",
            "pop {0}",
            out(reg) rflags,
        );
    }
    rflags & (1 << 9) != 0
}

/// Send the end-of-interrupt notification to the local APIC, for a vector no I/O
/// APIC entry names (the timer and the IPIs); a device interrupt is acknowledged
/// through [`acknowledge`].
///
/// Must be called from within an interrupt handler before returning.
#[cfg(not(test))]
pub fn eoi()
{
    // SAFETY: direct map is active; APIC EOI write is always safe.
    unsafe {
        apic_write(APIC_EOI, 0);
    }
}

/// No-op test stub.
#[cfg(test)]
pub fn eoi() {}

/// Acknowledge a device interrupt at the controller after its dispatch: the local
/// APIC's EOI ([`eoi`]), sent under the I/O APIC's register lock
/// ([`super::ioapic::serialized`]). The EOI of a level-triggered vector is
/// broadcast to the I/O APICs, which clear the Remote IRR of each entry naming the
/// vector. QEMU's I/O APIC, under a split irqchip, applies that broadcast as a read
/// and a write of the whole entry, outside the lock its register writes take, so an
/// entry write landing between the two is lost or restores the Remote IRR the
/// broadcast cleared. The EOI is a trapping write, done when the broadcast is, and
/// every entry write ([`super::ioapic::route`], [`mask`], [`unmask`], a pin EOI of
/// [`acknowledge_lost`] or the stuck-entry check) holds the same lock, so none
/// overlaps it.
///
/// Must be called from within an interrupt handler before returning.
/// `_irq` is ignored (the local-APIC EOI register is level-independent).
#[cfg(not(test))]
pub fn acknowledge(_irq: u32)
{
    super::ioapic::serialized(eoi);
}

/// No-op test stub.
#[cfg(test)]
pub fn acknowledge(_irq: u32) {}

/// End a delivery of line `irq` that the executing CPU accepted and lost to the
/// INIT that started it again, at the line's I/O APIC
/// ([`super::ioapic::release_lost`]). The INIT cleared the vector from the local
/// APIC, whose EOI would find nothing in service and broadcast nothing. A message
/// target has no entry, and needs none. The line is masked, and the CPU serves no
/// interrupt.
#[cfg(not(test))]
pub fn acknowledge_lost(irq: u32)
{
    super::ioapic::release_lost(irq);
}

/// The offset from the ISR or IRR base of the bank holding `vector`'s bit, and the bit
/// within that bank.
const fn vector_bank(vector: u8) -> (usize, u32)
{
    (((vector >> 5) as usize) << 4, (vector & 0x1F) as u32)
}

/// Whether the executing CPU's local APIC holds `vector` in its IRR (accepted, not yet
/// taken) or ISR (taken, not yet EOI'd). Read by the I/O APIC's stuck-entry check, with
/// interrupts disabled, so neither bit moves between the two reads (`ioapic` module doc
/// § Stuck entries).
#[cfg(not(test))]
pub fn vector_held(vector: u8) -> bool
{
    let (bank, bit) = vector_bank(vector);
    let held = apic_read(APIC_ISR.wrapping_add(bank)) | apic_read(APIC_IRR.wrapping_add(bank));
    held & (1u32 << bit) != 0
}

/// The device vectors of bank `bank` of the IRR, which holds vectors `32 * bank` to
/// `32 * bank + 31`.
const fn device_vectors_in(bank: u32) -> u32
{
    let mut bits = 0;
    let mut bit = 0;
    while bit < 32
    {
        let vector = bank.wrapping_mul(32).wrapping_add(bit);
        if vector >= super::ioapic::DEVICE_VECTOR_BASE as u32
            && vector <= super::ioapic::DEVICE_VECTOR_LAST as u32
        {
            bits |= 1 << bit;
        }
        bit = bit.wrapping_add(1);
    }
    bits
}

/// Whether the executing CPU's local APIC accepted a device interrupt it has not
/// taken, with interrupts disabled: the last check before a sleep
/// (`sleep::enter`), which would lose it.
#[cfg(not(test))]
pub fn device_interrupt_pending() -> bool
{
    (0u32..8).any(|bank| {
        let irr = apic_read(APIC_IRR.wrapping_add((bank as usize) << 4));
        irr & device_vectors_in(bank) != 0
    })
}

/// Mask (disable delivery of) GSI `irq` at the I/O APIC; a no-op for a GSI no
/// discovered I/O APIC owns, including every GSI before Phase 5 init.
#[cfg(not(test))]
pub fn mask(irq: u32)
{
    // SAFETY: IOAPIC is initialised in Phase 5 before any device IRQs fire.
    unsafe { super::ioapic::mask(irq) }
}

/// No-op test stub.
#[cfg(test)]
pub fn mask(_irq: u32) {}

/// Unmask (enable delivery of) GSI `irq` at the I/O APIC. Called by `irq::ack`
/// (`SYS_IRQ_ACK`) and by a binding's removal to re-enable delivery once no binding on
/// the line owes an acknowledgement, only for a routed GSI (one with a device vector) and
/// under `irq`'s routing lock, so no route release runs between its check and this unmask.
#[cfg(not(test))]
pub fn unmask(irq: u32)
{
    // SAFETY: IOAPIC is initialised in Phase 5.
    unsafe { super::ioapic::unmask(irq) }
}

/// No-op test stub.
#[cfg(test)]
pub fn unmask(_irq: u32) {}

/// The formats the kernel hands out (`irq::set_remap`): [`REMAP_OFF`], [`REMAP_ON`] or
/// [`REMAP_ON_EXTENDED`]. Written and read under `irq`'s routing lock, so `Relaxed`.
#[cfg(not(test))]
static REMAP: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(REMAP_OFF);

/// [`REMAP`]: compatibility formats.
const REMAP_OFF: u8 = 0;
/// [`REMAP`]: remappable formats, 8-bit destinations.
const REMAP_ON: u8 = 1;
/// [`REMAP`]: remappable formats, 32-bit destinations.
const REMAP_ON_EXTENDED: u8 = 2;

/// The formats the kernel hands out.
#[cfg(not(test))]
fn remap() -> crate::irq::Remap
{
    match REMAP.load(core::sync::atomic::Ordering::Relaxed)
    {
        REMAP_ON => crate::irq::Remap::On { extended: false },
        REMAP_ON_EXTENDED => crate::irq::Remap::On { extended: true },
        _ => crate::irq::Remap::Off,
    }
}

/// Switch the formats the kernel hands out. Called by `irq::set_remap` under `irq`'s
/// routing lock, with no source holding a vector.
///
/// # Errors
/// None on x86-64.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the Result is the cross-arch contract `irq::set_remap` calls; riscv64's \
              implementation returns `NotSupported`"
)]
#[cfg(not(test))]
pub fn set_remap(remap: crate::irq::Remap) -> Result<(), crate::irq::RemapError>
{
    let value = match remap
    {
        crate::irq::Remap::Off => REMAP_OFF,
        crate::irq::Remap::On { extended: false } => REMAP_ON,
        crate::irq::Remap::On { extended: true } => REMAP_ON_EXTENDED,
    };
    REMAP.store(value, core::sync::atomic::Ordering::Relaxed);
    Ok(())
}

/// Whether a CPU with logical index `cpu` and APIC id `apic_id` can be named by the
/// formats `remap` selects: in the compatibility formats an id the 8-bit physical
/// destination field of a redirection entry or a message names (below `0xFF`, the
/// broadcast id; module doc of [`super::ioapic`] § Destination); in the remappable ones
/// a CPU whose device vectors have handles (below [`super::remap::REMAP_CPU_LIMIT`]),
/// with an id the remapping entry's destination holds (any, when it is 32 bits).
const fn nameable(cpu: usize, apic_id: u32, remap: crate::irq::Remap) -> bool
{
    let narrow = apic_id < super::ioapic::BROADCAST_APIC_ID;
    match remap
    {
        crate::irq::Remap::Off => narrow,
        crate::irq::Remap::On { extended } =>
        {
            cpu < super::remap::REMAP_CPU_LIMIT && (extended || narrow)
        }
    }
}

/// Whether CPU `cpu` (a logical index below `CPU_COUNT`) can take a source: a CPU the
/// current formats can name ([`nameable`]), with a free device vector.
#[cfg(not(test))]
fn can_take_source(cpu: usize) -> bool
{
    // SAFETY: `next_target_cpu` passes only indices below CPU_COUNT; the APIC id slab is
    // read-only after boot.
    let apic_id = unsafe { crate::percpu::apic_id_for(cpu) };
    nameable(cpu, apic_id, remap()) && super::ioapic::has_free_vector(cpu)
}

/// The handle of `target`'s device vector ([`super::remap::handle`]), or `None` when the
/// target has none.
#[cfg(not(test))]
fn handle_of(target: crate::irq::Target) -> Option<u16>
{
    super::remap::handle(target.cpu as usize, u8::try_from(target.slot).ok()?)
}

/// The remapping entry an IOMMU needs for `target` (`irq::remap_entry`), packed for
/// `SYS_CAP_INFO`'s `CAP_INFO_IRQ_REMAP_ENTRY`: the handle in bits 15:0, the vector in
/// bits 23:16, and the destination CPU's APIC id in bits 55:24, bits 63:56 zero.
///
/// # Errors
/// `RemapError::State` with remapping off, or for a target with no handle.
#[cfg(not(test))]
pub fn remap_entry(target: crate::irq::Target) -> Result<u64, crate::irq::RemapError>
{
    if remap() == crate::irq::Remap::Off
    {
        return Err(crate::irq::RemapError::State);
    }
    let handle = handle_of(target).ok_or(crate::irq::RemapError::State)?;
    let cpu = target.cpu as usize;
    if cpu >= crate::sched::CPU_COUNT.load(core::sync::atomic::Ordering::Relaxed) as usize
    {
        return Err(crate::irq::RemapError::State);
    }
    // SAFETY: `cpu` is below CPU_COUNT; the APIC id slab is read-only after boot.
    let apic_id = unsafe { crate::percpu::apic_id_for(cpu) };
    Ok(syscall::remap_entry_pack(handle, target.slot, apic_id))
}

/// The handles the remapping table needs for this boot's CPUs
/// ([`super::remap::handle_count`]), for `SYS_CAP_INFO`'s `CAP_INFO_IRQ_REMAP_HANDLES`.
///
/// # Errors
/// None on x86-64.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the Result is the cross-arch contract `SYS_CAP_INFO` calls; riscv64's implementation \
              returns `NotSupported`"
)]
#[cfg(not(test))]
pub fn remap_handles() -> Result<u64, crate::irq::RemapError>
{
    let cpus = crate::sched::CPU_COUNT.load(core::sync::atomic::Ordering::Relaxed) as usize;
    Ok(super::remap::handle_count(cpus) as u64)
}

/// Route device IRQ (GSI) `irq`, leaving the line masked at the I/O APIC: choose a
/// destination CPU, assign the GSI a device vector of that CPU
/// ([`super::ioapic::assign_vector`]), and program its redirection entry with `mode`'s
/// trigger and polarity (the `SYS_IRQ_ROUTE` word, validated by the syscall). Returns
/// the CPU and vector, which `irq` keeps for [`unroute_device_irq`]. The driver unmasks via
/// `SYS_IRQ_ACK` once it has registered a handler. Called by `irq::route` for the GSI's
/// first route holder; the route is kept while a holder or a binding remains.
///
/// The destination is the boot CPU, or the next CPU in turn when that cannot take the line
/// (`irq::line_target_cpu`): one the current formats can name ([`nameable`]) and that has
/// a free device vector. With remapping off
/// the entry names the CPU's APIC id in the compatibility format; with it on, the
/// vector's handle in the remappable format ([`super::remap`]), whose remapping entry
/// devmgr has the IOMMU driver write before the line is unmasked.
///
/// # Errors
/// `NoSuchLine` when no discovered I/O APIC implements the GSI; `Exhausted` when no CPU
/// the current formats can name has a free device vector.
///
/// # Safety
/// Must be called after Phase 5 init (IOAPIC initialised), under `irq`'s routing lock.
#[cfg(not(test))]
pub unsafe fn route_device_irq(
    irq: u32,
    mode: u32,
) -> Result<crate::irq::Target, crate::irq::RouteError>
{
    if !super::ioapic::owns(irq)
    {
        return Err(crate::irq::RouteError::NoSuchLine);
    }
    let destination =
        crate::irq::line_target_cpu(can_take_source).ok_or(crate::irq::RouteError::Exhausted)?;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the destination is below CPU_COUNT, which fits u32"
    )]
    let cpu = destination as u32;
    let vector = super::ioapic::assign_vector(destination, crate::irq::Slot::Line(irq))
        .ok_or(crate::irq::RouteError::Exhausted)?;
    let target = crate::irq::Target {
        cpu,
        slot: u32::from(vector),
    };
    // `nameable` admitted the CPU, so its id fits eight bits and its vectors have
    // handles; the check keeps a failure from programming a wrong entry.
    let Some(entry_destination) = entry_destination(target)
    else
    {
        release_slot(target);
        return Err(crate::irq::RouteError::Exhausted);
    };
    // SAFETY: post-Phase-5 IOAPIC; route() installs the redirection entry masked, after
    // the vector assignment is published, and the driver unmasks via SYS_IRQ_ACK.
    unsafe {
        super::ioapic::route(irq, destination, vector, entry_destination, mode);
    }
    Ok(target)
}

/// What the redirection entry of a line routed to `target` names in the current format:
/// the CPU's APIC id, or the vector's handle with remapping on. `None` for a CPU the
/// format cannot name ([`nameable`]).
#[cfg(not(test))]
fn entry_destination(target: crate::irq::Target) -> Option<super::ioapic::Destination>
{
    if remap() != crate::irq::Remap::Off
    {
        return handle_of(target).map(super::ioapic::Destination::Remapped);
    }
    // SAFETY: a target's CPU is below CPU_COUNT (`route_device_irq` chose it); the APIC
    // id slab is read-only after boot.
    let apic_id = unsafe { crate::percpu::apic_id_for(target.cpu as usize) };
    u8::try_from(apic_id)
        .ok()
        .map(super::ioapic::Destination::Physical)
}

/// Program the I/O APIC entry of routed line `irq` again as [`route_device_irq`] did,
/// masked, on the wake from a sleep: the CPU, the vector and the mode are the route's.
/// Halts for a route no entry can name, which none is: the format changes only while no
/// line is routed ([`set_remap`]).
///
/// # Safety
/// The line is routed in `mode` to `target`; called under `irq`'s routing lock, after
/// [`resume_controllers`].
#[cfg(not(test))]
pub unsafe fn restore_route(irq: u32, target: crate::irq::Target, mode: u32)
{
    let (Ok(vector), Some(destination)) = (u8::try_from(target.slot), entry_destination(target))
    else
    {
        crate::fatal("sleep: a routed line that no I/O APIC entry can name");
    };
    // SAFETY: the I/O APICs were brought up again, under the routing lock (contract).
    unsafe { super::ioapic::restore(irq, vector, destination, mode) };
}

/// Bring the I/O APICs up again on the wake from a sleep, every entry masked
/// ([`super::ioapic::resume`]). The 8259 pair needs nothing, whatever state it woke in:
/// no local APIC and no I/O APIC entry takes its output (the LVT entries and every
/// redirection entry are masked).
///
/// # Safety
/// Ring 0 with interrupts disabled and every other CPU stopped, after the boot.
#[cfg(not(test))]
pub unsafe fn resume_controllers()
{
    // SAFETY: the I/O APICs were found at boot, and no other CPU runs (contract).
    unsafe { super::ioapic::resume() };
}

/// Test stub: routes every line to vector 0 of CPU 0.
///
/// # Safety
/// No preconditions; `unsafe` only for signature parity with the non-test item.
#[cfg(test)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the stub keeps the signature of the non-test item, which can fail"
)]
pub unsafe fn route_device_irq(
    _irq: u32,
    _mode: u32,
) -> Result<crate::irq::Target, crate::irq::RouteError>
{
    Ok(crate::irq::Target { cpu: 0, slot: 0 })
}

/// Release GSI `irq`'s route to `target` (the CPU and vector [`route_device_irq`]
/// returned): mask its redirection entry, then free its device vector on that CPU, whose
/// slot entry is cleared with a `SeqCst` store (`irq::SlotEntry`), so `irq` can then wait
/// out a delivery on that CPU that read the line from it. An interrupt already latched on
/// the vector reaches `idt::irq_dispatch` later, finds the entry free and is dropped,
/// unless the vector was reassigned before it was serviced: it then reaches the new owner
/// as one spurious delivery, which a driver tolerates as it does any interrupt its device
/// did not raise. A CPU's vectors are assigned in turn and the cursor
/// moves past a released one (`ioapic::assign_vector`), so the next route to that CPU does
/// not take it while other vectors are free. On a level-triggered line such a latched
/// delivery also leaves the entry's Remote IRR set until its EOI. The mask here
/// (`ioapic::unroute`, which also takes a level line off the CPU's level lines) writes the
/// entry from its kept low dword, whose Remote IRR bit is zero, which clears the bit on an
/// I/O APIC that lists it read/write (the ICH9); on one that makes it read-only (the
/// 82093AA) it stays set when the line is routed again before that delivery's EOI, and
/// `ioapic::route` EOIs the pin before the line is programmed again.
///
/// # Safety
/// Must be called after Phase 5 init, under `irq`'s routing lock.
#[cfg(not(test))]
pub unsafe fn unroute_device_irq(irq: u32, target: crate::irq::Target)
{
    // SAFETY: post-Phase-5 IOAPIC, under the routing lock (contract).
    unsafe { super::ioapic::unroute(irq, target.cpu as usize) };
    release_slot(target);
}

/// Free `target`'s device vector on its CPU, leaving its slot entry free. A slot past
/// the device vectors names none and is left alone.
#[cfg(not(test))]
fn release_slot(target: crate::irq::Target)
{
    if let Ok(vector) = u8::try_from(target.slot)
    {
        super::ioapic::release_vector(target.cpu as usize, vector);
    }
}

/// No-op test stub.
///
/// # Safety
/// No preconditions; `unsafe` only for signature parity with the non-test item.
#[cfg(test)]
pub unsafe fn unroute_device_irq(_irq: u32, _target: crate::irq::Target) {}

/// Take a device vector for a new message target: the next free vector of the next CPU
/// in turn (`irq::next_target_cpu`) that the current message format can name
/// ([`nameable`]: with remapping off, an APIC id a compatibility-format address names,
/// [`super::msi`]; with it on, a CPU whose vectors have handles and, unless the
/// remapping entry's destination is 32 bits, whose APIC id is below `0xFF`,
/// [`super::remap`]) and
/// that has a free one, its slot entry left
/// `irq::Slot::Unbound`. Every device vector is enabled at its local APIC from boot, so
/// the target is deliverable once the device writes the message [`message_address`] and
/// [`message_data`] give. Called by `irq::alloc_message` under `irq`'s routing lock.
///
/// # Errors
/// `Exhausted` when no such CPU has a free device vector.
#[cfg(not(test))]
pub fn alloc_message_target() -> Result<crate::irq::Target, crate::irq::RouteError>
{
    let cpu =
        crate::irq::next_target_cpu(can_take_source).ok_or(crate::irq::RouteError::Exhausted)?;
    let vector = super::ioapic::assign_vector(cpu, crate::irq::Slot::Unbound)
        .ok_or(crate::irq::RouteError::Exhausted)?;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the CPU is below CPU_COUNT, which fits u32"
    )]
    let cpu = cpu as u32;
    Ok(crate::irq::Target {
        cpu,
        slot: u32::from(vector),
    })
}

/// Free the device vector of the message target on `target`, whose slot entry no binding
/// holds. A message the device sends after this reaches `idt::irq_dispatch`, finds the
/// entry free and is dropped, or reaches a later owner of the vector once, as for an
/// unrouted line ([`unroute_device_irq`]). Called by `irq::free_message` under `irq`'s
/// routing lock.
#[cfg(not(test))]
pub fn free_message_target(target: crate::irq::Target)
{
    release_slot(target);
}

/// The slot entry of `target` (`irq::SlotEntry`): the entry of its device vector in its
/// CPU's row, or `None` when the CPU is past the boot CPUs or the slot is not a device
/// vector.
#[cfg(not(test))]
#[must_use]
pub fn slot_entry(target: crate::irq::Target) -> Option<&'static crate::irq::SlotEntry>
{
    let vector = u8::try_from(target.slot).ok()?;
    super::ioapic::slot_of(target.cpu as usize, vector)
}

/// The message address that delivers to `target`: with remapping off the
/// compatibility-format address of its CPU ([`super::msi::address`]), with it on the
/// remappable address of its handle ([`super::remap::message_address`]). `None` when the
/// CPU index is past the boot CPUs, or the target has no such address.
#[cfg(not(test))]
#[must_use]
pub fn message_address(target: crate::irq::Target) -> Option<u64>
{
    let cpu = target.cpu as usize;
    if cpu >= crate::sched::CPU_COUNT.load(core::sync::atomic::Ordering::Relaxed) as usize
    {
        return None;
    }
    if remap() != crate::irq::Remap::Off
    {
        return handle_of(target).map(super::remap::message_address);
    }
    // SAFETY: `cpu` is below CPU_COUNT; the APIC id slab is read-only after boot.
    let apic_id = unsafe { crate::percpu::apic_id_for(cpu) };
    super::msi::address(apic_id)
}

/// The message data that raises `target`: with remapping off its vector
/// ([`super::msi::data`]), with it on subhandle 0 ([`super::remap::MESSAGE_DATA`]).
#[cfg(not(test))]
#[must_use]
pub fn message_data(target: crate::irq::Target) -> u32
{
    if remap() != crate::irq::Remap::Off
    {
        return super::remap::MESSAGE_DATA;
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a device vector is below 256 (`ioapic::DEVICE_VECTOR_LAST`)"
    )]
    let vector = target.slot as u8;
    super::msi::data(vector)
}

/// Number of interrupt lines the routing table covers: one past the highest GSI the
/// discovered I/O APICs implement (`ioapic::gsi_limit`). Valid after [`init`].
#[cfg(not(test))]
#[must_use]
pub fn irq_line_count() -> u32
{
    super::ioapic::gsi_limit()
}

#[cfg(test)]
mod tests
{
    use super::{LVT_MASK, LVT_PERF_NMI, device_vectors_in, nameable, vector_bank};
    use crate::irq::Remap;

    // Defect caught: a vector's IRR or ISR bit read from the wrong bank or bit, so the
    // stuck-entry check misses a held delivery and recovers it.
    #[test]
    fn a_vector_names_its_bank_and_bit_of_the_isr_and_irr()
    {
        assert_eq!(vector_bank(31), (0x00, 31));
        assert_eq!(vector_bank(33), (0x10, 1));
        assert_eq!(vector_bank(249), (0x70, 25));
        assert_eq!(vector_bank(255), (0x70, 31));
    }

    // Defect caught: a pending device interrupt the last check before a sleep passes
    // over, or the timer's vector (32) or an IPI's (250 on) taken for one.
    #[test]
    fn the_irr_check_covers_the_device_vectors_and_no_other()
    {
        for vector in 0..=255u8
        {
            let (bank, bit) = vector_bank(vector);
            let named = device_vectors_in(u32::try_from(bank >> 4).unwrap()) & (1 << bit) != 0;
            assert_eq!(named, (33..=249).contains(&vector), "{vector}");
        }
    }

    // Defect caught: the overflow interrupt delivered as a fixed vector, which
    // a CPU with interrupts masked never takes, or left masked.
    #[test]
    fn the_counter_overflow_is_delivered_as_an_unmasked_nmi()
    {
        assert_eq!((LVT_PERF_NMI >> 8) & 0b111, 0b100);
        assert_eq!(LVT_PERF_NMI & LVT_MASK, 0);
        assert_eq!(LVT_PERF_NMI & 0xFF, 0);
    }

    const LIMIT: usize = super::super::remap::REMAP_CPU_LIMIT;

    // Defect caught: a source placed on a CPU its entry or message cannot name,
    // so it is delivered to the broadcast id or through a handle past the
    // remapping table: an APIC id of 0xFF or more in the compatibility or 8-bit
    // remappable formats, or a CPU past the handles in either remappable one.
    #[test]
    fn a_cpu_is_nameable_only_by_the_formats_that_can_name_it()
    {
        assert!(nameable(0, 0xFE, Remap::Off));
        assert!(!nameable(0, 0xFF, Remap::Off));
        assert!(nameable(LIMIT + 1, 3, Remap::Off));

        let narrow = Remap::On { extended: false };
        assert!(nameable(LIMIT - 1, 0xFE, narrow));
        assert!(!nameable(0, 0xFF, narrow));
        assert!(!nameable(LIMIT, 3, narrow));

        let wide = Remap::On { extended: true };
        assert!(nameable(LIMIT - 1, 0x1_0000, wide));
        assert!(!nameable(LIMIT, 3, wide));
    }
}
