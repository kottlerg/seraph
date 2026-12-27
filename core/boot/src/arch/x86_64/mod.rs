// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/boot/src/arch/x86_64/mod.rs

//! x86-64 arch-dispatch surface for the bootloader.
//!
//! Defines the per-arch hooks the arch-neutral boot flow calls:
//! [`EXPECTED_ELF_MACHINE`]; the switch to the bootloader's own stack
//! ([`run_on_stack`]); CPU identification via CPUID
//! ([`bsp_hardware_id`], [`max_phys_addr_bits`]); AP trampoline reservation
//! below 1 MiB ([`allocate_ap_trampoline`]); kernel image placement below
//! 4 GiB ([`allocate_kernel_span`]); paging and handoff hooks
//! ([`negotiate_paging`], [`default_direct_map_base`], re-exported
//! [`BootPageTable`], [`perform_handoff`], [`trampoline_page_range`]);
//! firmware MMIO population ([`populate_kernel_mmio`]); and stubs, each
//! stating why the concept does not apply on x86-64, for hooks such as
//! [`pre_serial_init`], [`uart_mmio_region`], [`discover_boot_hart_id`],
//! [`default_mmio_apertures`], and [`default_pci_windows`].
//!
//! Submodules: [`paging`] (depth negotiation and 4- or 5-level page tables),
//! [`handoff`] (kernel entry transfer and the LA57 toggle trampoline),
//! [`serial`] (COM1 UART), [`acpi_kernel_mmio`] (LAPIC/IOAPIC extraction
//! from the MADT).

pub mod acpi_kernel_mmio;
pub mod handoff;
pub mod paging;
pub mod serial;
pub use handoff::{perform_handoff, trampoline_page_range};
pub use paging::BootPageTable;

use crate::error::BootError;
use crate::firmware::FirmwareInfo;
use crate::tables::{Acpi, TableMap};
use crate::uefi::{
    EFI_SUCCESS, EfiBootServices, EfiGuid, EfiHandle, EfiSystemTable, allocate_pages_max_addr,
};
use boot_protocol::KernelMmio;
use elf::EM_X86_64;

/// ELF machine type expected for x86-64 kernel binaries.
pub const EXPECTED_ELF_MACHINE: u16 = EM_X86_64;

/// `EFI_MM_COMMUNICATION_PROTOCOL` (the PI specification's Management Mode
/// Core Interface; the same GUID as `EFI_SMM_COMMUNICATION_PROTOCOL`), which a
/// firmware installs when it runs its variable services in SMM.
const EFI_MM_COMMUNICATION_PROTOCOL_GUID: EfiGuid = EfiGuid {
    data1: 0xc68e_d8e2,
    data2: 0x9dc6,
    data3: 0x4cbd,
    data4: [0x9d, 0x94, 0xdb, 0x65, 0xac, 0xc5, 0xc3, 0x32],
};

/// `EFI_MM_COMMUNICATION2_PROTOCOL`, its successor, which a firmware may
/// install in its place.
const EFI_MM_COMMUNICATION2_PROTOCOL_GUID: EfiGuid = EfiGuid {
    data1: 0x378d_aedc,
    data2: 0xf06b,
    data3: 0x4446,
    data4: [0x83, 0x14, 0x40, 0xab, 0x93, 0x3c, 0x87, 0xa3],
};

/// Log that the lock is not in force when the firmware installs neither MM
/// communication protocol: such a firmware runs its variable services, and
/// writes its variable store, at the operating system's own privilege, so the
/// running system can rewrite the lock, the enrolled store and the floor for
/// the boots after it, as it can on the OVMF build without SMM
/// (docs/signing.md § Trust Store, The effective lock; docs/boot-media.md
/// § Firmware Variable Store). A firmware that installs one writes the store
/// from SMM; on OVMF's SMM build under QEMU no aperture covers the store and
/// the device refuses a direct write, and elsewhere it is unverified, so the
/// bootloader cannot tell and logs nothing. Called before
/// the floor or the lock is read, so a boot that either refuses logs it too.
///
/// # Safety
/// `bs` points to the firmware's boot services, before `ExitBootServices`.
pub unsafe fn log_lock_reach(bs: *mut EfiBootServices)
{
    // SAFETY: caller contract.
    let smm = unsafe { protocol_installed(bs, &EFI_MM_COMMUNICATION_PROTOCOL_GUID) }
        // SAFETY: caller contract.
        || unsafe { protocol_installed(bs, &EFI_MM_COMMUNICATION2_PROTOCOL_GUID) };
    if !smm
    {
        crate::bprintln!(
            "[--------] boot: lock: not in force: the running system can rewrite the firmware \
             variable store"
        );
    }
}

/// Whether the firmware has a protocol of GUID `guid` installed.
///
/// # Safety
/// `bs` points to the firmware's boot services, before `ExitBootServices`.
unsafe fn protocol_installed(bs: *mut EfiBootServices, guid: &EfiGuid) -> bool
{
    let mut iface: *mut core::ffi::c_void = core::ptr::null_mut();
    // SAFETY: `bs` points to valid boot services (caller contract), so the
    // `locate_protocol` entry is readable.
    let locate_protocol_fn = unsafe { (*bs).locate_protocol };
    // SAFETY: bs is valid; locate_protocol fills iface on success, and the
    // interface is not used.
    let status = unsafe {
        locate_protocol_fn(
            core::ptr::from_ref(guid),
            core::ptr::null_mut(),
            core::ptr::addr_of_mut!(iface),
        )
    };
    status == EFI_SUCCESS && !iface.is_null()
}

/// Reserve a 4 KiB page for the AP startup trampoline.
///
/// On x86-64 the 8-bit SIPI vector (ICR[7:0]) supplies bits `[19:12]` of
/// the real-mode start address, so the page MUST live below 1 MiB.
/// Returns `None` if no qualifying page can be reserved; the kernel's
/// response is in `core/kernel/docs/initialization.md` § Phase 8.
///
/// # Safety
/// `bs` must be valid UEFI boot services; call before `ExitBootServices`.
pub unsafe fn allocate_ap_trampoline(bs: *mut EfiBootServices) -> Option<u64>
{
    // SAFETY: bs is valid per the caller's contract.
    unsafe { allocate_pages_max_addr(bs, 0xFFFFF, 1).ok() }
}

/// Highest physical address the kernel image span may reach on x86-64.
const KERNEL_SPAN_MAX_PHYS: u64 = 0xFFFF_FFFF;

/// Allocate the `pages`-page span the kernel image is loaded into, lying
/// wholly below 4 GiB.
///
/// The kernel's root page table lives in the image's BSS, and an AP leaves
/// real mode through 32-bit protected mode, where the trampoline loads that
/// table into CR3 with a 32-bit move; a root table above 4 GiB cannot be
/// named there (`abi/boot-protocol` `BootInfo.kernel_physical_base`).
///
/// # Errors
/// `BootError::OutOfMemory` when no free span of `pages` pages exists below
/// 4 GiB.
///
/// # Safety
/// `bs` must be valid UEFI boot services; call before `ExitBootServices`.
pub unsafe fn allocate_kernel_span(bs: *mut EfiBootServices, pages: usize)
-> Result<u64, BootError>
{
    // SAFETY: bs is valid per the caller's contract.
    unsafe { allocate_pages_max_addr(bs, KERNEL_SPAN_MAX_PHYS, pages) }
}

/// No-op on x86-64: COM1 sits at the fixed I/O port `0x3F8`, so there is no
/// UART base to discover before `serial_init`.
///
/// # Safety
/// `_st` and `_tables` are unused; the function is safe to call at any point.
pub unsafe fn pre_serial_init(_st: *mut EfiSystemTable, _tables: TableMap<'_>) {}

/// Run `entry(image, st)` on the stack whose top is `top`, abandoning the
/// caller's stack: `rsp` is set to `top` and `entry` is called with the
/// Microsoft x64 calling convention UEFI uses (`rcx`, `rdx`, 32 bytes of
/// shadow space). Never returns.
///
/// # Safety
/// `top` must be the 16-byte-aligned top of a writable, identity-mapped
/// region that nothing else uses and that stays allocated while `entry` runs
/// (`crate::stack::allocate`). Nothing on the caller's stack may be
/// referenced by `entry`.
pub unsafe fn run_on_stack(
    top: u64,
    image: EfiHandle,
    st: *mut EfiSystemTable,
    entry: crate::stack::Entry,
) -> !
{
    // SAFETY: `top` is a valid stack top (caller contract), so the frames
    // `entry` pushes land in the owned region; `entry` never returns, so
    // nothing runs after the call on a stack the caller still believes is
    // its own. The 32 bytes below `top` are the shadow space the convention
    // reserves for the callee; `call` then leaves `rsp` 8 below a 16-byte
    // boundary at entry, as the convention requires. The `ud2` is at the
    // return address, which no return reaches.
    unsafe {
        core::arch::asm!(
            "mov rsp, {top}",
            "sub rsp, 32",
            "call {entry}",
            "ud2",
            top = in(reg) top,
            entry = in(reg) entry,
            in("rcx") image,
            in("rdx") st,
            options(noreturn),
        );
    }
}

/// Negotiate the paging depth: 5-level when CPUID reports LA57, else 4-level
/// (see [`paging::negotiate_paging`]). The DTB, map and boot hart arguments belong
/// to the riscv64 hook, which selects Sv39/Sv48/Sv57 from the DTB `mmu-type`
/// plus a `satp` write-probe; x86-64 publishes no DTB.
///
/// # Safety
/// `bs` must be valid boot services (before `ExitBootServices`), and the call
/// must precede step 6.
#[expect(
    clippy::unnecessary_wraps,
    reason = "Result signature is the cross-arch contract with the riscv64 hook, whose probe can \
              genuinely fail; x86-64 falls back to the firmware's depth instead of failing"
)]
pub unsafe fn negotiate_paging(
    bs: *mut EfiBootServices,
    _dtb_addr: u64,
    _tables: TableMap<'_>,
    _boot_hart_id: u64,
) -> Result<(), crate::error::BootError>
{
    // SAFETY: forwarded caller contract.
    unsafe { paging::negotiate_paging(bs) };
    Ok(())
}

/// Populate `km` from firmware tables for x86-64.
///
/// The only firmware source on UEFI x86-64 is ACPI; DTB is not published
/// on this architecture. Fields left zero cause the kernel to fall back
/// to its compiled-in defaults.
///
/// # Errors
/// None: riscv64's refuses a hart whose firmware does not report an extension
/// the kernel image needs, and the x86-64 kernel checks its own CPU
/// (docs/platform-requirements.md § Boot-Time Feature Gate).
///
/// # Safety
/// As [`TableMap::view`] for the tables `tables` bounds.
#[expect(
    clippy::unnecessary_wraps,
    reason = "Result signature is the cross-arch contract with the riscv64 hook, which refuses a \
              hart whose firmware does not report an extension the image needs"
)]
pub unsafe fn populate_kernel_mmio(
    firmware: &FirmwareInfo,
    tables: TableMap<'_>,
    km: &mut KernelMmio,
) -> Result<(), BootError>
{
    // SAFETY: caller contract.
    if let Some(acpi) = unsafe { Acpi::new(tables, firmware.acpi_rsdp) }
    {
        acpi_kernel_mmio::parse_kernel_mmio(&acpi, km);
    }
    Ok(())
}

/// Returns 0: x86-64 has no UART MMIO region to identity-map.
pub fn uart_mmio_region() -> u64
{
    0
}

/// Deterministic direct-map base: the negotiated depth's kernel-half floor
/// (root entry 256). Valid only after [`negotiate_paging`] has run.
pub fn default_direct_map_base() -> u64
{
    paging::negotiated_depth().kernel_va_base()
}

/// Returns 0: x86-64 has no boot hart ID concept.
///
/// # Safety
/// `_st` is unused.
pub unsafe fn discover_boot_hart_id(_st: *mut EfiSystemTable) -> u64
{
    0
}

/// Execute `CPUID(leaf, subleaf)`, returning `(eax, ebx, ecx, edx)`.
///
/// `rbx` is callee-saved and reserved by LLVM as a base register in some
/// codegen modes, so it is preserved with a push/pop pair. `nostack` is
/// intentionally absent: the push/pop has net-zero RSP delta but
/// transiently writes [RSP-8], latent only because the bootloader target
/// is `x86_64-unknown-uefi` (MS x64 ABI, no red zone). The kernel-side
/// `cpu::cpuid` instead uses the `core::arch::x86_64::__cpuid_count` intrinsic.
#[cfg(not(test))]
fn cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32)
{
    let eax: u32;
    let ebx: u32;
    let ecx: u32;
    let edx: u32;
    // SAFETY: CPUID is universally available on x86-64; rbx preserved.
    unsafe {
        core::arch::asm!(
            "push rbx",
            "cpuid",
            "mov {ebx:e}, ebx",
            "pop rbx",
            inout("eax") leaf => eax,
            ebx = out(reg) ebx,
            inout("ecx") subleaf => ecx,
            out("edx") edx,
            options(nomem),
        );
    }
    (eax, ebx, ecx, edx)
}

/// Read `CR4`. The bootloader runs at ring 0 under UEFI.
#[cfg(not(test))]
fn read_cr4() -> u64
{
    let cr4: u64;
    // SAFETY: reading CR4 is a ring-0 primitive; UEFI x86-64 runs at ring 0.
    // Reads a control register only: no memory, no stack, no flags.
    unsafe {
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
    }
    cr4
}

/// Return the hardware identifier of the bootstrap processor.
///
/// On x86-64 the BSP identifier is its local APIC ID. When CPUID leaf
/// `0x0B` (Extended Topology Enumeration) is present its EDX carries the
/// full 32-bit x2APIC ID; otherwise the 8-bit xAPIC ID from CPUID leaf
/// 01H (EBX[31:24]) is used. `_boot_hart_id` is unused on this arch — it
/// exists so the arch-dispatch surface is identical between architectures.
#[cfg(not(test))]
pub fn bsp_hardware_id(_boot_hart_id: u64) -> u32
{
    let (max_leaf, ..) = cpuid(0, 0);
    if max_leaf >= 0x0B
    {
        let (_, ebx, _, edx) = cpuid(0x0B, 0);
        // Leaf 0x0B is valid only when its level field (EBX[15:0]) is
        // non-zero; EDX then holds the full 32-bit x2APIC ID.
        if ebx & 0xFFFF != 0
        {
            return edx;
        }
    }
    let (_, ebx, ..) = cpuid(1, 0);
    // 8-bit xAPIC ID is in EBX[31:24].
    (ebx >> 24) & 0xFF
}

/// Host-test stand-in for the CPUID path; returns a fixed BSP id of 0.
#[cfg(test)]
pub fn bsp_hardware_id(_boot_hart_id: u64) -> u32
{
    0
}

/// No platform-default MMIO apertures on x86-64.
///
/// q35 firmware always publishes MCFG, and BAR placement varies by
/// machine and CPU MAXPHYADDR, so no single fixed seed makes sense.
pub fn default_mmio_apertures() -> &'static [(u64, u64)]
{
    &[]
}

/// The TPM register window of the TCG PC Client Platform TPM Profile: five
/// 4 KiB localities from `0xFED4_0000`, which a PC Client TPM decodes
/// whichever interface, FIFO or CRB, it presents. The ACPI `TPM2` table
/// names the interface but not this range, so
/// [`crate::tables::aperture_seeds`] seeds it for a table naming an
/// interface the TPM driver speaks (`core/boot/docs/acpi.md` § Tables
/// Consumed).
#[expect(
    clippy::unnecessary_wraps,
    reason = "Option is the cross-arch contract with the riscv64 hook, whose platform places no \
              TPM"
)]
pub fn tpm_register_window() -> Option<(u64, u64)>
{
    Some((0xFED4_0000, 0x5000))
}

/// No platform-default PCI windows on x86-64; a no-op stub.
///
/// q35 firmware always publishes MCFG, from which the ACPI seeder derives the
/// PCI windows, so no fixed fallback window is needed.
pub fn default_pci_windows() -> &'static [(u64, u64)]
{
    &[]
}

/// Return the platform's maximum physical address width in bits.
///
/// Read from CPUID extended leaf `0x80000008`, EAX[7:0]. When the
/// extended leaf is not advertised by the CPU (very old hardware), fall
/// back to the IA-32e architectural minimum of 36 bits. The result
/// determines where firmware and hypervisors place the 64-bit PCI MMIO
/// window — see [`crate::tables::aperture_seeds`].
#[cfg(not(test))]
pub fn max_phys_addr_bits() -> u8
{
    let (max_ext, ..) = cpuid(0x8000_0000, 0);
    if max_ext < 0x8000_0008
    {
        return 36;
    }
    let (eax, ..) = cpuid(0x8000_0008, 0);
    let bits = (eax & 0xff) as u8;
    if bits == 0 { 36 } else { bits }
}

/// Host-test stand-in for the CPUID path; returns the common 48-bit MAXPHYADDR.
#[cfg(test)]
pub fn max_phys_addr_bits() -> u8
{
    48
}
