// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/boot/src/arch/riscv64/mod.rs

//! RISC-V 64-bit architecture module for the bootloader.
//!
//! Exports arch-specific constants, the switch to the bootloader's own stack
//! ([`run_on_stack`]), the kernel handoff function, the kernel image and AP
//! trampoline allocation hooks, and pre-serial-init / boot-hart-ID discovery
//! helpers.

// Hand-crafted PE/COFF header for RISC-V UEFI builds. LLVM has no PE/COFF
// backend for RISC-V, so we prepend this header and convert with
// llvm-objcopy. See core/boot/src/arch/riscv64/header.S and
// core/boot/linker/riscv64-uefi.ld. The assembly is emitted at crate top-level
// regardless of where the `global_asm!` invocation lives; placing it inside
// this arch module keeps `#[cfg(target_arch)]` discipline clean. The host
// tests' riscv64 binary (`cargo xtask test`) links against the C runtime, whose
// `_start` the header's entry point would duplicate, so a test build leaves it
// out.
#[cfg(not(test))]
core::arch::global_asm!(include_str!("header.S"));

pub mod acpi_kernel_mmio;
pub mod dtb_kernel_mmio;
pub mod handoff;
pub mod paging;
pub mod serial;
pub use handoff::{perform_handoff, trampoline_page_range};
pub use paging::{BootPageTable, negotiate_paging};

use crate::error::BootError;
use crate::firmware::FirmwareInfo;
use crate::tables::{Acpi, TableMap, device_tree, report_limits};
use crate::uefi::{
    EFI_SUCCESS, EfiBootServices, EfiGuid, EfiHandle, EfiStatus, EfiSystemTable, allocate_pages,
};
use boot_firmware::dtb::Tree;
use boot_firmware::isa::{IMAGE_EXT_ZCMOP, IMAGE_EXT_ZIMOP, protocol_caps, unreported_image_ext};
use boot_protocol::KernelMmio;
use elf::EM_RISCV;

/// `EFI_RISCV_BOOT_PROTOCOL_GUID`
/// `{CCD15FEC-6F73-4EEC-8395-3E69E4B940BF}`
static EFI_RISCV_BOOT_PROTOCOL_GUID: EfiGuid = EfiGuid {
    data1: 0xCCD1_5FEC,
    data2: 0x6F73,
    data3: 0x4EEC,
    data4: [0x83, 0x95, 0x3E, 0x69, 0xE4, 0xB9, 0x40, 0xBF],
};

/// `EFI_RISCV_BOOT_PROTOCOL` — provides the boot hart ID on RISC-V platforms.
///
/// Located via `LocateProtocol` using [`EFI_RISCV_BOOT_PROTOCOL_GUID`].
#[repr(C)]
struct EfiRiscvBootProtocol
{
    /// Protocol revision (unused by us).
    pub revision: u64,
    /// Query the boot hart ID.
    pub get_boot_hartid: unsafe extern "efiapi" fn(this: *mut Self, hart_id: *mut u64) -> EfiStatus,
}

/// ELF machine type expected for RISC-V 64-bit kernel binaries.
pub const EXPECTED_ELF_MACHINE: u16 = EM_RISCV;

/// Log that the lock is not in force: the riscv64 EDK2 keeps its variable
/// store in flash the running system can write, so the running system can
/// rewrite the lock, the enrolled store and the floor for the boots after it
/// (docs/signing.md § Trust Store, The effective lock; docs/boot-media.md
/// § Firmware Variable Store). Every boot logs it, whatever the firmware: no
/// firmware interface tells the bootloader where the store lies. Called before
/// the floor or the lock is read, so a boot that either refuses logs it too.
///
/// # Safety
/// `_bs` points to the firmware's boot services, before `ExitBootServices`:
/// the contract of the x86-64 hook, which queries them; this one does not.
pub unsafe fn log_lock_reach(_bs: *mut EfiBootServices)
{
    crate::bprintln!(
        "[--------] boot: lock: not in force: the running system can rewrite the firmware \
         variable store"
    );
}

/// Discover UART base and update the serial backend before `serial_init()`.
///
/// Tries ACPI SPCR first, then DTB, then falls back to the QEMU default.
///
/// # Safety
/// `st` must be a valid pointer to the UEFI system table, and the tables
/// `tables` bounds meet [`TableMap::view`]'s contract.
pub unsafe fn pre_serial_init(st: *mut EfiSystemTable, tables: TableMap<'_>)
{
    // SAFETY: caller contract.
    unsafe { serial::discover_uart(st, tables) };
}

/// Run `entry(image, st)` on the stack whose top is `top`, abandoning the
/// caller's stack: `sp` is set to `top` and `entry` is called with the
/// standard calling convention UEFI uses (`a0`, `a1`). Never returns.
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
    // its own. `jalr` sets `ra` to the `unimp`, which no return reaches.
    unsafe {
        core::arch::asm!(
            "mv sp, {top}",
            "jalr {entry}",
            "unimp",
            top = in(reg) top,
            entry = in(reg) entry,
            in("a0") image,
            in("a1") st,
            options(noreturn),
        );
    }
}

/// Return the MMIO base address of the discovered UART for identity mapping.
///
/// Call after `pre_serial_init` has run. Returns the QEMU default if discovery
/// was not performed.
pub fn uart_mmio_region() -> u64
{
    serial::uart_base() as u64
}

/// Deterministic direct-map base: the negotiated paging mode's kernel-half
/// base. Valid only after [`negotiate_paging`] has run.
pub fn default_direct_map_base() -> u64
{
    paging::negotiated_mode().kernel_va_base()
}

/// Populate `km` from firmware tables for RISC-V.
///
/// ACPI is consulted first; DTB then fills any field ACPI left zero.
/// Both sources are consulted because UEFI RISC-V firmware may publish
/// either (or both) of [`crate::uefi::EFI_ACPI_20_TABLE_GUID`] and
/// [`crate::uefi::EFI_DTB_TABLE_GUID`]. Fields neither source populates
/// stay zero; the kernel's response to each zero field is in
/// `core/boot/docs/boot-flow.md` § Step 9: Populate `BootInfo`.
///
/// # Errors
/// [`BootError::ExtensionNotReported`] when neither source names, for every
/// enabled hart, an extension the kernel image cannot run without
/// ([`unreported_image_ext`]). The kernel's own functions hold its encodings,
/// so the kernel could not report it.
///
/// # Safety
/// As [`TableMap::view`] for the tables `tables` bounds.
pub unsafe fn populate_kernel_mmio(
    firmware: &FirmwareInfo,
    tables: TableMap<'_>,
    km: &mut KernelMmio,
) -> Result<(), BootError>
{
    let mut caps = 0;
    // SAFETY: caller contract.
    if let Some(acpi) = unsafe { Acpi::new(tables, firmware.acpi_rsdp) }
    {
        caps |= acpi_kernel_mmio::parse_kernel_mmio(&acpi, km);
    }
    // SAFETY: caller contract.
    if let Some(tree) = unsafe { device_tree(tables, firmware.device_tree) }.and_then(Tree::new)
    {
        caps |= dtb_kernel_mmio::parse_kernel_mmio(&tree, km);
        report_limits(&tree);
    }
    km.hart_caps |= protocol_caps(caps);

    // The kernel timer and paging init refuse to boot without these; log
    // what the firmware tables actually provided so a refusal is
    // diagnosable from the boot log.
    crate::bprintln!(
        "[--------] boot: hart caps: timebase-frequency={} Hz, sstc={}, svpbmt={}, svinval={}, svnapot={}, ssaia={}, zicfiss={}, zimop={}, zcmop={}",
        km.timebase_freq,
        km.hart_caps & boot_protocol::HART_CAP_SSTC != 0,
        km.hart_caps & boot_protocol::HART_CAP_SVPBMT != 0,
        km.hart_caps & boot_protocol::HART_CAP_SVINVAL != 0,
        km.hart_caps & boot_protocol::HART_CAP_SVNAPOT != 0,
        km.hart_caps & boot_protocol::HART_CAP_SSAIA != 0,
        km.hart_caps & boot_protocol::HART_CAP_ZICFISS != 0,
        caps & IMAGE_EXT_ZIMOP != 0,
        caps & IMAGE_EXT_ZCMOP != 0
    );
    for aplic in km.aplics.as_slice()
    {
        crate::bprintln!(
            "[--------] boot: aia: APLIC base={:#x} size={} sources={} gsi-base={}",
            aplic.base,
            byte_size::ByteSize(aplic.size),
            aplic.sources,
            aplic.gsi_base
        );
    }
    if km.aplics.dropped != 0
    {
        crate::bprintln!(
            "[--------] boot: aia: {} APLIC domains not reported limit={}",
            km.aplics.dropped,
            boot_protocol::MAX_APLICS
        );
    }
    crate::bprintln!(
        "[--------] boot: aia: IMSIC base={:#x} ids={} \
         guest-bits={} hart-bits={} group-bits={} group-shift={}",
        km.imsic.base,
        km.imsic.ids,
        km.imsic.guest_index_bits,
        km.imsic.hart_index_bits,
        km.imsic.group_index_bits,
        km.imsic.group_index_shift
    );
    match unreported_image_ext(caps)
    {
        Some(ext) => Err(BootError::ExtensionNotReported(ext)),
        None => Ok(()),
    }
}

/// Query `EFI_RISCV_BOOT_PROTOCOL` for the boot hart ID.
///
/// Returns 0 if the protocol is not available or the call fails.
///
/// # Safety
/// `st` must be a valid pointer to the UEFI system table, with valid boot
/// services (before `ExitBootServices`).
pub unsafe fn discover_boot_hart_id(st: *mut EfiSystemTable) -> u64
{
    // SAFETY: st is a valid UEFI system table pointer; caller guarantees validity.
    let bs = unsafe { (*st).boot_services };
    let mut iface: *mut core::ffi::c_void = core::ptr::null_mut();
    // SAFETY: `bs` points to valid boot services (caller contract), so the
    // `locate_protocol` entry is readable.
    let locate_protocol_fn = unsafe { (*bs).locate_protocol };
    // SAFETY: bs is valid; locate_protocol fills iface on success.
    let status: EfiStatus = unsafe {
        locate_protocol_fn(
            core::ptr::addr_of!(EFI_RISCV_BOOT_PROTOCOL_GUID),
            core::ptr::null_mut(),
            core::ptr::addr_of_mut!(iface),
        )
    };
    if status != EFI_SUCCESS || iface.is_null()
    {
        return 0;
    }
    let proto = iface.cast::<EfiRiscvBootProtocol>();
    let mut hart_id: u64 = 0;
    // SAFETY: `proto` is a non-null protocol pointer returned by LocateProtocol
    // above, so the `get_boot_hartid` entry is readable.
    let get_boot_hartid_fn = unsafe { (*proto).get_boot_hartid };
    // SAFETY: proto is a valid protocol pointer returned by LocateProtocol.
    let s: EfiStatus = unsafe { get_boot_hartid_fn(proto, core::ptr::addr_of_mut!(hart_id)) };
    if s == EFI_SUCCESS { hart_id } else { 0 }
}

/// Return the hardware identifier of the bootstrap processor.
///
/// On RISC-V the BSP identifier is the boot hart ID, which the caller has
/// already obtained via [`discover_boot_hart_id`]. Hart IDs are `u64` in
/// the SBI ABI but fit in `u32` for every platform Seraph targets; the
/// lower 32 bits are taken.
#[expect(
    clippy::cast_possible_truncation,
    reason = "hart IDs are u64 in the SBI ABI but fit in u32 for every platform Seraph targets; \
              the lower 32 bits are taken"
)]
pub fn bsp_hardware_id(boot_hart_id: u64) -> u32
{
    boot_hart_id as u32
}

/// Reserve a 4 KiB page for the AP startup trampoline.
///
/// On RISC-V SBI `HART_START` accepts any physical address for the AP
/// entry point, so no placement constraint applies beyond page alignment
/// (guaranteed by `allocate_pages`). Returns `None` if the allocation
/// fails; the kernel's response is in `core/kernel/docs/initialization.md`
/// § Phase 8.
///
/// # Safety
/// `bs` must be valid UEFI boot services; call before `ExitBootServices`.
pub unsafe fn allocate_ap_trampoline(bs: *mut EfiBootServices) -> Option<u64>
{
    // SAFETY: bs is valid per the caller's contract.
    unsafe { allocate_pages(bs, 1).ok() }
}

/// Allocate the `pages`-page span the kernel image is loaded into, at any
/// free physical base.
///
/// RISC-V places no bound on the image: `satp` holds a 44-bit root PPN and
/// SBI `HART_START` takes a full-width entry address, so placement tolerates
/// any firmware memory layout.
///
/// # Errors
/// `BootError::OutOfMemory` when no free span of `pages` pages exists.
///
/// # Safety
/// `bs` must be valid UEFI boot services; call before `ExitBootServices`.
pub unsafe fn allocate_kernel_span(bs: *mut EfiBootServices, pages: usize)
-> Result<u64, BootError>
{
    // SAFETY: bs is valid per the caller's contract.
    unsafe { allocate_pages(bs, pages) }
}

/// QEMU virt RISC-V default MMIO register apertures: the PCI ECAM window,
/// the ns16550a UART register page at `0x1000_0000`, and the Goldfish RTC
/// register page at `0x101000`. The PCI windows are separate
/// ([`default_pci_windows`]) because they are a layout heuristic, clipped
/// harder against the memory map.
///
/// Fixed rather than discovered: EDK2 on the seraph boot path does not
/// re-publish the DTB via a UEFI configuration table, so
/// [`crate::tables::aperture_seeds`] sees no DTB; some firmware builds
/// publish no MCFG; and no table the ACPI aperture seeder reads (MADT,
/// MCFG) names the UART or Goldfish RTC page. When
/// [`crate::tables::aperture_seeds`] appends these is specified in
/// `core/boot/docs/acpi.md` § Tables Consumed.
///
/// The UART and Goldfish RTC entries each cover one 4 KiB page so devmgr
/// can carve an `Mmio` for the platform driver (see
/// `services/devmgr/docs/responsibilities.md` § Responsibilities); the
/// kernel's own retained UART access is described in
/// `docs/console-model.md` § Ownership across the boot lifecycle.
pub fn default_mmio_apertures() -> &'static [(u64, u64)]
{
    const ENTRIES: &[(u64, u64)] = &[
        (0x1000_0000, 0x1000),
        (0x10_1000, 0x1000),
        (0x3000_0000, 0x1000_0000),
    ];
    ENTRIES
}

/// QEMU virt RISC-V default PCI MMIO windows: the 32-bit window
/// `[1 GiB, 2 GiB)` and the 64-bit window `[16 GiB, 32 GiB)`, the latter
/// QEMU's own only for guests with at most about 14 GiB of RAM.
///
/// Like the MCFG-derived windows, these name no device the firmware
/// reported, so [`crate::memory_map::derive_mmio_apertures`] keeps only the
/// parts the memory map leaves undescribed
/// (`core/boot/docs/firmware-parsing.md` § Firmware exclusion). Appended by
/// [`crate::tables::aperture_seeds`] with [`default_mmio_apertures`].
pub fn default_pci_windows() -> &'static [(u64, u64)]
{
    const ENTRIES: &[(u64, u64)] = &[(0x4000_0000, 0x4000_0000), (0x4_0000_0000, 0x4_0000_0000)];
    ENTRIES
}

/// No TPM register window on riscv64: no platform profile the bootloader
/// targets places a TPM at a fixed range, so a `TPM2` table seeds no
/// aperture ([`crate::tables::aperture_seeds`]).
pub fn tpm_register_window() -> Option<(u64, u64)>
{
    None
}

/// Return the platform's maximum physical address width in bits.
///
/// On RISC-V the Privileged spec caps physical addresses at 56 bits
/// across Sv39, Sv48, and Sv57 page-table modes, and no in-band ISA
/// mechanism exists for querying the implementation-supported width
/// (no CPUID analogue). Real implementations can be narrower; 56 is
/// the safe upper bound.
///
/// Provided for arch-dispatch symmetry with x86-64. The current
/// QEMU virt RISC-V machine has a fixed, well-known PCI MMIO layout,
/// which the aperture seeds' virt-machine branch
/// (`boot_firmware::seeds::pci_windows`, for an ECAM below 2 GiB) places,
/// so this value reaches no seed on QEMU virt. When
/// RISC-V boards diverge from QEMU virt and need MAXPHYADDR-derived
/// apertures, this function is the dispatch point.
pub fn max_phys_addr_bits() -> u8
{
    56
}
