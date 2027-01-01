// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/src/arch/riscv64/mod.rs

//! RISC-V arch-dispatch surface for devmgr.

use std::sync::OnceLock;

use ipc::IpcMessage;
use ipc::serve::Reply;

use crate::IrqRangeAllocator;
use crate::caps::{DevmgrCaps, Firmware};
use firmware::dtb::PciRootRoutes;
use firmware_tables::EcamLocation;

/// Arch-specific authority caps devmgr holds after bootstrap.
pub struct ArchCaps
{
    // Steady-state holder of the platform power-state SBI authority: an
    // `SbiControl` cap from init, which is reaped, with the Reset and Suspend
    // rights alone. devmgr serves pwrmgr a derivation of it on
    // `QUERY_SHUTDOWN_DEVICE`. devmgr itself never forwards an SBI call —
    // it only holds and brokers the cap.
    sbi_control_cap: u64,
}

impl ArchCaps
{
    /// No authority held; filled by [`Self::absorb_shutdown_authority`].
    pub const fn empty() -> Self
    {
        Self { sbi_control_cap: 0 }
    }

    /// Store the `SVCMGR_BUNDLE` round's shutdown-authority cap: on RISC-V,
    /// the `SbiControl` derivation with the Reset and Suspend rights.
    pub fn absorb_shutdown_authority(&mut self, cap: u64)
    {
        self.sbi_control_cap = cap;
    }
}

/// Platform-default ECAM when neither ACPI MCFG nor a DTB exposes one.
///
/// The QEMU `virt` machine has a stable, well-known PCI ECAM at
/// `[0x3000_0000, 0x4000_0000)` for buses 0..=255. Some EDK2 builds
/// shipped with distro packages (Ubuntu's `qemu-efi-riscv64`, observed
/// on CI) publish ACPI but omit MCFG and do not re-expose the `OpenSBI`
/// DTB through the UEFI configuration table, leaving both discovery
/// paths empty. Falling back to the QEMU virt constants here keeps
/// devmgr functional on those firmware builds. New RISC-V hardware that
/// diverges from QEMU virt will need real `_CRS` parsing or a DTB
/// published by its firmware — replace this stub at that point.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the `Option` return is the dispatch surface's shape: `discover_ecams` chains it \
              after two fallible firmware probes, and the x86-64 arm has no default to return"
)]
pub fn platform_default_ecam() -> Option<EcamLocation>
{
    Some(EcamLocation {
        phys_base: 0x3000_0000,
        size: 0x1000_0000,
        segment: 0,
        start_bus: 0,
        end_bus: 255,
    })
}

/// The ELF machine of a driver binary devmgr reads a declaration from.
pub const ELF_MACHINE: u16 = elf::EM_RISCV;

/// The IOMMU family of riscv64 platforms: the RISC-V IOMMU as a PCI
/// function, its units described by the ACPI RIMT and programmed by
/// `iommu-riscv`.
pub const IOMMU_FAMILY: crate::iommu::Family = crate::iommu::Family::Riscv;

/// Where the PCI root buses' `INTx` routes came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RoutesFrom
{
    /// The ACPI definition blocks' host bridge `_PRT` packages.
    Acpi,
    /// The Device Tree blob's PCI host `interrupt-map`.
    Dtb,
    /// The definition blocks state none, and the MADT numbers the interrupt
    /// ids, so the Device Tree blob's are not read.
    MadtNumbered,
    /// The definition blocks state none, and the RSDP, the XSDT or the MADT
    /// cannot be read whole, so which rule numbers the ids is not known and
    /// the Device Tree blob's are not read.
    MadtUnread,
    /// Neither states a route.
    None,
}

/// The `INTx` routes of the PCI root buses the firmware states statically
/// (`firmware::root_routes`): those of the ACPI definition blocks when they
/// state any, else those of the Device Tree blob when the bootloader numbered
/// the APLIC domains by the Device Tree's rule, which it does when the MADT
/// names no APLIC (`firmware::acpi::madt_names_aplic`;
/// `abi/boot-protocol/README.md` § riscv64 Interrupt Ids): no RSDP was
/// delivered, it names no XSDT, the XSDT lists no MADT, or the MADT names none
/// (`tables::lookup_table_by_sig`). Under the MADT's numbering a Device Tree
/// line has no id, so its routes give none, and so do they when the RSDP, the
/// XSDT or the MADT cannot be read whole, since the rule is then not known. A
/// definition block or blob that cannot be read, or whose routes cannot be
/// held, is logged and gives none.
fn pci_root_routes(firmware: &Firmware) -> (Vec<firmware::root_routes::RootRoute>, RoutesFrom)
{
    let mut acpi = firmware::root_routes::AcpiRoutes::new();
    for block in crate::tables::platform_tables(firmware).definition_blocks
    {
        // A block that cannot be read is logged by the platform enumeration,
        // which reads every block.
        let walked =
            crate::tables::with_acpi_table(firmware, block, |bytes| Some(acpi.walk(bytes)));
        if matches!(walked, Some(Err(_)))
        {
            std::os::seraph::log!(warn: "PCI INTx routes not held, no memory for their list");
        }
    }
    match acpi.routes()
    {
        Ok(routes) if !routes.is_empty() => return (routes, RoutesFrom::Acpi),
        Ok(_) =>
        {}
        Err(_) => std::os::seraph::log!(warn: "PCI INTx routes not held, no memory for their list"),
    }
    let madt_names_aplic = match crate::tables::lookup_table_by_sig(firmware, *b"APIC")
    {
        firmware::acpi::Listed::Absent => Some(false),
        firmware::acpi::Listed::At(madt) =>
        {
            // A MADT clamped at its region's end may hold an APLIC past the
            // clamp, so only a whole one tells.
            crate::tables::with_acpi_table(firmware, madt, |bytes| {
                firmware::acpi::table_whole(bytes).then(|| firmware::acpi::madt_names_aplic(bytes))
            })
        }
        firmware::acpi::Listed::Unreadable => None,
    };
    match madt_names_aplic
    {
        Some(false) =>
        {}
        Some(true) => return (Vec::new(), RoutesFrom::MadtNumbered),
        None => return (Vec::new(), RoutesFrom::MadtUnread),
    }
    let dtb = crate::tables::with_dtb(firmware, |fdt| {
        let routes = fdt.find_pci_root_routes().ok();
        if routes.is_none()
        {
            std::os::seraph::log!(warn: "PCI INTx routes not held, no memory for their list");
        }
        routes
    });
    match dtb
    {
        Some(routes) if !routes.is_empty() => (routes, RoutesFrom::Dtb),
        _ => (Vec::new(), RoutesFrom::None),
    }
}

/// The `INTx` routes of the PCI root buses the firmware states, read once
/// by [`read_intx_routes`].
static ROOT_ROUTES: OnceLock<Vec<firmware::root_routes::RootRoute>> = OnceLock::new();

/// Read the `INTx` routes of the PCI root buses the firmware states
/// statically ([`pci_root_routes`]), which [`intx_fallback_gsi`]
/// gives a function's line from, and log how many were read and from where,
/// or that the firmware states none. Called once, before any device is bound;
/// a later call reads nothing.
pub fn read_intx_routes(firmware: &Firmware)
{
    if ROOT_ROUTES.get().is_some()
    {
        return;
    }
    let (routes, from) = pci_root_routes(firmware);
    match from
    {
        RoutesFrom::Acpi =>
        {
            std::os::seraph::log!(
                "pci: {} INTx routes read from the _PRT",
                routes.len() as u64
            );
        }
        RoutesFrom::Dtb =>
        {
            std::os::seraph::log!(
                "pci: {} INTx routes read from the interrupt-map",
                routes.len() as u64
            );
        }
        RoutesFrom::MadtNumbered =>
        {
            std::os::seraph::log!(
                warn: "pci: no INTx route in the _PRT, and the MADT numbers the interrupt ids: interrupt-map not read"
            );
        }
        RoutesFrom::MadtUnread =>
        {
            std::os::seraph::log!(
                warn: "pci: no INTx route in the _PRT, and the MADT cannot be read: interrupt-map not read"
            );
        }
        RoutesFrom::None =>
        {
            std::os::seraph::log!(warn: "pci: no INTx route stated by the firmware");
        }
    }
    let _ = ROOT_ROUTES.set(routes);
}

/// The interrupt id of PCI function `function`, whose config-space IRQ line
/// is unset (firmware leaves it 0 on riscv64): the line the firmware's routes
/// ([`read_intx_routes`]) give the pin and device number its interrupt
/// reaches its root bus with, through the swizzle of every bridge between
/// (`firmware::pci_records::intx_route` over `records`). acpid's `_PRT`
/// routes in `bridges` are not read: devmgr checks them against this line
/// ([`prt_rule`]). Returns `None` for a function with no pin or a pin
/// outside `INTA`..=`INTD` (1..=4), one whose route the firmware does not
/// state, and every function before the routes are read.
pub fn intx_fallback_gsi(
    function: &firmware::scan::PciDevice,
    records: &[firmware::scan::PciDevice],
    _bridges: &firmware::acpid::Bridges,
) -> Option<u32>
{
    let route = firmware::pci_records::intx_route(records, function, |_| false)?;
    firmware::root_routes::line_of(
        ROOT_ROUTES.get()?,
        function.segment,
        route.bus,
        route.dev,
        route.pin,
    )
}

/// The overrides the PCI `INTx` lines' modes come from: none on riscv64,
/// where every line takes [`pci_line_mode`]'s fixed mode.
pub fn pci_line_overrides(_firmware: &Firmware) -> Vec<firmware::acpi::SourceOverride>
{
    Vec::new()
}

/// The `SYS_IRQ_REGISTER` mode of a PCI `INTx` line: level-triggered,
/// active-high, the sense the QEMU `virt` machine's `_PRT` link devices and
/// `interrupt-map` give its `INTx` sources. The kernel programs the APLIC
/// source mode from it.
pub fn pci_line_mode(_overrides: &[firmware::acpi::SourceOverride], _gsi: u32) -> u64
{
    syscall::IRQ_MODE_LEVEL
}

/// No `IoPort` space on riscv64: a platform record's `IoPort` resource is
/// never carved.
pub fn carve_io_ports(_caps: &mut DevmgrCaps, _base: u16, _count: u16) -> Option<u64>
{
    None
}

/// The kernel drives no port on riscv64: there is no port space.
pub fn kernel_ports() -> Vec<firmware::acpid::Range>
{
    Vec::new()
}

/// No fixed ACPI register block is a port on riscv64: `QUERY_ACPI_RESOURCES`
/// serves none.
pub fn acpi_io_block(
    _firmware: &Firmware,
    _block: firmware_tables::fadt::FadtBlock,
) -> Option<(u64, firmware_tables::fadt::IoBlock)>
{
    None
}

/// How devmgr checks acpid's `_PRT` table of `mode`
/// (`firmware::acpid::PrtRule`): riscv64 has one interrupt model, whose
/// routes are checked against the line devmgr gives each function from the
/// firmware's static routes ([`intx_fallback_gsi`]). A PIC-mode table is
/// not served.
pub fn prt_rule(mode: firmware::acpid::PrtMode) -> Option<firmware::acpid::PrtRule>
{
    match mode
    {
        firmware::acpid::PrtMode::Routes => Some(firmware::acpid::PrtRule {
            after: None,
            lines: true,
        }),
        firmware::acpid::PrtMode::PicMode => None,
    }
}

/// The line and `SYS_IRQ_REGISTER` mode of a platform record's interrupt
/// `line`: the interrupt id and the mode its description gives; no
/// ISA routing exists on riscv64.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "`_isa` is the resource descriptor's ISA flag, which riscv64 has no ISA routing to \
              read"
)]
pub fn platform_line(_irq_range: &IrqRangeAllocator, line: u32, mode: u64, _isa: bool)
-> (u32, u64)
{
    (line, mode)
}

/// Reply to an admitted `QUERY_SHUTDOWN_DEVICE` with
/// pwrmgr's shutdown actuator cap, an `SbiControl` derivation with the Reset
/// right and, for its sleep call, the Suspend right; `NO_DEVICE` when devmgr
/// holds no `SbiControl` cap, and `INVALID_REQUEST` when the derivation fails.
pub fn reply_shutdown_device(firmware: &Firmware, reply: &mut Reply)
{
    if firmware.arch.sbi_control_cap == 0
    {
        reply.set_status(ipc::devmgr_errors::NO_DEVICE);
        return;
    }
    // pwrmgr needs system reset (SRST) and the sleep call; attenuate to the
    // minimum.
    let rights = syscall::RIGHTS_SBI_RESET | syscall::RIGHTS_SBI_SUSPEND;
    let Ok(sbi) = syscall::cap_derive(firmware.arch.sbi_control_cap, rights)
    else
    {
        reply.set_status(ipc::devmgr_errors::INVALID_REQUEST);
        return;
    };
    reply.set_or_delete_caps(
        IpcMessage::builder(ipc::devmgr_errors::SUCCESS)
            .cap(sbi)
            .build(),
    );
}
