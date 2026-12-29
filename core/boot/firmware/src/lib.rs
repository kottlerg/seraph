// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/boot/firmware/src/lib.rs

//! The bootloader's decoding of the firmware tables, over byte slices.
//!
//! The bootloader (`core/boot`) finds the ACPI RSDP and the device tree in
//! the UEFI configuration table, checks each table's extent against the UEFI
//! memory map ([`region`]), and only then makes the slice these functions
//! read; no function here reads outside the slice it is given, whatever a
//! length or offset field inside it says. The table formats both firmware
//! readers share (the SDT header, the MADT walk, MCFG, the FADT, DMAR and SPCR, the
//! flattened device tree's token stream) are `firmware_tables`'; this crate
//! holds what the bootloader takes from them:
//!
//! - [`region`]: whether a table lies in memory the map gives firmware data.
//! - [`acpi`]: the MADT's CPUs and AIA controllers, the RHCT, the VMGENID
//!   SSDT, the FADT's sleep registers and the FACS, the TPM2 table, the
//!   DMAR's register windows, the SPCR's UART.
//! - [`dtb`]: the device tree's CPUs, ISA extensions, paging modes, AIA
//!   controllers, UART, `rng-seed`, and NUMA nodes and distances.
//! - [`seeds`]: the MMIO aperture seeds the tables name.
//! - [`cpus`]: the placement of CPU IDs into the boot protocol's array.
//! - [`isa`]: the reading of a RISC-V ISA string.
//! - [`numa`]: the SRAT's and SLIT's NUMA topology, and the build of the
//!   boot protocol's NUMA arrays from it or from the device tree's.
//!
//! `no_std` and allocation-free, so the bootloader's UEFI image links it; it
//! builds and tests on the host. The `property` module, its fuzz target
//! `boot-firmware` and the Kani harnesses in each module's `proofs` check it
//! (`core/boot/docs/firmware-parsing.md` § Coverage).

#![cfg_attr(not(test), no_std)]

pub mod acpi;
pub mod cpus;
pub mod dtb;
pub mod isa;
pub mod numa;
#[cfg(any(test, kani, fuzzing))]
pub mod property;
pub mod region;
pub mod seeds;

#[cfg(test)]
mod tests
{
    use std::vec::Vec;

    use boot_protocol::ImsicLayout;

    use crate::{acpi, cpus, dtb, numa, property, region, seeds};

    /// The checked-in fuzz inputs of the kinds given (`seeds`,
    /// `regressions`).
    fn fuzz_inputs(kinds: &[&str]) -> Vec<Vec<u8>>
    {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/boot-firmware");
        let mut inputs = Vec::new();
        for kind in kinds
        {
            let Ok(dir) = std::fs::read_dir(root.join(kind))
            else
            {
                continue;
            };
            for entry in dir
            {
                inputs.push(std::fs::read(entry.unwrap().path()).unwrap());
            }
        }
        inputs
    }

    #[test]
    fn every_checked_in_fuzz_input_holds_the_decoders_contract()
    {
        let inputs = fuzz_inputs(&["seeds", "regressions"]);
        assert!(!inputs.is_empty(), "no checked-in fuzz input found");
        for input in &inputs
        {
            property::boot_firmware_holds(input);
        }
    }

    /// The range and map a seed holds, as `property::region` reads them.
    fn range(s: &[u8]) -> Option<Result<(), region::Refusal>>
    {
        let base = u64::from_le_bytes(s.get(0..8)?.try_into().ok()?);
        let len = u64::from_le_bytes(s.get(8..16)?.try_into().ok()?);
        let stride = usize::from(*s.get(16)?);
        Some(region::firmware_range(s.get(17..)?, stride, base, len))
    }

    // Defect caught: seeds that no longer reach a NUMA reading (the SRAT's
    // ranges and CPU affinities of both kinds, the SLIT's and the device
    // tree's remote distances, the tree's memory nodes), so the fuzz target
    // starts from refusals alone for it.
    #[test]
    fn the_seeds_reach_the_numa_readings()
    {
        let seeds = fuzz_inputs(&["seeds"]);
        let any = |accepts: &dyn Fn(&[u8]) -> bool| seeds.iter().any(|s| accepts(s));
        assert!(
            any(&|s| numa::srat_range_count(s) > 1),
            "an SRAT's memory ranges"
        );
        assert!(
            any(&|s| numa::srat_affinities(s).any(|a| matches!(a, numa::Affinity::Apic { .. }))),
            "an SRAT's APIC affinity"
        );
        assert!(
            any(&|s| numa::srat_affinities(s).any(|a| matches!(a, numa::Affinity::Rintc { .. }))),
            "an SRAT's RINTC affinity"
        );
        assert!(
            any(&|s| numa::slit_distance(s, 0, 1).is_some_and(|d| d > 10)),
            "a SLIT's remote distance"
        );
        assert!(
            any(&|s| dtb::Tree::new(s)
                .is_some_and(|t| t.numa_distance(0, 1).is_some_and(|d| d > 10))),
            "a tree's remote distance"
        );
        assert!(
            any(&|s| dtb::Tree::new(s)
                .is_some_and(|t| t.memory_ranges(&mut []).is_some_and(|n| n > 1))),
            "a tree's memory nodes"
        );
    }

    // Defect caught: seeds that no longer reach a sleep record of either kind
    // or a FACS, so the fuzz target starts from refusals alone for them.
    #[test]
    fn the_seeds_reach_the_sleep_records()
    {
        let seeds = fuzz_inputs(&["seeds"]);
        for kind in [
            boot_protocol::SLEEP_KIND_FIXED,
            boot_protocol::SLEEP_KIND_REDUCED,
        ]
        {
            assert!(
                seeds.iter().any(|s| acpi::sleep_registers(s).kind == kind),
                "a FADT's sleep registers of kind {kind}"
            );
        }
        assert!(seeds.iter().any(|s| acpi::is_facs(s)), "a FACS");
    }

    // Defect caught: seeds that no longer reach a decoder's acceptance, so
    // the fuzz target starts from refusals alone for it.
    #[test]
    fn the_seeds_reach_the_acceptance_of_every_decoder()
    {
        let seeds = fuzz_inputs(&["seeds"]);
        let any = |accepts: &dyn Fn(&[u8]) -> bool| seeds.iter().any(|s| accepts(s));
        assert!(
            any(&|s| range(s) == Some(Ok(()))),
            "a range the map accepts"
        );
        assert!(
            any(&|s| matches!(range(s), Some(Err(region::Refusal::Kind { .. })))),
            "a range a descriptor's type refuses"
        );
        assert!(any(&|s| acpi::madt_cpu_ids(s).count() > 1), "a MADT's CPUs");
        assert!(
            any(&|s| acpi::madt_entries(s).any(|(k, e)| acpi::madt_io_apic(k, e).is_some())),
            "an I/O APIC"
        );
        assert!(
            any(&|s| acpi::madt_aia(s).imsic != ImsicLayout::zero()),
            "a MADT's IMSIC"
        );
        assert!(
            any(&|s| !acpi::madt_aia(s).aplics.is_empty()),
            "a MADT's APLIC"
        );
        assert!(any(&|s| acpi::rhct_hart_caps(s).1 != 0), "an RHCT's caps");
        assert!(
            any(&|s| acpi::ssdt_vmgenid(s).is_some_and(|(_, oem)| oem)),
            "a VMGENID SSDT"
        );
        for start in [acpi::TPM2_START_FIFO, acpi::TPM2_START_CRB]
        {
            assert!(
                any(&|s| s.get(48..52) == Some(&start.to_le_bytes()[..])
                    && acpi::tpm2_register_window(s, Some((0xfed4_0000, 0x5000))).is_some()),
                "a TPM2 of start method {start}"
            );
        }
        assert!(
            any(&|s| acpi::dmar_register_windows(s).count() > 0),
            "a DMAR unit"
        );
        assert!(
            any(&|s| acpi::spcr_mmio_base(s).is_some()),
            "an SPCR's MMIO base"
        );
        let profile = seeds::AcpiSeedProfile {
            max_phys_addr_bits: 46,
            tpm_window: None,
        };
        assert!(
            any(&|s| {
                let mut found = seeds::Seeds::counting();
                seeds::acpi_table_seeds(s, &profile, &mut found);
                found.found.1 > 0
            }),
            "an MCFG's heuristic windows"
        );
        assert!(
            any(&|s| dtb::Tree::new(s).is_some_and(|t| t.cpu_count() > 1)),
            "a tree's CPUs"
        );
        assert!(
            any(&|s| dtb::Tree::new(s).is_some_and(|t| t.aia().imsic != ImsicLayout::zero())),
            "a tree's IMSIC"
        );
        assert!(
            any(&|s| dtb::Tree::new(s).is_some_and(|t| t.uart().is_some())),
            "a tree's UART"
        );
        assert!(
            any(&|s| {
                let Some((&slots, rest)) = s.split_first()
                else
                {
                    return false;
                };
                let ids: Vec<u32> = rest
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u32::from(u16::from_le_bytes(*c)))
                    .collect();
                let Some((&bsp, list)) = ids.split_first()
                else
                {
                    return false;
                };
                let mut out = [0u32; 8];
                let slots = usize::from(slots) % 9;
                slots > 0 && cpus::place_cpu_ids(bsp, list.iter().copied(), &mut out[..slots]).1
            }),
            "a placement that truncates"
        );
    }
}
