// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/boot/src/arch/riscv64/dtb_kernel_mmio.rs

//! RISC-V `kernel_mmio` extraction from the Flattened Device Tree.
//!
//! Writes the first `ns16550a` node's window into [`KernelMmio::uart_base`]
//! / `uart_size`, the supervisor-level AIA controllers into
//! [`KernelMmio::aplics`] and [`KernelMmio::imsic`], and the non-MMIO hart
//! fact [`KernelMmio::timebase_freq`] from the `/cpus` nodes, which also give
//! the extension bits the caller makes [`KernelMmio::hart_caps`] of. Fills
//! only fields the caller left zero, so an earlier ACPI pass's values take
//! precedence.
//!
//! The tree reaches it as a [`Tree`] over the blob
//! [`crate::tables::device_tree`] views through the memory map;
//! `boot_firmware::dtb` walks it.

use boot_firmware::dtb::Tree;
use boot_protocol::KernelMmio;

use crate::bprintln;

/// Populate the arch-specific `kernel_mmio` fields for RISC-V from the tree:
/// - The first `ns16550a` node's first `reg` window with a non-zero base
///   ([`Tree::uart`]) → `uart_base`, `uart_size`.
/// - The supervisor-level `riscv,aplic` and `riscv,imsics` nodes
///   ([`Tree::aia`]) → `aplics` (every domain, numbered as
///   `abi/boot-protocol/README.md` § riscv64 Interrupt Ids says), `imsic`.
/// - `/cpus` nodes ([`Tree::hart_caps`]) → `timebase_freq`, and the bits
///   returned: those of the `boot_firmware::isa::HART_CAP_NAMES` extensions
///   every enabled hart advertises.
///
/// A field already populated by a prior pass is left untouched; the caller
/// runs higher-authority sources (ACPI) first when both are available.
pub fn parse_kernel_mmio(tree: &Tree<'_>, km: &mut KernelMmio) -> u64
{
    if km.uart_base == 0
        && let Some((base, size)) = tree.uart()
    {
        km.uart_base = base;
        km.uart_size = size;
    }

    if km.aplics.is_empty() || km.imsic.base == 0
    {
        let aia = tree.aia();
        if let Some(hart) = aia.off_layout_hart
        {
            bprintln!("[--------] boot: dtb: IMSIC not reported, off-layout hart={hart}");
        }
        if km.aplics.is_empty()
        {
            km.aplics = aia.aplics;
        }
        if km.imsic.base == 0
        {
            km.imsic = aia.imsic;
        }
    }

    let (timebase_freq, caps) = tree.hart_caps();
    if km.timebase_freq == 0
    {
        km.timebase_freq = timebase_freq;
    }
    caps
}
