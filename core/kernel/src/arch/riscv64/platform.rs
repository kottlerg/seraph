// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/riscv64/platform.rs

//! RISC-V bootloader-discovered hardware accessors.
//!
//! Reads `BootInfo.kernel_mmio` (cached at boot by
//! [`crate::platform::capture_kernel_mmio`]) and falls back to the ns16550
//! conventions when the bootloader did not populate a UART. The AIA
//! controllers have no fallback: `aia` reads `kernel_mmio` itself and halts the
//! boot when the bootloader reported none.

use core::sync::atomic::{AtomicU64, Ordering};

use boot_protocol::KernelMmio;
use boot_protocol::layout::{DEFAULT_UART_SIZE, uart_window};

use super::encoding::page_round_up;

static CACHED_UART_BASE: AtomicU64 = AtomicU64::new(0);
static CACHED_UART_SIZE: AtomicU64 = AtomicU64::new(0);

/// Physical `(base, size)` of the boot console UART that needs a dedicated
/// `Mmio` capability minted at Phase 7. On RISC-V the `ns16550` UART is reported
/// through `BootInfo.kernel_mmio` rather than the coarse aperture list; its range
/// may also lie inside an aperture, in which case this cap overlaps an aperture
/// cap. It is surfaced here so init's serial scan finds a dedicated `Mmio`
/// descriptor for it.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the Option is part of the cross-arch contract — x86-64's `console_mmio` returns None \
              (its console is a legacy I/O-port UART)"
)]
#[must_use]
pub fn console_mmio() -> Option<(u64, u64)>
{
    Some((uart_base(), uart_size()))
}

/// UART physical base. Returns the bootloader-discovered value when non-zero,
/// otherwise `boot_protocol::layout::DEFAULT_UART_BASE`.
#[must_use]
pub fn uart_base() -> u64
{
    let cached = CACHED_UART_BASE.load(Ordering::Relaxed);
    if cached != 0
    {
        return cached;
    }
    let km = crate::platform::kernel_mmio();
    let (v, _) = uart_window(km.uart_base, km.uart_size);
    CACHED_UART_BASE.store(v, Ordering::Relaxed);
    v
}

/// UART MMIO window size, page-rounded.
#[must_use]
pub fn uart_size() -> u64
{
    let cached = CACHED_UART_SIZE.load(Ordering::Relaxed);
    if cached != 0
    {
        return cached;
    }
    let km = crate::platform::kernel_mmio();
    let (_, raw) = uart_window(km.uart_base, km.uart_size);
    // A size whose rounding passes the end of the address space is not a UART's.
    let v = page_round_up(raw).unwrap_or(DEFAULT_UART_SIZE);
    CACHED_UART_SIZE.store(v, Ordering::Relaxed);
    v
}

/// UART physical base for Phase 1 console init.
///
/// Reads `km` directly because Phase 1 runs before the `kernel_mmio` cache
/// is populated. Falls back to `boot_protocol::layout::DEFAULT_UART_BASE` if the
/// bootloader did not discover a UART (e.g. ACPI-only firmware without an SPCR
/// table).
#[must_use]
pub fn uart_base_for_boot_info(km: &KernelMmio) -> u64
{
    uart_window(km.uart_base, km.uart_size).0
}

// The direct-map region derivation is shared with the bootloader's KASLR
// window selection through `boot_protocol::layout`, so both sides agree on
// which of the UART, APLIC and IMSIC windows Phase 3 maps above the RAM
// ceiling.
pub use boot_protocol::layout::mmio_direct_map_regions;
