// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/riscv64/gdt.rs

//! GDT stub for RISC-V.
//!
//! RISC-V has no GDT/TSS concept. This stub satisfies the `arch::current::gdt`
//! interface called by `percpu::init_bsp()` so the common per-CPU init path
//! compiles on both architectures without conditional compilation at the call site.
//!
//! `tss_ptr` in `PerCpuData` is unused on RISC-V; this returns 0.

/// Bytes of one part of a thread's I/O permission bitmap; one page, as on
/// x86-64, though RISC-V holds no part.
pub const IOPB_PART_BYTES: usize = 4096;

/// Parts of a thread's I/O permission bitmap: none on RISC-V.
pub const IOPB_PARTS: usize = 0;

/// A thread's I/O permission bitmap: empty on RISC-V, which has no I/O port
/// space. It types the `ThreadControlBlock::iopb` pointer uniformly across
/// arches, and RISC-V threads always leave that pointer null.
#[repr(C)]
pub struct ThreadIopb
{
    /// No parts.
    pub parts: [*mut [u8; IOPB_PART_BYTES]; IOPB_PARTS],
    /// The bitmap's version, as on x86-64, where the context switch compares
    /// it; set by `cap::ioport_bindings`, which no RISC-V thread reaches.
    pub generation: u64,
}

/// Return the BSP TSS pointer. On RISC-V this is always 0 — there is no TSS.
pub fn bsp_tss_ptr() -> u64
{
    0
}

/// Boot-CPU segment load stub for RISC-V, which has no segments.
///
/// A no-op, so Phase 1 calls it on both architectures.
///
/// # Safety
/// No preconditions — the body is empty. The `unsafe` qualifier exists only to
/// match the x86-64 surface signature.
pub unsafe fn load_boot_segments() {}

/// Per-AP GDT/TSS init stub for RISC-V.
///
/// RISC-V has no GDT or TSS. This no-op exists so that `kernel_entry_ap`
/// compiles unchanged on both x86-64 and RISC-V. All arguments are ignored.
///
/// # Safety
/// No preconditions — the body is empty. The `unsafe` qualifier exists only to
/// match the x86-64 surface signature.
#[cfg(not(test))]
pub unsafe fn init_ap(_cpu_id: u32, _rsp0: u64, _ist1_top: u64, _ist2_top: u64) {}

// The host tests' machine stands in for it.
#[cfg(test)]
pub use crate::host::arch::load_iopb;

/// Load the per-thread IOPB into the TSS — no-op on RISC-V.
///
/// RISC-V has no TSS or I/O permission bitmap (no I/O port space). Present so
/// the context-switch path calls it unconditionally on both arches.
///
/// # Safety
/// No preconditions — the body is empty. The `unsafe` qualifier exists only to
/// match the x86-64 surface signature.
#[cfg(not(test))]
pub unsafe fn load_iopb(_iopb: Option<&ThreadIopb>) {}

/// Permit an I/O port range in a thread's IOPB — no-op on RISC-V.
///
/// RISC-V has no I/O port space, so there is nothing to permit. Present so
/// `sys_ioport_bind` compiles on both arches; the `HAS_IO_PORTS` gate makes
/// this unreachable on RISC-V.
pub fn permit_port_range(_part: &mut [u8], _first_port: u32, _base: u32, _count: u32) {}

/// Make every CPU reload its I/O permission bitmap — no-op on RISC-V.
///
/// RISC-V has no I/O port space, so no thread holds a port binding to
/// withdraw. Present so the architecture-neutral `IoPort` code
/// (`cap::ioport_bindings::withdraw_everywhere` and `sys_ioport_bind`)
/// compiles on both arches; the `HAS_IO_PORTS` gate makes this unreachable on
/// RISC-V.
#[cfg(not(test))]
pub fn invalidate_all_iopbs() {}
