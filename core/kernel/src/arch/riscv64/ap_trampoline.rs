// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/riscv64/ap_trampoline.rs

//! RISC-V AP startup trampoline (SBI HSM `hart_start`).
//!
//! On RISC-V, secondary harts are started via the SBI HSM extension
//! (EID = 0x48534D, FID = 0: `hart_start`). The BSP calls `hart_start` with:
//!   - `hartid`    = RISC-V hart ID of the AP to start
//!   - `start_pa`  = physical address of the trampoline page (paging off)
//!   - `opaque`    = physical address of the startup parameter block
//!
//! The AP starts in S-mode with paging disabled, a0 = `hart_id`, a1 = opaque.
//!
//! The boot hart enters the page the same way on the wake from a sleep: SBI SUSP
//! resumes it at the address and with the opaque value it was given
//! (`super::sleep::enter`).
//!
//! ## Trampoline page layout (4 KiB page at `trampoline_pa`)
//!
//! ```text
//! 0x000  Trampoline code (36 bytes, 9 PIC instructions)
//! 0x024  Zero padding
//! 0x040  Param block: 32 bytes, rewritten by the BSP for each
//!        AP before its hart_start; the BSP waits for that AP to come online
//!        (it has loaded every word by then) before starting the next.
//!          +0   satp:       u64   — SATP value under the active paging mode
//!          +8   entry_virt: u64   — virtual address of kernel_entry_ap
//!          +16  stack_top:  u64   — kernel idle-thread stack top (loaded into sp)
//!          +24  cpu_id:     u64   — logical CPU index (overwrites hart_id in a0)
//! ```
//!
//! ## Trampoline code
//!
//! All instructions are position-independent (no PC-relative references), so
//! the code can be copied verbatim to any physical page and executes correctly.
//!
//! ```asm
//! _rv_ap_trampoline:
//!     ld   t0,  0(a1)    // satp value
//!     ld   t1,  8(a1)    // kernel_entry_ap VA
//!     ld   t2, 16(a1)    // kernel stack top
//!     ld   a0, 24(a1)    // cpu_id (overwrites hart_id)
//!     sfence.vma x0, x0  // flush all TLB entries
//!     csrw satp, t0      // enable paging (mode baked into the value)
//!     sfence.vma x0, x0  // flush all TLB entries
//!     mv   sp, t2        // switch to kernel stack
//!     jr   t1            // jump to kernel_entry_ap
//! ```
//!
//! The first flush is for a hart started again after a stop: the page's identity
//! mapping is absent between starts, a hart may cache an invalid entry, and the
//! fetch that follows `csrw satp` goes through that mapping.
//!
//! ## SBI HSM extension
//! Extension ID: `0x48534D` ("HSM"), Function ID: 0 (`hart_start`).
//! - a7 = EID = 0x48534D
//! - a6 = FID = 0
//! - a0 = target hart ID  (in: hart to start; out: SBI error code)
//! - a1 = start physical address
//! - a2 = opaque value (passed to AP in a1)

#[cfg(not(test))]
use crate::mm::paging::phys_to_virt;

// ── Trampoline page offsets ───────────────────────────────────────────────────

/// Byte offset within the trampoline page of the startup parameter block.
pub const PARAMS_OFFSET: usize = 0x40;

// Sub-offsets within the parameter block (byte offsets, u64-aligned).
const PARAM_SATP: usize = 0; // u64: SATP value under the active paging mode
const PARAM_ENTRY: usize = 8; // u64: kernel_entry_ap virtual address
const PARAM_STACK: usize = 16; // u64: kernel idle stack top
const PARAM_CPU_ID: usize = 24; // u64: logical CPU index

// ── SBI HSM ───────────────────────────────────────────────────────────────────

/// SBI HSM extension ID: ASCII "HSM" = 0x0048534D.
const SBI_EXT_HSM: u64 = 0x0048_534D;

/// SBI HSM `hart_start` function ID (FID 0).
const SBI_FID_HART_START: u64 = 0;

/// SBI HSM `hart_stop` function ID (FID 1).
const SBI_FID_HART_STOP: u64 = 1;

/// The state [`firmware_start_status`] gives a stopped hart (SBI HSM
/// `STOPPED`).
#[cfg(not(test))]
pub const FIRMWARE_STOPPED: u64 = 1;

/// SBI HSM `hart_get_status` function ID (FID 2).
const SBI_FID_HART_GET_STATUS: u64 = 2;

/// Start a secondary hart via SBI HSM `hart_start`.
///
/// The AP will start at `start_pa` (physical address, paging off) in S-mode
/// with a0 = `hart_id` and a1 = `opaque`.
///
/// Returns `true` if SBI accepted the request (error code == `SBI_SUCCESS` = 0).
///
/// The started hart loads the parameter block and fetches the trampoline, both
/// stored by this hart, and the SBI specification gives `hart_start` no memory
/// ordering, so a data fence orders those stores before the request
/// (`sbi::fence_stores_before_signal`). A hart in the STOPPED state can run no
/// `fence.i` before its first fetch, so that fetch of the trampoline rests on
/// the firmware's HSM start path starting the hart at `start_pa` with its
/// fetch seeing memory there.
///
/// # Safety
/// - `start_pa` must be the physical address of a valid, executable trampoline
///   that has been set up by [`setup_trampoline`].
/// - `opaque` must be the physical address of the startup parameter block
///   written by [`setup_ap_params`] for this AP.
#[cfg(not(test))]
pub unsafe fn sbi_hart_start(hart_id: u64, start_pa: u64, opaque: u64) -> bool
{
    let error_code: i64;
    super::sbi::fence_stores_before_signal();
    // SAFETY: SBI ecall in S-mode; all arguments are caller-validated.
    unsafe {
        core::arch::asm!(
            "ecall",
            inout("a0") hart_id => error_code,
            inout("a1") start_pa => _,
            inout("a2") opaque => _,
            inout("a6") SBI_FID_HART_START => _,
            inout("a7") SBI_EXT_HSM => _,
            options(nostack),
        );
    }
    error_code == 0
}

// ── Trampoline machine code ───────────────────────────────────────────────────

// The trampoline is written as `global_asm!` in a dedicated section so the
// assembler, not hand-encoded bytes, produces the RISC-V machine code. The BSP
// copies these bytes to the physical trampoline page before sending hart_start.
core::arch::global_asm!(
    ".section .text.rv_ap_trampoline, \"ax\"",
    ".global _rv_ap_trampoline",
    ".global _rv_ap_trampoline_end",
    ".type _rv_ap_trampoline, @function",
    "_rv_ap_trampoline:",
    "    ld   t0,  0(a1)",   // satp value
    "    ld   t1,  8(a1)",   // kernel_entry_ap VA
    "    ld   t2, 16(a1)",   // kernel stack top
    "    ld   a0, 24(a1)",   // cpu_id (overwrite hart_id)
    "    sfence.vma x0, x0", // flush all TLB entries, invalid ones included
    "    csrw satp, t0",     // enable paging (mode baked into the value)
    "    sfence.vma x0, x0", // flush all TLB entries
    "    mv   sp, t2",       // switch to kernel stack
    "    jr   t1",           // jump to kernel_entry_ap
    "_rv_ap_trampoline_end:",
    ".size _rv_ap_trampoline, . - _rv_ap_trampoline",
);

unsafe extern "C" {
    /// First byte of the AP trampoline code.
    static _rv_ap_trampoline: u8;
    /// First byte past the AP trampoline code.
    static _rv_ap_trampoline_end: u8;
}

// ── BSP setup ─────────────────────────────────────────────────────────────────

/// Copy the AP trampoline code to the physical trampoline page.
///
/// Must be called before the first [`sbi_hart_start`] call. Copies the
/// trampoline machine code from its link-time location into the physical page
/// at `trampoline_pa`, accessible via the direct map at
/// `phys_to_virt(trampoline_pa)`.
///
/// # Safety
/// - Direct map must be active (Phase 3 complete).
/// - `trampoline_pa` must be the physical address of the 4 KiB page reported
///   in `BootInfo::ap_trampoline_page` and identity-mapped RWX by Phase 3.
/// - The code section must fit within the first [`PARAMS_OFFSET`] bytes of the
///   page (36 bytes of code, 28 bytes of padding). This is guaranteed by the
///   trampoline definition (9 × 4-byte RISC-V instructions = 36 bytes).
#[cfg(not(test))]
pub unsafe fn setup_trampoline(trampoline_pa: u64)
{
    let code_start = core::ptr::addr_of!(_rv_ap_trampoline) as usize;
    let code_end = core::ptr::addr_of!(_rv_ap_trampoline_end) as usize;
    // The end symbol follows the start; a reversed pair copies nothing.
    let code_len = code_end.saturating_sub(code_start);

    // Direct map active; dst is valid writable memory for the page.
    let dst = phys_to_virt(trampoline_pa) as *mut u8;
    // SAFETY: code_start is valid linker symbol; dst is direct-mapped trampoline page; len fits.
    unsafe {
        core::ptr::copy_nonoverlapping(code_start as *const u8, dst, code_len);
    }
}

/// Write CPU `cpu_idx`'s start parameters into the shared block, with the SATP value
/// of the kernel root page table under the active paging mode.
///
/// # Parameters
/// - `trampoline_pa`: physical address of the trampoline page.
/// - `cpu_idx`: logical CPU index of the hart: an AP's, or 0 for the boot hart's
///   wake from a sleep.
/// - `entry_fn`: virtual address of `kernel_entry_ap`.
/// - `stack_top`: kernel idle-thread stack top for this CPU.
///
/// # Safety
/// - [`setup_trampoline`] must have been called.
/// - Phase 3–8 must be active (direct map, per-CPU storage, scheduler state).
/// - The previously started AP must have come online (`cpu_online::is_online`),
///   since it read its parameters from the same block.
#[cfg(not(test))]
pub unsafe fn prepare_start(trampoline_pa: u64, cpu_idx: u32, entry_fn: u64, stack_top: u64)
{
    let root_pa = crate::mm::paging::kernel_root_table_pa();
    let satp = super::paging::make_kernel_satp(root_pa);

    // SAFETY: setup_trampoline called; direct map active.
    unsafe {
        setup_ap_params(trampoline_pa, cpu_idx, satp, entry_fn, stack_top);
    }
}

/// The physical address of the parameter block, which a starting hart takes in `a1`.
#[cfg(not(test))]
pub(super) fn parameters_of(trampoline_pa: u64) -> u64
{
    trampoline_pa.wrapping_add(PARAMS_OFFSET as u64)
}

/// Start the AP with hart ID `hart_id` via SBI HSM `hart_start`, with the parameters
/// [`prepare_start`] wrote. Returns `false` if SBI rejected the request (e.g. invalid
/// hart ID or implementation error).
///
/// # Safety
/// - [`prepare_start`] must have written this AP's parameters into the page at
///   `trampoline_pa`, which is mapped at its physical address.
/// - `hart_id` must be a valid secondary hart listed in `BootInfo::cpu_ids`.
#[cfg(not(test))]
pub unsafe fn start_ap(trampoline_pa: u64, hart_id: u32) -> bool
{
    // SAFETY: trampoline_pa is identity-mapped RWX, and the parameters lie in the
    // same page.
    unsafe {
        sbi_hart_start(
            u64::from(hart_id),
            trampoline_pa,
            parameters_of(trampoline_pa),
        )
    }
}

/// Return this hart to the firmware until its next start (SBI HSM
/// `hart_stop`), which enters the trampoline again. Returns only when the
/// firmware refuses, with the hart as it was.
///
/// # Safety
/// S-mode with interrupts disabled, as the SBI specification asks, on a hart
/// that nothing waits for (`cpu_stop`).
#[cfg(not(test))]
pub unsafe fn halt_until_start()
{
    // SAFETY: HSM hart_stop takes no argument and names no address; interrupts
    // are disabled (contract). On success it does not return.
    let _ = unsafe { super::sbi::sbi_call(SBI_EXT_HSM, SBI_FID_HART_STOP, 0, 0, 0) };
}

/// The firmware's state of a hart the boot CPU started, for its report of an
/// AP that did not come online: `Some(Ok(status))` with the SBI HSM status
/// `hart_get_status` returns (the SBI specification numbers them: 0 started,
/// 1 stopped, 2 start pending, ...), or `Some(Err(error))` with the SBI error
/// it returns instead. A hart still start pending is one the firmware has not
/// handed to S-mode; a started one entered the trampoline.
#[cfg(not(test))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the Option is the cross-arch contract: x86-64's `firmware_start_status` returns None \
              (nothing records a SIPI's delivery)"
)]
pub fn firmware_start_status(hart_id: u32) -> Option<Result<u64, i64>>
{
    // SAFETY: HSM hart_get_status takes a hart ID, names no address, and reads
    // the firmware's state of the hart only.
    let ret = unsafe {
        super::sbi::sbi_call(
            SBI_EXT_HSM,
            SBI_FID_HART_GET_STATUS,
            u64::from(hart_id),
            0,
            0,
        )
    };
    Some(
        if ret.error == 0
        {
            Ok(ret.value)
        }
        else
        {
            Err(ret.error)
        },
    )
}

/// Test stub: host tests have no SBI.
#[cfg(test)]
pub fn firmware_start_status(_hart_id: u32) -> Option<Result<u64, i64>>
{
    None
}

/// No-op test stub.
#[cfg(test)]
pub unsafe fn prepare_start(_trampoline_pa: u64, _cpu_idx: u32, _entry_fn: u64, _stack_top: u64) {}

/// No-op test stub.
#[cfg(test)]
pub unsafe fn start_ap(_trampoline_pa: u64, _hart_id: u32) -> bool
{
    false
}

/// Write one CPU's startup parameters into the trampoline page.
///
/// Parameters are stored at `trampoline_pa + PARAMS_OFFSET`, one block for
/// every CPU in turn: the hart receives its physical address in `a1` and loads
/// all four values before enabling paging and jumping to its kernel entry,
/// where it announces itself, so the block is free once it is online.
///
/// # Safety
/// - Direct map must be active (Phase 3 complete).
/// - `trampoline_pa` must match the value passed to [`setup_trampoline`].
/// - `cpu_idx` must be below the CPU count, and the previously started AP
///   must have come online.
#[cfg(not(test))]
pub unsafe fn setup_ap_params(
    trampoline_pa: u64,
    cpu_idx: u32,
    satp: u64,
    entry_virt: u64,
    stack_top: u64,
)
{
    let base = phys_to_virt(trampoline_pa).wrapping_add(PARAMS_OFFSET as u64) as *mut u64;
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every write is to a word of the trampoline page's parameter block, at a \
                  constant offset from its base, through the direct map"
    )]
    // SAFETY: direct map active; 4 × u64 at offset 0x40 lie within the 4 KiB page.
    unsafe {
        base.add(PARAM_SATP / 8).write_volatile(satp);
        base.add(PARAM_ENTRY / 8).write_volatile(entry_virt);
        base.add(PARAM_STACK / 8).write_volatile(stack_top);
        base.add(PARAM_CPU_ID / 8)
            .write_volatile(u64::from(cpu_idx));
    }
}
