// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/riscv64/shadow_stack.rs

//! Zicfiss supervisor shadow stacks: the decision to use them, the layout of a
//! shadow-stack page, the per-hart page, and the enable sequence
//! (core/kernel/docs/return-address-integrity.md § riscv64 Mechanism).
//!
//! Shadow stacks are on for every hart or for none, decided once on the boot
//! hart in Phase 4 by [`decide`]: every enabled hart advertises Zicfiss
//! (`HART_CAP_ZICFISS`) and the firmware lets the hart turn the SBI firmware
//! feature `SHADOW_STACK` on. With them on, a function that saves its return
//! address pushes a copy to the running shadow stack (`sspush`) and compares the
//! address it reloads with that copy before it returns (`sspopchk`), a mismatch
//! raising a software-check exception (`scause` 18). With them off, both
//! instructions are no-ops. Every shadow stack is one 4 KiB page whose
//! direct-map leaf has the shadow-stack encoding
//! (`paging::PageTableEntry::new_shadow_stack_page`: writable, not readable), so
//! an ordinary store to it faults.
//!
//! A fresh shadow stack holds one word, the address the thread first runs at,
//! below its top ([`fresh_word`]): `context::switch` checks the resume address of
//! every thread it switches to, a new one's included.
//!
//! Each hart keeps [`CPU_PAGES`] page, carved from its idle-stack block
//! (`sched::idle_block_layout`): its idle thread's shadow stack. The boot hart
//! adds two: the handoff stack's, and the one the overflow stack of
//! `interrupts::trap_entry` runs on.

use core::sync::atomic::{AtomicBool, Ordering};

/// Bytes in a shadow-stack page, as an address offset.
const PAGE: u64 = crate::mm::PAGE_SIZE as u64;

/// Pages each hart keeps for its shadow stacks while they are on: the idle
/// thread's.
pub const CPU_PAGES: usize = 1;

// The shadow-stack instructions, in their SYSTEM encodings (Zimop `mop.r.28`
// and `mop.rr.7`): a naked function's assembler is not handed the target's
// features, so the mnemonics are not available to it.

/// `sspush ra`: push `ra` to the shadow stack.
#[cfg(not(test))]
macro_rules! sspush_ra_asm {
    () => {
        ".insn i 0x73, 4, x0, x0, -799\n"
    };
}
/// `sspush t0`: push `t0` to the shadow stack.
#[cfg(not(test))]
macro_rules! sspush_t0_asm {
    () => {
        ".insn i 0x73, 4, x0, x0, -795\n"
    };
}
/// `sspopchk ra`: pop a word and raise a software-check exception unless it
/// equals `ra`.
#[cfg(not(test))]
macro_rules! sspopchk_ra_asm {
    () => {
        ".insn i 0x73, 4, x0, x1, -804\n"
    };
}
/// `sspopchk t0`: as [`sspopchk_ra_asm`] for `t0`.
#[cfg(not(test))]
macro_rules! sspopchk_t0_asm {
    () => {
        ".insn i 0x73, 4, x0, x5, -804\n"
    };
}
/// `ssrdp $reg`: read the shadow-stack pointer, or 0 while shadow stacks are
/// off.
#[cfg(not(test))]
macro_rules! ssrdp_asm {
    ($reg:literal) => {
        concat!(".insn i 0x73, 4, ", $reg, ", x0, -804\n")
    };
}
#[cfg(not(test))]
pub(super) use {sspopchk_ra_asm, sspopchk_t0_asm, sspush_ra_asm, sspush_t0_asm, ssrdp_asm};

/// The `ssp` CSR, the shadow-stack pointer. An access while shadow stacks are off
/// is an illegal instruction.
#[cfg(not(test))]
pub(super) const CSR_SSP: u32 = 0x011;

/// The shadow-stack state a thread's `SavedState` carries: 0 when shadow stacks
/// are off.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ShadowStack
{
    /// The `ssp` the thread's next switch-in loads.
    pub ssp: u64,
}

/// The one word of a fresh shadow stack whose top is `top`, a page end, whose
/// thread first runs at `entry`, as `(address, value)`, and the [`ShadowStack`] its
/// `SavedState` takes.
pub const fn fresh_word(top: u64, entry: u64) -> ((u64, u64), ShadowStack)
{
    let ssp = top.wrapping_sub(8);
    ((ssp, entry), ShadowStack { ssp })
}

/// The [`ShadowStack`] of the idle thread of the hart whose page is at `base`, as
/// [`init_cpu_pages`] lays it out.
pub const fn idle_stack(base: u64) -> ShadowStack
{
    fresh_word(base.wrapping_add(PAGE), 0).1
}

/// Whether the kernel runs on shadow stacks, given the firmware's answers on
/// the boot hart: `set`, the error of the request that turned the feature on (0
/// when it took), and `get`, the feature's value after a refused request, or the
/// error of asking for it.
///
/// A refusal means off, whatever its error, except where the feature is on
/// already: firmware that locked it on refuses the request too.
pub(super) fn firmware_grants(set: i64, get: Result<u64, i64>) -> bool
{
    set == 0 || get == Ok(1)
}

/// Whether the kernel runs on shadow stacks, decided by [`decide`] before any
/// shadow-stack page is laid out.
static ENABLED: AtomicBool = AtomicBool::new(false);

/// Whether shadow stacks are on.
pub fn enabled() -> bool
{
    ENABLED.load(Ordering::Relaxed)
}

#[cfg(not(test))]
pub(super) use live::OVERFLOW_SSP;
#[cfg(not(test))]
pub use live::{
    decide, enable, init_cpu_pages, init_stack, load_thread_token, prepare_ap, prepare_boot_cpu,
    report_registers,
};

#[cfg(not(test))]
mod live
{
    use core::sync::atomic::{AtomicU64, Ordering};

    use super::super::sbi::sbi_call;
    use super::{CSR_SSP, ENABLED, PAGE, firmware_grants, fresh_word};

    /// SBI Firmware Features extension ID: ASCII "FWFT".
    const EXT_FWFT: u64 = 0x4657_4654;
    /// `sbi_fwft_set`.
    const FID_FWFT_SET: u64 = 0;
    /// `sbi_fwft_get`.
    const FID_FWFT_GET: u64 = 1;
    /// The `SHADOW_STACK` feature: supervisor shadow stacks, `menvcfg.SSE`.
    const FWFT_SHADOW_STACK: u64 = 2;
    /// `sbi_fwft_set`'s `LOCK` flag: no later request changes the feature until the
    /// hart is reset.
    const FWFT_SET_LOCK: u64 = 1;

    /// The top of the shadow stack `interrupts::trap_entry` loads with the
    /// overflow stack, or 0 while shadow stacks are off.
    pub static OVERFLOW_SSP: AtomicU64 = AtomicU64::new(0);

    /// Ask the firmware to turn `SHADOW_STACK` on, without the lock, and to turn
    /// it off again when it did. Returns the first request's SBI error.
    ///
    /// One sequence of instructions with no call and no push between the
    /// requests, since `ssp` names no shadow stack while the feature is briefly
    /// on. Firmware that turned the feature on and refuses to turn it off
    /// again leaves no state the kernel can run in, and the hart stops here.
    ///
    /// # Safety
    /// S-mode with interrupts disabled and no supervisor software event
    /// registered, so nothing pushes between the two requests.
    #[unsafe(naked)]
    unsafe extern "C" fn probe() -> i64
    {
        core::arch::naked_asm!(
            "li a7, {ext}",
            "li a6, {set}",
            "li a0, {feature}",
            "li a1, 1",
            "li a2, 0",
            "ecall",
            "bnez a0, 1f",
            "li a0, {feature}",
            "li a1, 0",
            "ecall",
            "bnez a0, 2f",
            "1:",
            "ret",
            "2:",
            "wfi",
            "j 2b",
            ext = const EXT_FWFT,
            set = const FID_FWFT_SET,
            feature = const FWFT_SHADOW_STACK,
        );
    }

    /// Decide, on the boot hart, whether the kernel runs on shadow stacks: when
    /// every enabled hart advertises Zicfiss and the firmware lets this hart
    /// turn them on ([`firmware_grants`]). Logs the reason when the harts have
    /// Zicfiss and the firmware refuses.
    ///
    /// # Safety
    /// Phase 4, on the single boot thread, once, with interrupts disabled,
    /// after `platform::capture_kernel_mmio` and before any per-CPU or Thread
    /// shadow-stack page is laid out.
    pub unsafe fn decide()
    {
        if crate::platform::kernel_mmio().hart_caps & boot_protocol::HART_CAP_ZICFISS == 0
        {
            return;
        }
        // SAFETY: Phase 4 with interrupts disabled (caller contract); the
        // hardlockup detector registers its event in Phase 5 at the earliest.
        let set = unsafe { probe() };
        // SAFETY: FWFT get takes a feature ID, names no address, and reads the
        // firmware's state only.
        let get = unsafe { sbi_call(EXT_FWFT, FID_FWFT_GET, FWFT_SHADOW_STACK, 0, 0) };
        let get = if get.error == 0
        {
            Ok(get.value)
        }
        else
        {
            Err(get.error)
        };
        let on = firmware_grants(set, get);
        if !on
        {
            crate::kprintln!(
                "shadow stacks: off, the harts have Zicfiss but the firmware refuses SHADOW_STACK \
                 (error {set})"
            );
        }
        ENABLED.store(on, Ordering::Relaxed);
    }

    /// Lay out a hart's [`super::CPU_PAGES`] page at the direct-map address `base`
    /// while it is still ordinary memory: the idle thread's fresh shadow stack,
    /// which first runs at `idle_entry` ([`super::idle_stack`]).
    ///
    /// # Safety
    /// As [`init_stack`], of the page at `base`.
    pub unsafe fn init_cpu_pages(base: u64, idle_entry: u64)
    {
        // SAFETY: caller contract.
        unsafe { init_stack(base, idle_entry) };
    }

    /// Lay out a fresh shadow stack in the page at the direct-map address
    /// `page` while it is still ordinary memory, for a thread that first runs
    /// at `entry` ([`fresh_word`]): the page zeroed, then its word. Returns the
    /// [`super::ShadowStack`] the thread's `SavedState` takes.
    ///
    /// # Safety
    /// `page` is the page-aligned direct-map address of a RAM page the caller
    /// owns, writable through the direct map.
    pub unsafe fn init_stack(page: u64, entry: u64) -> super::ShadowStack
    {
        // SAFETY: caller contract.
        unsafe { core::ptr::write_bytes(page as *mut u8, 0, crate::mm::PAGE_SIZE) };
        let ((addr, value), stack) = fresh_word(page.wrapping_add(PAGE), entry);
        // SAFETY: the word is the top one of the caller's page.
        unsafe { (addr as *mut u64).write(value) };
        stack
    }

    /// Move this hart to the shadow stack at `ssp`, the running thread's from
    /// here on, when shadow stacks are on (`ssp` is not 0). `context::switch`
    /// does so itself; this is for a first run that is not a switch-in
    /// (`sched::enter`).
    ///
    /// Pushes nothing, so it returns on the new shadow stack. No frame that
    /// was live before the call may return after it, except the caller's
    /// frame itself, which must never return.
    ///
    /// # Safety
    /// S-mode with interrupts disabled, from a function that never returns;
    /// `ssp` is 0 with shadow stacks off, and otherwise the saved shadow-stack
    /// pointer of the thread this hart runs next, which runs nowhere else.
    #[unsafe(naked)]
    pub unsafe extern "C" fn load_thread_token(ssp: u64)
    {
        core::arch::naked_asm!(
            "beqz a0, 1f",
            "csrw {csr_ssp}, a0",
            "1:",
            "ret",
            csr_ssp = const CSR_SSP,
        );
    }

    /// Print this hart's shadow-stack pointer for the kernel exception report,
    /// to the serial console only (it is a kernel VA). Prints nothing while
    /// shadow stacks are off.
    pub fn report_registers()
    {
        let ssp: u64;
        // SAFETY: `ssrdp` reads a register, or gives 0 while shadow stacks are
        // off.
        unsafe {
            core::arch::asm!(
                ".insn i 0x73, 4, {}, x0, -804",
                out(reg) ssp,
                options(nomem, nostack, preserves_flags),
            );
        }
        if ssp != 0
        {
            crate::kprintln_serial!(emergency: "  ssp={:#x}", ssp);
        }
    }

    /// A fresh shadow-stack page from `allocator`, kept for good; returns its
    /// top.
    ///
    /// # Safety
    /// Before any AP starts, with shadow stacks decided on.
    ///
    /// # Panics
    /// Halts via `crate::fatal` when no page is left or its leaf cannot change.
    unsafe fn boot_page(allocator: &mut crate::mm::BuddyAllocator) -> u64
    {
        let phys = allocator
            .alloc(0)
            .unwrap_or_else(|| crate::fatal("out of memory for a boot shadow stack"));
        // SAFETY: only the boot hart runs; the page is this call's, and nothing
        // stores to it from here on but a shadow stack.
        if unsafe { crate::mm::stack_guard::shadow_on_boot_cpu(phys) }.is_err()
        {
            crate::fatal("cannot give a boot shadow stack its leaf");
        }
        crate::mm::paging::phys_to_virt(phys).wrapping_add(PAGE)
    }

    /// Prepare the boot hart for [`enable`]: give the overflow stack and the
    /// handoff stack a shadow stack each (pages from `allocator`, kept for good,
    /// as both stacks are). Returns the handoff stack's, which [`enable`] takes.
    ///
    /// # Safety
    /// Phase 5, on the boot hart alone, with interrupts disabled, after
    /// `decide` turned shadow stacks on.
    ///
    /// # Panics
    /// Halts via `crate::fatal` when no page is left or its leaf cannot change.
    pub unsafe fn prepare_boot_cpu(
        allocator: &mut crate::mm::BuddyAllocator,
        _cpu_pages: u64,
    ) -> u64
    {
        // SAFETY: caller contract.
        OVERFLOW_SSP.store(unsafe { boot_page(allocator) }, Ordering::Relaxed);
        // SAFETY: caller contract.
        unsafe { boot_page(allocator) }
    }

    /// The top of the idle shadow stack of an AP whose page is at `cpu_pages`,
    /// which [`enable`] takes: the boot hart wrote and converted the page in
    /// Phase 4.
    ///
    /// # Safety
    /// None needed; the signature matches the x86-64 function's.
    pub unsafe fn prepare_ap(cpu_pages: u64) -> u64
    {
        cpu_pages.wrapping_add(PAGE)
    }

    /// Turn shadow stacks on for this hart, on the empty shadow stack whose top
    /// is `top`: ask the firmware for them, with the lock, point `ssp` at `top`,
    /// and write `senvcfg` again, whose `SSE` bit, U-mode's shadow stacks, takes
    /// effect only once the firmware's own is set
    /// (`cpu::disable_unswitched_user_state` wrote it before).
    ///
    /// A hart whose firmware locked the feature on before takes the refused
    /// request for granted ([`firmware_grants`]). Any other refusal halts the
    /// hart ([`refused`]): a thread migrates between harts with its shadow stack
    /// live, so no hart may run without once the boot hart decided.
    ///
    /// Pushes nothing, so it returns on the empty shadow stack. No frame that
    /// was live before the call may return afterwards (its `sspopchk` would find
    /// no copy): the caller is `kernel_entry_post_rebase` or `kernel_entry_ap`,
    /// which never return.
    ///
    /// # Safety
    /// After `prepare_boot_cpu` or `prepare_ap` on this hart, whose return value
    /// `top` is, with interrupts disabled and no supervisor software event
    /// registered, from a function that never returns.
    #[unsafe(naked)]
    pub unsafe extern "C" fn enable(top: u64)
    {
        core::arch::naked_asm!(
            "mv t0, a0",
            // An SBI call preserves every register but a0 and a1.
            "li a7, {ext}",
            "li a6, {set}",
            "li a0, {feature}",
            "li a1, 1",
            "li a2, {lock}",
            "ecall",
            "beqz a0, 1f",
            "li a6, {get}",
            "li a0, {feature}",
            "ecall",
            "bnez a0, 2f",
            "li t1, 1",
            "bne a1, t1, 2f",
            "1:",
            "csrw {csr_ssp}, t0",
            "li t1, {user_enables}",
            "csrw senvcfg, t1",
            "csrr t2, senvcfg",
            "bne t1, t2, 2f",
            "ret",
            "2:",
            "call {refused}",
            "unimp",
            ext = const EXT_FWFT,
            set = const FID_FWFT_SET,
            get = const FID_FWFT_GET,
            feature = const FWFT_SHADOW_STACK,
            lock = const FWFT_SET_LOCK,
            csr_ssp = const CSR_SSP,
            user_enables = const super::super::encoding::SENVCFG_USER_ENABLES,
            refused = sym refused,
        );
    }

    /// Halt a hart [`enable`] could not turn shadow stacks on for, or whose
    /// `senvcfg` kept a U-mode enable set with them on.
    extern "C" fn refused() -> !
    {
        crate::fatal("this hart cannot run on the shadow stacks the boot hart decided on");
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// `SBI_ERR_NOT_SUPPORTED`: no FWFT extension, or no such feature.
    const NOT_SUPPORTED: i64 = -2;
    /// `SBI_ERR_DENIED`.
    const DENIED: i64 = -4;
    /// `SBI_ERR_DENIED_LOCKED`.
    const DENIED_LOCKED: i64 = -14;

    #[test]
    fn a_request_that_takes_turns_shadow_stacks_on()
    {
        // The probe turned the feature off again, so GET says 0.
        assert!(firmware_grants(0, Ok(0)));
    }

    // Defect caught: a refusal taken for a failure of the boot, or for on. The
    // machine boots without shadow stacks, as before.
    #[test]
    fn every_refusal_with_the_feature_off_leaves_shadow_stacks_off()
    {
        for error in [NOT_SUPPORTED, DENIED, DENIED_LOCKED]
        {
            assert!(!firmware_grants(error, Ok(0)), "error {error}");
            assert!(!firmware_grants(error, Err(error)), "error {error}, no GET");
        }
    }

    // Defect caught: a feature locked on read as off. Every push would then go
    // through an `ssp` the kernel never set.
    #[test]
    fn a_feature_locked_on_is_on()
    {
        assert!(firmware_grants(DENIED_LOCKED, Ok(1)));
    }

    #[test]
    fn a_fresh_shadow_stack_holds_the_entry_below_its_top()
    {
        let ((addr, value), stack) = fresh_word(0x8000, 0x1234);
        assert_eq!((addr, value), (0x7ff8, 0x1234));
        assert_eq!(stack.ssp, addr);
        assert_eq!(idle_stack(0x7000).ssp, 0x7ff8);
    }
}
