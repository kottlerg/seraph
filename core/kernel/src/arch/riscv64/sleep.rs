// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/riscv64/sleep.rs

//! The RISC-V half of `SYS_SYSTEM_SLEEP` (`syscall::sleep`): the SBI System
//! Suspend extension (SUSP), the capability that authorises a sleep, and the
//! operand.
//!
//! The machine sleeps through SUSP alone, so the kernel reads no sleep register
//! here, whatever `BootInfo.sleep` names. The authority is the `Suspend` right
//! of an `SbiControl` capability, which no forwarded SBI call takes
//! (`syscall::sbi`): a caller of `SYS_SBI_CALL` would name the address the hart
//! resumes at.

#[cfg(not(test))]
use core::sync::atomic::{AtomicBool, Ordering};

#[cfg(not(test))]
use boot_protocol::{MemoryMapEntry, SleepRegisters};
#[cfg(not(test))]
use syscall::SyscallError;

#[cfg(not(test))]
use crate::cap::cspace::CSpace;
#[cfg(not(test))]
use crate::cap::slot::SbiRights;
#[cfg(not(test))]
use crate::syscall::{PinnedCap, lookup_cap};

/// SUSP (System Suspend) extension ID: ASCII "SUSP".
#[cfg(not(test))]
const SBI_EXT_SUSP: u64 = 0x5355_5350;

/// Whether the firmware offers SUSP, which [`init`] records.
#[cfg(not(test))]
static SUSPENDS: AtomicBool = AtomicBool::new(false);

/// The sleep registers in memory that Phase 3 maps: none, since the SBI sleeps.
#[cfg(not(test))]
pub fn register_regions(
    _record: &SleepRegisters,
    _map: &[MemoryMapEntry],
    _dm_base: u64,
) -> impl Iterator<Item = (u64, u64)> + Clone + use<>
{
    core::iter::empty()
}

/// Phase 6: probe the firmware for SUSP. The arguments are the x86-64 half's,
/// and unused.
///
/// # Safety
/// Called in supervisor mode.
#[cfg(not(test))]
pub unsafe fn init(
    _record: &SleepRegisters,
    _map: &[MemoryMapEntry],
    _apertures: impl Iterator<Item = (u64, u64)>,
)
{
    /// SBI Base extension ID.
    const SBI_EXT_BASE: u64 = 0x10;
    /// `sbi_probe_extension` function ID.
    const SBI_PROBE_EXTENSION: u64 = 3;
    // SAFETY: Base sbi_probe_extension takes an extension ID, names no address,
    // and reads the firmware's state only.
    let probe =
        unsafe { super::sbi::sbi_call(SBI_EXT_BASE, SBI_PROBE_EXTENSION, SBI_EXT_SUSP, 0, 0) };
    let offered = probe.error == 0 && probe.value != 0;
    SUSPENDS.store(offered, Ordering::Relaxed);
    if !offered
    {
        crate::kprintln!(info: "sleep: the firmware offers no SBI System Suspend");
    }
}

/// The operand, which holds nothing: the kernel names SUSP's one standard sleep
/// type itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Operand;

/// Decode the operand word, which is 0, or `None`.
pub fn operand(word: u64) -> Option<Operand>
{
    (word == 0).then_some(Operand)
}

/// An `SbiControl` capability with the `Suspend` right.
#[cfg(not(test))]
pub struct Authority
{
    /// Holds the object for the call.
    _pin: PinnedCap,
}

/// Resolve `handle`: an `SbiControl` capability with the `Suspend` right.
///
/// # Errors
/// `InvalidCapability` for no capability or another type,
/// `InsufficientRights` without the right.
///
/// # Safety
/// As for `syscall::lookup_cap`.
#[cfg(not(test))]
pub unsafe fn authority(cspace: *mut CSpace, handle: u64) -> Result<Authority, SyscallError>
{
    // SAFETY: forwarded caller contract.
    let pin = unsafe { lookup_cap(cspace, handle, SbiRights::SUSPEND) }?;
    Ok(Authority { _pin: pin })
}

/// Whether the firmware offers SUSP.
#[cfg(not(test))]
pub fn can_sleep() -> bool
{
    SUSPENDS.load(Ordering::Relaxed)
}

/// Whether `authority` covers the sleep control register: always, since the
/// right is over the call and the machine has no register the kernel writes.
#[cfg(not(test))]
pub fn covers(_authority: &Authority) -> bool
{
    true
}

/// Enter the sleep: SBI `system_suspend` with sleep type 0 (suspend to RAM), which
/// the hart resumes from at the startup page `page`, as at a start
/// (`super::ap_trampoline`). An interrupt already pending at the hart ends the
/// sleep at once. Returns only when the firmware refused, with the hart as it was:
/// `NotSupported`.
///
/// # Safety
/// S-mode on the boot hart with interrupts disabled and every other hart stopped.
/// `page` is the startup page's physical address, mapped there writable and
/// executable, and holds this hart's start parameters
/// (`ap_trampoline::prepare_start`).
#[cfg(not(test))]
pub unsafe fn enter(_operand: Operand, page: u64) -> SyscallError
{
    /// `sbi_system_suspend` function ID.
    const SBI_SYSTEM_SUSPEND: u64 = 0;
    /// Sleep type `SUSPEND_TO_RAM`, the one the SBI specification defines.
    const SUSPEND_TO_RAM: u64 = 0;

    // The hart reads its parameters with translation off, on its way back.
    super::sbi::fence_stores_before_signal();
    // SAFETY: the resume address is the startup page and the opaque value its
    // parameter block, both in memory the kernel owns (contract); no other hart
    // runs, so nothing changes either before the resume.
    let refusal = unsafe {
        super::sbi::sbi_call(
            SBI_EXT_SUSP,
            SBI_SYSTEM_SUSPEND,
            SUSPEND_TO_RAM,
            page,
            super::ap_trampoline::parameters_of(page),
        )
    };
    crate::kprintln!(warn: "sleep: SBI system_suspend refused, error {}", refusal.error);
    SyscallError::NotSupported
}

/// The machine woke: nothing to undo, since SUSP took its resume address as an
/// argument.
///
/// # Safety
/// None; `unsafe` only for signature parity with the x86-64 half.
#[cfg(not(test))]
pub unsafe fn woke() {}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect guarded: an operand the kernel ignores, so that a caller that
    // names an address or a sleep type is told nothing of it.
    #[test]
    fn the_operand_is_zero()
    {
        assert_eq!(operand(0), Some(Operand));
        assert_eq!(operand(1), None);
        assert_eq!(operand(1 << 63), None);
    }
}
