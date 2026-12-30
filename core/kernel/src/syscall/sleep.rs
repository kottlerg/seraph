// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/syscall/sleep.rs

//! `SYS_SYSTEM_SLEEP` (85): enter the machine's sleep state.
//!
//! The caller names a capability that is the authority and one operand, and no
//! address: the kernel takes the sleep registers from the boot handover and
//! chooses where it resumes (docs/power-management.md § The Sleep Entry). What
//! the capability is, what the operand holds and whether the platform can
//! sleep are the architecture's (`arch::current::sleep`); the order of the
//! checks is here ([`enter_sleep`]).
//!
//! # Arguments
//! - arg0: the authority's capability handle
//! - arg1: the operand
//! - arg2 to arg5: 0
//!
//! # Returns
//! 0 after a wake, or the error of the first check that refused. See
//! core/kernel/docs/syscalls.md § `SYS_SYSTEM_SLEEP` (85).

use syscall::SyscallError;

#[cfg(not(test))]
use super::UserFrame;
#[cfg(not(test))]
use crate::arch::current::sleep;
use crate::irq::SleepBlock;

/// What an entry asks, one method per check, so that the order in which
/// [`enter_sleep`] asks is host-tested.
trait Machine
{
    /// The operand, decoded.
    type Operand;
    /// The authority, resolved and holding its right.
    type Authority;

    /// The operand, or `None` when an argument is malformed.
    fn operand(&self) -> Option<Self::Operand>;
    /// The capability, of a type and with a right that authorises a sleep.
    fn authority(&self) -> Result<Self::Authority, SyscallError>;
    /// Whether the platform has a way to sleep.
    fn can_sleep(&self) -> bool;
    /// Whether `authority` covers the sleep control register.
    fn covers(&self, authority: &Self::Authority) -> bool;
    /// Whether every bound line is delivered to the boot CPU.
    fn lines_on_boot_cpu(&self) -> bool;
    /// The last check before the entry (`irq::lines_admit_sleep`).
    fn last_check(&self) -> Result<(), SleepBlock>;
    /// The entry, which returns after the wake.
    fn enter(&self, operand: Self::Operand) -> Result<u64, SyscallError>;
}

/// Check an entry and make it. The first check that refuses gives the error,
/// and nothing after it is asked:
///
/// 1. the arguments are well formed, else `InvalidArgument`;
/// 2. the capability authorises a sleep, else `InvalidCapability` or
///    `InsufficientRights`, ahead of every fact about the platform, so a
///    caller without one learns none (on x86-64 any `IoPort` or `Mmio`
///    capability with the rights passes here, and its range is check 4's);
/// 3. the platform can sleep, else `NotSupported`;
/// 4. the capability covers the sleep control register, else
///    `InsufficientRights`;
/// 5. every bound line is on the boot CPU, else `NotSupported`;
/// 6. last, 5 again, with no binding owing an acknowledgement and no interrupt's
///    signal left to finish, else `Interrupted`.
///
/// Check 5 refuses a machine that could never pass 6 before anything is
/// stopped for the sleep. 6 is what the sleep rests on
/// (docs/power-management.md § An event that arrives before the sleep).
fn enter_sleep(machine: &impl Machine) -> Result<u64, SyscallError>
{
    let operand = machine.operand().ok_or(SyscallError::InvalidArgument)?;
    let authority = machine.authority()?;
    if !machine.can_sleep()
    {
        return Err(SyscallError::NotSupported);
    }
    if !machine.covers(&authority)
    {
        return Err(SyscallError::InsufficientRights);
    }
    if !machine.lines_on_boot_cpu()
    {
        return Err(SyscallError::NotSupported);
    }
    machine.last_check().map_err(|block| match block
    {
        SleepBlock::Elsewhere => SyscallError::NotSupported,
        SleepBlock::Owing | SleepBlock::Unfinished => SyscallError::Interrupted,
    })?;
    machine.enter(operand)
}

/// The running system, asked by the caller whose frame this is.
#[cfg(not(test))]
struct Running(UserFrame);

#[cfg(not(test))]
impl Machine for Running
{
    type Operand = sleep::Operand;
    type Authority = sleep::Authority;

    fn operand(&self) -> Option<Self::Operand>
    {
        let unused = (2..6).any(|n| self.0.arg(n) != 0);
        if unused
        {
            None
        }
        else
        {
            sleep::operand(self.0.arg(1))
        }
    }

    fn authority(&self) -> Result<Self::Authority, SyscallError>
    {
        let cspace = super::running_cspace()?;
        // SAFETY: `cspace` is the running thread's, and a handler runs in
        // syscall context with interrupts disabled and holds no lock here.
        unsafe { sleep::authority(cspace, self.0.arg(0)) }
    }

    fn can_sleep(&self) -> bool
    {
        sleep::can_sleep()
    }

    fn covers(&self, authority: &Self::Authority) -> bool
    {
        sleep::covers(authority)
    }

    fn lines_on_boot_cpu(&self) -> bool
    {
        crate::irq::lines_on_boot_cpu()
    }

    fn last_check(&self) -> Result<(), SleepBlock>
    {
        crate::irq::lines_admit_sleep()
    }

    fn enter(&self, operand: Self::Operand) -> Result<u64, SyscallError>
    {
        sleep::enter(operand)
    }
}

/// `SYS_SYSTEM_SLEEP` handler. It runs with interrupts disabled from its
/// syscall's entry to its return, so nothing is delivered on this CPU between
/// the last check and the entry.
#[cfg(not(test))]
pub fn sys_system_sleep(tf: UserFrame) -> Result<u64, SyscallError>
{
    enter_sleep(&Running(tf))
}

#[cfg(test)]
mod tests
{
    use core::cell::Cell;

    use super::*;

    /// The checks in the order the entry makes them, and the entry.
    const STEPS: u32 = 7;

    /// A machine that refuses from step `refuses` on (0 is the operand's
    /// check, [`STEPS`] - 1 the entry) and counts the steps asked of it, each
    /// of which must be the next.
    struct Fake
    {
        refuses: u32,
        asked: Cell<u32>,
        block: SleepBlock,
    }

    impl Fake
    {
        fn new(refuses: u32, block: SleepBlock) -> Self
        {
            Self {
                refuses,
                asked: Cell::new(0),
                block,
            }
        }

        /// Whether the machine passes `step`.
        fn passes(&self, step: u32) -> bool
        {
            assert_eq!(self.asked.get(), step, "asked out of order");
            self.asked.set(step + 1);
            step < self.refuses
        }
    }

    impl Machine for Fake
    {
        type Operand = u8;
        type Authority = u16;

        fn operand(&self) -> Option<u8>
        {
            self.passes(0).then_some(5)
        }

        fn authority(&self) -> Result<u16, SyscallError>
        {
            self.passes(1)
                .then_some(7)
                .ok_or(SyscallError::InvalidCapability)
        }

        fn can_sleep(&self) -> bool
        {
            self.passes(2)
        }

        fn covers(&self, authority: &u16) -> bool
        {
            assert_eq!(*authority, 7);
            self.passes(3)
        }

        fn lines_on_boot_cpu(&self) -> bool
        {
            self.passes(4)
        }

        fn last_check(&self) -> Result<(), SleepBlock>
        {
            self.passes(5).then_some(()).ok_or(self.block)
        }

        fn enter(&self, operand: u8) -> Result<u64, SyscallError>
        {
            assert_eq!(operand, 5);
            self.passes(6)
                .then_some(0)
                .ok_or(SyscallError::NotSupported)
        }
    }

    // Defect guarded: a check made out of order, so that a caller with no
    // authority learns whether the platform can sleep, or a check made after
    // the last one, so that an interrupt it let in is slept through.
    #[test]
    fn the_first_check_that_refuses_gives_the_error_and_ends_the_call()
    {
        let errors = [
            SyscallError::InvalidArgument,
            SyscallError::InvalidCapability,
            SyscallError::NotSupported,
            SyscallError::InsufficientRights,
            SyscallError::NotSupported,
            SyscallError::Interrupted,
            SyscallError::NotSupported,
        ];
        for (step, error) in (0..STEPS).zip(errors)
        {
            let machine = Fake::new(step, SleepBlock::Owing);
            assert_eq!(enter_sleep(&machine), Err(error), "step {step}");
            assert_eq!(machine.asked.get(), step + 1, "step {step}");
        }
        let machine = Fake::new(STEPS, SleepBlock::Owing);
        assert_eq!(enter_sleep(&machine), Ok(0));
        assert_eq!(machine.asked.get(), STEPS);
    }

    // Defect guarded: a line bound to another CPU after the early check
    // reported as an event, which its caller would retry.
    #[test]
    fn a_line_elsewhere_at_the_last_check_is_not_supported()
    {
        let machine = Fake::new(5, SleepBlock::Elsewhere);
        assert_eq!(enter_sleep(&machine), Err(SyscallError::NotSupported));
    }
}
