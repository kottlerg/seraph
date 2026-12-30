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
    /// The sleep, which returns after the wake or when the machine did not sleep
    /// (`system_sleep`).
    fn sleep(&self, operand: Self::Operand) -> Result<(), SyscallError>;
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
/// 5. every bound line is on the boot CPU, else `NotSupported`.
///
/// Check 5 refuses a machine that could never sleep before anything is stopped for
/// it. The check the sleep rests on, of both of the lines' conditions at once, is the
/// boot CPU's, once every other CPU has stopped (`system_sleep`).
///
/// The authority is released before the sleep: the caller waits for it as a thread
/// that may be killed, which holds no object, and a revoke meanwhile does not end
/// it.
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
    drop(authority);
    machine.sleep(operand).map(|()| 0)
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
        // Without a startup page the boot CPU has nowhere to wake.
        sleep::can_sleep() && crate::ap_start::has_page()
    }

    fn covers(&self, authority: &Self::Authority) -> bool
    {
        sleep::covers(authority)
    }

    fn lines_on_boot_cpu(&self) -> bool
    {
        crate::irq::lines_on_boot_cpu()
    }

    fn sleep(&self, operand: Self::Operand) -> Result<(), SyscallError>
    {
        // SAFETY: syscall context with no lock held; the pin of the authority was
        // dropped before this (`enter_sleep`).
        unsafe { crate::system_sleep::sleep(operand) }
    }
}

/// `SYS_SYSTEM_SLEEP` handler.
#[cfg(not(test))]
pub fn sys_system_sleep(tf: UserFrame) -> Result<u64, SyscallError>
{
    enter_sleep(&Running(tf))
}

#[cfg(test)]
mod tests
{
    use core::cell::Cell;
    use std::rc::Rc;

    use super::*;

    /// The checks in the order the entry makes them, and the sleep.
    const STEPS: u32 = 6;

    /// A machine that refuses from step `refuses` on (0 is the operand's
    /// check, [`STEPS`] - 1 the sleep) and counts the steps asked of it, each
    /// of which must be the next.
    struct Fake
    {
        refuses: u32,
        asked: Cell<u32>,
        /// Counted by the authority while it is held.
        pin: Rc<()>,
    }

    impl Fake
    {
        fn new(refuses: u32) -> Self
        {
            Self {
                refuses,
                asked: Cell::new(0),
                pin: Rc::new(()),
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
        type Authority = Rc<()>;

        fn operand(&self) -> Option<u8>
        {
            self.passes(0).then_some(5)
        }

        fn authority(&self) -> Result<Rc<()>, SyscallError>
        {
            self.passes(1)
                .then(|| Rc::clone(&self.pin))
                .ok_or(SyscallError::InvalidCapability)
        }

        fn can_sleep(&self) -> bool
        {
            self.passes(2)
        }

        fn covers(&self, authority: &Rc<()>) -> bool
        {
            assert!(Rc::ptr_eq(authority, &self.pin));
            self.passes(3)
        }

        fn lines_on_boot_cpu(&self) -> bool
        {
            self.passes(4)
        }

        fn sleep(&self, operand: u8) -> Result<(), SyscallError>
        {
            assert_eq!(operand, 5);
            assert_eq!(
                Rc::strong_count(&self.pin),
                1,
                "asleep with the authority held"
            );
            self.passes(5)
                .then_some(())
                .ok_or(SyscallError::Interrupted)
        }
    }

    // Defect guarded: a check made out of order, so that a caller with no
    // authority learns whether the platform can sleep, or a killed caller that
    // leaves the capability's object pinned for good.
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
        ];
        for (step, error) in (0..STEPS).zip(errors)
        {
            let machine = Fake::new(step);
            assert_eq!(enter_sleep(&machine), Err(error), "step {step}");
            assert_eq!(machine.asked.get(), step + 1, "step {step}");
        }
        let machine = Fake::new(STEPS);
        assert_eq!(enter_sleep(&machine), Ok(0));
        assert_eq!(machine.asked.get(), STEPS);
    }
}
