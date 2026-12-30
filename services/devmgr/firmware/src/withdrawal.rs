// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/withdrawal.rs

//! The order in which devmgr withdraws a driver, live or dead, from its
//! device, and the withdrawals under way
//! (services/devmgr/docs/responsibilities.md § Withdrawal).
//!
//! A driver derives what it likes from the capabilities devmgr gave it, so how
//! long their revokes take is its choice. A withdrawal therefore starts them
//! and goes on when they have ended: with the device's reset once the
//! registers' have, and with the device itself once all have. Its driver
//! is held here until then, so nothing can start it again, remove its device or
//! put the machine to sleep over it meanwhile.

extern crate alloc;

use alloc::vec::Vec;
use core::time::Duration;

use crate::restart::Teardown;

/// How long a request that waits for a withdrawal is held: a step of a system
/// sleep's device phase, acpid's eject request, and a class query
/// ([`crate::waits::query_wait`]). Past it the step or the eject is refused, the
/// query is answered that there is no driver, and the withdrawal goes on.
pub const WITHDRAWAL_WAIT: Duration = Duration::from_secs(10);

/// What the end of a capability's copies holds up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class
{
    /// The device's registers: a holder of a copy could set the device going
    /// again after its reset.
    Registers,
    /// Anything else of the device: a holder could reach it, or keep its
    /// interrupt line masked, once it is another driver's.
    Other,
}

/// What the end of a capability left of the copies made from it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Copies
{
    /// None is left.
    #[default]
    Gone,
    /// The end failed, and some may be.
    Left,
}

/// The ends a withdrawal waits for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ends
{
    registers: usize,
    other: usize,
    /// The copies of the capabilities on the registers, of the ends done.
    on_registers: Copies,
}

impl Ends
{
    const fn of(&mut self, class: Class) -> &mut usize
    {
        match class
        {
            Class::Registers => &mut self.registers,
            Class::Other => &mut self.other,
        }
    }

    /// Wait for one more end, of `class`.
    pub const fn wait_for(&mut self, class: Class)
    {
        let count = self.of(class);
        *count = count.saturating_add(1);
    }

    /// Note what an end of `class` left.
    pub const fn came_out(&mut self, class: Class, copies: Copies)
    {
        if matches!((class, copies), (Class::Registers, Copies::Left))
        {
            self.on_registers = Copies::Left;
        }
    }

    /// An end waited for, of `class`, is done ([`Self::came_out`]).
    const fn ended(&mut self, class: Class, copies: Copies)
    {
        let count = self.of(class);
        *count = count.saturating_sub(1);
        self.came_out(class, copies);
    }

    const fn none_left(&self) -> bool
    {
        self.registers == 0 && self.other == 0
    }
}

/// What quieting a device confirmed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Taken
{
    /// The device can no longer reach the driver's memory: an IOMMU blocks
    /// it, or it is quiet.
    pub unreachable: bool,
    /// The device was confirmed quiet: it performs no DMA.
    pub quiet: bool,
}

/// A driver and its device, as a withdrawal ends them.
pub trait Withdraw
{
    /// Stop the driver for good: no thread of it runs once this returns,
    /// unless the stop failed. A no-op for a driver that is dead.
    fn stop(&mut self);

    /// Take the device from the driver: its DMA, its interrupts, and the
    /// capabilities the driver held on it, whose ends are reported under
    /// `withdrawal` ([`Withdrawals::ended`]). Returns the ends not done yet.
    fn take(&mut self, withdrawal: u64) -> Ends;

    /// Reset the device and say what that confirmed. With `Copies::Left` of a
    /// capability on its registers it is never quiet.
    fn quiet(&mut self, copies: Copies) -> Taken;

    /// Whether the driver's memory is held after its end until
    /// [`Self::release`].
    fn holds_memory(&self) -> bool;

    /// Release the driver's held memory; whether it was released.
    fn release(&mut self) -> bool;

    /// Keep the driver's held memory held for the rest of the boot.
    fn quarantine(&mut self);
}

/// Quiet the device of `driver`, no end on its registers being left, then
/// settle the driver's held memory, which is released only when the device can
/// no longer reach it.
fn settle(driver: &mut impl Withdraw, copies: Copies) -> Teardown
{
    let taken = driver.quiet(copies);
    let released = if !driver.holds_memory()
    {
        true
    }
    else if taken.unreachable
    {
        driver.release()
    }
    else
    {
        driver.quarantine();
        false
    };
    Teardown {
        quiet: taken.quiet,
        released,
    }
}

/// One withdrawal under way.
struct UnderWay<W>
{
    id: u64,
    driver: W,
    ends: Ends,
    /// What the device's reset left, once it was made.
    settled: Option<Teardown>,
}

impl<W: Withdraw> UnderWay<W>
{
    /// Do what no end left holds up. Returns whether nothing is left.
    fn advance(&mut self) -> Option<Teardown>
    {
        if self.settled.is_none() && self.ends.registers == 0
        {
            self.settled = Some(settle(&mut self.driver, self.ends.on_registers));
        }
        self.settled.filter(|_| self.ends.none_left())
    }
}

/// Proof that no withdrawal of the drivers asked about was under way
/// ([`Withdrawals::clear`]): what a removal of their devices and the steps
/// that put the machine to sleep ask for.
#[derive(Debug)]
pub struct Clear(());

/// [`Clear`] for a test of what asks for it.
#[cfg(test)]
pub(crate) fn clear() -> Clear
{
    Clear(())
}

/// The withdrawals under way, and the room for those that may follow.
pub struct Withdrawals<W>
{
    under_way: Vec<UnderWay<W>>,
    /// Drivers started and not withdrawn, each with room in `under_way`.
    promised: usize,
    /// The id of the next withdrawal.
    next: u64,
}

impl<W> Default for Withdrawals<W>
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl<W> Withdrawals<W>
{
    /// None under way and none promised.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            under_way: Vec::new(),
            promised: 0,
            next: 0,
        }
    }

    /// Promise room for the withdrawal of a driver, before the driver is
    /// started; `false`, promising nothing, when the list cannot grow. Each
    /// promise is used by one [`Self::begin`] or taken back by
    /// [`Self::recall`].
    #[must_use]
    pub fn promise(&mut self) -> bool
    {
        let promised = self.promised.saturating_add(1);
        if self.under_way.try_reserve(promised).is_err()
        {
            return false;
        }
        self.promised = promised;
        true
    }

    /// Take back the promise of a driver that was not started.
    pub const fn recall(&mut self)
    {
        self.promised = self.promised.saturating_sub(1);
    }

    /// [`Clear`] when no driver `of` holds for has its withdrawal under way.
    pub fn clear(&self, of: impl Fn(&W) -> bool) -> Option<Clear>
    {
        self.under_way
            .iter()
            .all(|w| !of(&w.driver))
            .then_some(Clear(()))
    }

    /// The drivers whose withdrawal is under way.
    pub fn drivers_mut(&mut self) -> impl Iterator<Item = &mut W>
    {
        self.under_way.iter_mut().map(|w| &mut w.driver)
    }
}

impl<W: Withdraw> Withdrawals<W>
{
    /// Withdraw `driver`, for which room was promised: stop it, then take its
    /// device. A driver whose device was taken while it ran would fault at its
    /// next register access, and be reported as crashed. The device is taken
    /// whatever became of the stop. Returns the driver and what was left of it
    /// when every end is done already, as it is unless the driver derived much;
    /// else the driver stays under way until [`Self::ended`] returns it.
    pub fn begin(&mut self, mut driver: W) -> Option<(W, Teardown)>
    {
        let id = self.next;
        self.next = id.wrapping_add(1);
        self.recall();
        driver.stop();
        let ends = driver.take(id);
        let mut begun = UnderWay {
            id,
            driver,
            ends,
            settled: None,
        };
        if let Some(teardown) = begun.advance()
        {
            return Some((begun.driver, teardown));
        }
        self.under_way.push(begun);
        None
    }

    /// An end of `class` the withdrawal `id` waited for is done and left
    /// `copies`. Returns the driver and what was left of it when that was the
    /// last.
    pub fn ended(&mut self, id: u64, class: Class, copies: Copies) -> Option<(W, Teardown)>
    {
        let index = self.under_way.iter().position(|w| w.id == id)?;
        let under_way = self.under_way.get_mut(index)?;
        under_way.ends.ended(class, copies);
        let teardown = under_way.advance()?;
        Some((self.under_way.swap_remove(index).driver, teardown))
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// What became of the memory of [`Machine`]'s driver.
    #[derive(Debug, PartialEq, Eq)]
    enum Memory
    {
        /// Never held after the driver's end.
        Unheld,
        Held,
        Released,
        Quarantined,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Driver
    {
        /// It reads its device's registers for as long as it runs.
        Running,
        Stopped,
        Faulted,
    }

    /// A driver and its device.
    struct Machine
    {
        driver: Driver,
        device_taken: bool,
        memory: Memory,
        /// What the reset confirms, with every register capability revoked.
        confirms: Taken,
        /// What the reset was told, when it was made.
        reset: Option<Copies>,
        /// Whether the stop succeeds.
        stops: bool,
        /// The ends the device's capabilities leave.
        ends: Ends,
    }

    impl Machine
    {
        fn new(memory: Memory, confirms: Taken) -> Self
        {
            Self {
                driver: Driver::Running,
                device_taken: false,
                memory,
                confirms,
                reset: None,
                stops: true,
                ends: Ends::default(),
            }
        }

        fn waiting(memory: Memory, confirms: Taken, classes: &[Class]) -> Self
        {
            let mut machine = Self::new(memory, confirms);
            for &class in classes
            {
                machine.ends.wait_for(class);
            }
            machine
        }
    }

    impl Withdraw for Machine
    {
        fn stop(&mut self)
        {
            if self.stops && self.driver == Driver::Running
            {
                self.driver = Driver::Stopped;
            }
        }

        fn take(&mut self, _withdrawal: u64) -> Ends
        {
            if self.driver == Driver::Running
            {
                self.driver = Driver::Faulted;
            }
            self.device_taken = true;
            self.ends
        }

        fn quiet(&mut self, copies: Copies) -> Taken
        {
            assert!(self.device_taken, "a device reset under its driver");
            assert_eq!(self.reset.replace(copies), None, "reset twice");
            if copies == Copies::Left && self.confirms.quiet
            {
                self.confirms = REACHING;
            }
            self.confirms
        }

        fn holds_memory(&self) -> bool
        {
            self.memory != Memory::Unheld
        }

        fn release(&mut self) -> bool
        {
            assert!(
                self.reset.is_some() && self.confirms.unreachable,
                "memory released under the device"
            );
            self.memory = Memory::Released;
            true
        }

        fn quarantine(&mut self)
        {
            self.memory = Memory::Quarantined;
        }
    }

    const QUIET: Taken = Taken {
        unreachable: true,
        quiet: true,
    };
    const BLOCKED: Taken = Taken {
        unreachable: true,
        quiet: false,
    };
    const REACHING: Taken = Taken {
        unreachable: false,
        quiet: false,
    };

    fn begin(list: &mut Withdrawals<Machine>, machine: Machine) -> Option<(Machine, Teardown)>
    {
        assert!(list.promise());
        list.begin(machine)
    }

    /// The withdrawal of a driver that left no end.
    fn withdraw(machine: Machine) -> (Machine, Teardown)
    {
        begin(&mut Withdrawals::new(), machine).unwrap()
    }

    #[test]
    fn a_live_driver_ends_without_a_fault()
    {
        for memory in [Memory::Unheld, Memory::Held]
        {
            let (machine, _) = withdraw(Machine::new(memory, QUIET));
            assert_eq!(machine.driver, Driver::Stopped);
            assert!(machine.device_taken);
        }
    }

    #[test]
    fn held_memory_is_released_only_once_the_device_cannot_reach_it()
    {
        for (confirms, memory, released) in [
            (QUIET, Memory::Released, true),
            (BLOCKED, Memory::Released, true),
            (REACHING, Memory::Quarantined, false),
        ]
        {
            let (machine, teardown) = withdraw(Machine::new(Memory::Held, confirms));
            assert_eq!(machine.memory, memory);
            assert_eq!(
                teardown,
                Teardown {
                    quiet: confirms.quiet,
                    released
                }
            );
        }
    }

    #[test]
    fn a_driver_without_held_memory_leaves_none()
    {
        let (machine, teardown) = withdraw(Machine::new(Memory::Unheld, REACHING));
        assert_eq!(machine.memory, Memory::Unheld);
        assert_eq!(
            teardown,
            Teardown {
                quiet: false,
                released: true
            }
        );
    }

    #[test]
    fn a_failed_stop_still_takes_the_device_before_the_memory_is_settled()
    {
        for (confirms, memory) in [
            (QUIET, Memory::Released),
            (BLOCKED, Memory::Released),
            (REACHING, Memory::Quarantined),
        ]
        {
            let mut machine = Machine::new(Memory::Held, confirms);
            machine.stops = false;
            let (machine, _) = withdraw(machine);
            assert!(machine.device_taken);
            assert_eq!(machine.memory, memory);
        }
    }

    // Defect caught: a device reset, or its driver's memory given back, while a
    // copy of a capability on its registers can set it going again.
    #[test]
    fn the_reset_waits_for_every_end_on_the_registers_and_for_no_other()
    {
        let mut list = Withdrawals::new();
        let waits = [Class::Other, Class::Registers, Class::Registers];
        let machine = Machine::waiting(Memory::Held, QUIET, &waits);
        assert!(begin(&mut list, machine).is_none());
        assert!(list.ended(0, Class::Registers, Copies::Gone).is_none());
        let machine = list.drivers_mut().next().unwrap();
        assert_eq!((machine.reset, &machine.memory), (None, &Memory::Held));
        assert!(list.ended(0, Class::Registers, Copies::Gone).is_none());
        let machine = list.drivers_mut().next().unwrap();
        assert_eq!(
            (machine.reset, &machine.memory),
            (Some(Copies::Gone), &Memory::Released)
        );
        let (_, teardown) = list.ended(0, Class::Other, Copies::Gone).unwrap();
        assert!(teardown.quiet);
    }

    // Defect caught: a device taken for quiet, or its driver's memory given
    // back unblocked, when a revoke of its registers failed, at the first call
    // or on the reaper's thread; or a failure that concerns no register counted.
    #[test]
    fn a_failed_revoke_of_the_registers_leaves_the_device_not_quiet()
    {
        for (class, copies, memory) in [
            (Class::Registers, Copies::Left, Memory::Quarantined),
            (Class::Other, Copies::Left, Memory::Released),
            (Class::Registers, Copies::Gone, Memory::Released),
        ]
        {
            let mut list = Withdrawals::new();
            let mut at_once = Machine::new(Memory::Held, QUIET);
            at_once.ends.came_out(class, copies);
            let (machine, _) = begin(&mut list, at_once).unwrap();
            assert_eq!(machine.memory, memory);
            let later = Machine::waiting(Memory::Held, QUIET, &[class]);
            assert!(begin(&mut list, later).is_none());
            let (machine, _) = list.ended(1, class, copies).unwrap();
            assert_eq!(machine.memory, memory);
        }
    }

    // Defect caught: a removal or a sleep let through over a device whose
    // copies stand, or one held up by another device's.
    #[test]
    fn a_driver_is_clear_only_once_its_last_end_is_done()
    {
        let mut list = Withdrawals::new();
        assert!(list.clear(|_| true).is_some());
        let mut held = Machine::waiting(Memory::Held, QUIET, &[Class::Other]);
        held.stops = false;
        assert!(begin(&mut list, held).is_none());
        let other = Machine::waiting(Memory::Held, QUIET, &[Class::Other]);
        assert!(begin(&mut list, other).is_none());
        assert!(list.clear(|m| !m.stops).is_none());
        assert!(list.ended(1, Class::Other, Copies::Gone).is_some());
        assert!(list.clear(|m| !m.stops).is_none());
        assert!(list.clear(|m| m.stops).is_some());
        assert!(list.ended(0, Class::Other, Copies::Gone).is_some());
        assert!(list.clear(|_| true).is_some());
        assert!(
            list.ended(0, Class::Other, Copies::Gone).is_none(),
            "ended twice"
        );
    }

    // Defect caught: a withdrawal whose place in the list needs an allocation.
    #[test]
    fn every_driver_started_has_its_place_in_the_list()
    {
        let mut list = Withdrawals::new();
        for _ in 0..3
        {
            assert!(list.promise());
        }
        list.recall();
        let room = list.under_way.capacity();
        for _ in 0..2
        {
            let machine = Machine::waiting(Memory::Held, QUIET, &[Class::Other]);
            assert!(list.begin(machine).is_none());
        }
        assert_eq!((list.under_way.capacity(), list.promised), (room, 0));
        assert!(list.promise());
        assert!(list.under_way.capacity() > 2);
    }
}
