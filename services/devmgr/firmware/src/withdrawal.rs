// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/withdrawal.rs

//! The order in which devmgr withdraws a driver, live or dead, from its
//! device (services/devmgr/docs/responsibilities.md § Responsibilities).

use crate::restart::Teardown;

/// What taking a device from its driver confirmed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Taken
{
    /// The device can no longer reach the driver's memory: an IOMMU blocks
    /// it, or it is quiet.
    pub unreachable: bool,
    /// The device was confirmed quiet: it performs no DMA.
    pub quiet: bool,
}

/// A driver and its device, as [`withdraw`] ends them.
pub trait Withdraw
{
    /// Stop the driver for good: no thread of it runs once this returns,
    /// unless the stop failed. A no-op for a driver that is dead.
    fn stop(&mut self);

    /// Take the device from the driver: the capabilities the driver held on
    /// it, its DMA, and its interrupts.
    fn take(&mut self) -> Taken;

    /// Whether the driver's memory is held after its end until
    /// [`Self::release`].
    fn holds_memory(&self) -> bool;

    /// Release the driver's held memory; whether it was released.
    fn release(&mut self) -> bool;

    /// Keep the driver's held memory held for the rest of the boot.
    fn quarantine(&mut self);
}

/// Withdraw `driver`: stop it, then take its device, then settle its held
/// memory, which is released only when the device can no longer reach it. A
/// driver whose device was taken while it ran would fault at its next
/// register access, and be reported as crashed. The device is taken whatever
/// became of the stop.
pub fn withdraw(driver: &mut impl Withdraw) -> Teardown
{
    driver.stop();
    let taken = driver.take();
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
        confirms: Taken,
        /// Whether the stop succeeds.
        stops: bool,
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
                stops: true,
            }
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

        fn take(&mut self) -> Taken
        {
            if self.driver == Driver::Running
            {
                self.driver = Driver::Faulted;
            }
            self.device_taken = true;
            self.confirms
        }

        fn holds_memory(&self) -> bool
        {
            self.memory != Memory::Unheld
        }

        fn release(&mut self) -> bool
        {
            assert!(
                self.device_taken && self.confirms.unreachable,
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

    #[test]
    fn a_live_driver_ends_without_a_fault()
    {
        for memory in [Memory::Unheld, Memory::Held]
        {
            let mut machine = Machine::new(memory, QUIET);
            withdraw(&mut machine);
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
            let mut machine = Machine::new(Memory::Held, confirms);
            let teardown = withdraw(&mut machine);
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
        let mut machine = Machine::new(Memory::Unheld, REACHING);
        let teardown = withdraw(&mut machine);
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
            withdraw(&mut machine);
            assert!(machine.device_taken);
            assert_eq!(machine.memory, memory);
        }
    }
}
