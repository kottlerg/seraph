// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/virtio/blk/src/line.rs

//! The driver's binding of its device's wired line, which it gives up for a
//! system sleep.
//!
//! A delivery of a line leaves every binding on it owing an acknowledgement,
//! whichever device raised it, and the kernel refuses a sleep while one owes
//! (docs/power-management.md § An event that arrives before the sleep). devmgr
//! suspends the disks one after the other, and two can share a line, so a driver
//! that is down but still bound would owe for the other's last interrupts. It
//! therefore unbinds. The kernel takes a binding off a line when its `Interrupt`
//! capability is deleted, and every derivation of one is bound by itself, so the
//! driver binds a derivation of the capability devmgr gave it and deletes that.

use driver_power::Failed;

/// The system calls of a binding, on `Interrupt` capabilities of one line.
pub trait LineCalls
{
    /// Derive a capability of the line, unbound, from `line`.
    fn derive(&mut self, line: u64) -> Option<u64>;
    /// Bind `cap` to the driver's notification; whether it is bound.
    fn register(&mut self, cap: u64) -> bool;
    /// Acknowledge through `cap`.
    fn acknowledge(&mut self, cap: u64);
    /// Delete `cap`, which ends its binding; whether it is gone.
    fn delete(&mut self, cap: u64) -> bool;
}

/// One driver's binding of its line, bound or not.
pub struct LineBinding<C>
{
    calls: C,
    /// The capability devmgr gave, which is never bound.
    line: u64,
    /// The derivation that is bound.
    bound: Option<u64>,
    /// A derivation for the next binding, made before the last one is given up,
    /// so that a driver whose disk comes back needs no memory to bind again.
    spare: Option<u64>,
}

impl<C: LineCalls> LineBinding<C>
{
    /// The binding, not yet made, of the line `line` is a capability of.
    pub const fn new(calls: C, line: u64) -> Self
    {
        Self {
            calls,
            line,
            bound: None,
            spare: None,
        }
    }

    /// Bind the line, and make the first acknowledgement, which a new binding
    /// owes. Returns the capability to acknowledge through. A line that is bound
    /// stays as it is.
    ///
    /// # Errors
    /// The line is not bound.
    pub fn bind(&mut self) -> Result<u64, Failed>
    {
        if let Some(cap) = self.bound
        {
            return Ok(cap);
        }
        let cap = self
            .spare
            .take()
            .or_else(|| self.calls.derive(self.line))
            .ok_or(Failed)?;
        if !self.calls.register(cap)
        {
            self.spare = Some(cap);
            return Err(Failed);
        }
        self.calls.acknowledge(cap);
        self.bound = Some(cap);
        Ok(cap)
    }

    /// Unbind the line: from here on no interrupt on it leaves this driver owing
    /// an acknowledgement, and none it owes holds the line masked.
    ///
    /// # Errors
    /// The line is still bound.
    pub fn unbind(&mut self) -> Result<(), Failed>
    {
        let Some(cap) = self.bound
        else
        {
            return Ok(());
        };
        if self.spare.is_none()
        {
            self.spare = Some(self.calls.derive(self.line).ok_or(Failed)?);
        }
        if !self.calls.delete(cap)
        {
            return Err(Failed);
        }
        self.bound = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests
{
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::rc::Rc;

    use super::*;

    /// A line as the kernel keeps it (`core/kernel/src/irq.rs`).
    #[derive(Default)]
    struct Line
    {
        /// Each binding, by its capability: whether it owes an acknowledgement.
        bindings: BTreeMap<u64, bool>,
        /// The last capability derived.
        last: u64,
        /// No further derivation succeeds.
        exhausted: bool,
    }

    impl Line
    {
        /// A device on the line interrupts.
        fn deliver(&mut self)
        {
            for owes in self.bindings.values_mut()
            {
                *owes = true;
            }
        }

        fn owing(&self) -> bool
        {
            self.bindings.values().any(|owes| *owes)
        }
    }

    struct Calls(Rc<RefCell<Line>>);

    impl LineCalls for Calls
    {
        fn derive(&mut self, _line: u64) -> Option<u64>
        {
            let mut line = self.0.borrow_mut();
            line.last += 1;
            (!line.exhausted).then_some(line.last)
        }

        fn register(&mut self, cap: u64) -> bool
        {
            self.0.borrow_mut().bindings.insert(cap, true).is_none()
        }

        fn acknowledge(&mut self, cap: u64)
        {
            if let Some(owes) = self.0.borrow_mut().bindings.get_mut(&cap)
            {
                *owes = false;
            }
        }

        fn delete(&mut self, cap: u64) -> bool
        {
            self.0.borrow_mut().bindings.remove(&cap).is_some()
        }
    }

    fn disk(line: &Rc<RefCell<Line>>) -> LineBinding<Calls>
    {
        LineBinding::new(Calls(Rc::clone(line)), 100)
    }

    // Defect caught: a disk that is down left owing for the interrupts of the
    // other disk on its line, suspended after it, upon which the kernel refuses
    // every sleep of the machine.
    #[test]
    fn a_disk_that_is_down_owes_nothing_for_another_on_its_line()
    {
        let line = Rc::default();
        let (mut first, mut second) = (disk(&line), disk(&line));
        first.bind().unwrap();
        let serving = second.bind().unwrap();
        assert!(!line.borrow().owing(), "after the first acknowledgements");

        first.unbind().unwrap();
        line.borrow_mut().deliver();
        Calls(Rc::clone(&line)).acknowledge(serving);
        assert!(!line.borrow().owing(), "the disk that is down owes");
        // One that comes after the last acknowledgement goes with the binding.
        line.borrow_mut().deliver();
        second.unbind().unwrap();
        assert!(!line.borrow().owing());

        // Back one after the other: the first does not wait for the second.
        first.bind().unwrap();
        assert!(!line.borrow().owing(), "the line stays masked");
        second.bind().unwrap();
        assert!(!line.borrow().owing());
        assert_eq!(line.borrow().bindings.len(), 2);
    }

    // Defect caught: a disk that cannot bind its line after the wake, for want of
    // a capability it could have made before the sleep.
    #[test]
    fn what_the_next_binding_needs_is_made_before_the_sleep()
    {
        let line = Rc::default();
        let mut disk = disk(&line);
        let bound = disk.bind().unwrap();
        line.borrow_mut().exhausted = true;
        assert_eq!(disk.unbind(), Err(Failed), "nothing to bind again");
        assert_eq!(disk.bind(), Ok(bound), "the binding stands");

        line.borrow_mut().exhausted = false;
        disk.unbind().unwrap();
        line.borrow_mut().exhausted = true;
        assert_ne!(disk.bind().unwrap(), bound);
        assert_eq!(line.borrow().bindings.len(), 1);
    }
}
