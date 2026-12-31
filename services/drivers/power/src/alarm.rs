// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/power/src/alarm.rs

//! The alarm a clock's driver sets for a timed wake
//! (docs/power-management.md § Wake Sources): [`Alarm`], the [`Power`] of
//! such a driver, orders the steps on the clock's registers ([`AlarmClock`])
//! and on its interrupt line ([`Line`], `WakeLine` on Seraph).

use crate::{Failed, Power};

/// A clock whose alarm raises an interrupt.
pub trait AlarmClock
{
    /// Turn off every interrupt the clock can raise and clear those it holds,
    /// so it releases its line. Returns whether it held the alarm's.
    fn quiet(&mut self) -> bool;

    /// Set the alarm of a quiet clock to `delay_ms` milliseconds from now or
    /// up to 2 s later, never earlier, and let it raise its interrupt. Returns
    /// whether it is set; one that is not may leave the clock's interrupt on.
    fn arm(&mut self, delay_ms: u64) -> bool;
}

/// The interrupt line of a clock.
pub trait Line
{
    /// Take what the line delivered and acknowledge it, so it delivers again.
    ///
    /// # Errors
    /// The line still owes an acknowledgement.
    fn settle(&mut self) -> Result<(), Failed>;

    /// Take what is pending on the line's notification, and leave the line's
    /// acknowledgement owed. Returns whether it had been signalled: by an
    /// interrupt of the line, or by a CPU that started again after a stop, as
    /// at a wake, which signals its receivers whatever their devices did.
    fn take(&mut self) -> bool;
}

/// The alarm of a clock whose interrupt line, if it has one, is `L`.
///
/// The line is acknowledged at a `SUSPEND` alone, on a clock that raises
/// nothing. An alarm that passes before the machine sleeps then leaves the line
/// owing an acknowledgement, which is what the kernel refuses the sleep for.
pub struct Alarm<L>
{
    line: Option<L>,
    set: bool,
}

/// What a `RESUME` found of the alarm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found
{
    /// None was set.
    None,
    /// The clock holds no match: the alarm has not passed, or the clock was
    /// reset in the sleep that the alarm ended, as QEMU resets a PC's.
    NoMatch,
    /// It had passed, and the line's notification had been signalled or not.
    /// The signal shows an interrupt of the line only when the sleep ended
    /// before the kernel stopped a CPU for it: after a wake it is there in any
    /// case (docs/device-management.md § Interrupt Delivery).
    Passed
    {
        signalled: bool
    },
}

impl<L: Line> Alarm<L>
{
    /// The alarm of a clock on `line`; without one no alarm is ever set.
    pub const fn new(line: Option<L>) -> Self
    {
        Self { line, set: false }
    }

    /// Leave `clock` quiet and its line acknowledged, then set the alarm
    /// `delay_ms` from now, if asked for one. Returns whether it is set.
    ///
    /// # Errors
    /// The line was not acknowledged; no alarm is set.
    pub fn begin(
        &mut self,
        clock: &mut impl AlarmClock,
        delay_ms: Option<u64>,
    ) -> Result<bool, Failed>
    {
        clock.quiet();
        let Some(line) = &mut self.line
        else
        {
            return Ok(false);
        };
        line.settle()?;
        self.set = delay_ms.is_some_and(|delay| clock.arm(delay));
        if !self.set
        {
            clock.quiet();
        }
        Ok(self.set)
    }

    /// Turn the alarm off, and acknowledge nothing.
    pub fn end(&mut self, clock: &mut impl AlarmClock) -> Found
    {
        let passed = clock.quiet();
        let signalled = self.line.as_mut().is_some_and(Line::take);
        match core::mem::take(&mut self.set)
        {
            false => Found::None,
            true if passed => Found::Passed { signalled },
            true => Found::NoMatch,
        }
    }
}

impl<C: AlarmClock, L: Line> Power<C> for Alarm<L>
{
    fn suspend(&mut self, device: &mut C, wake_delay: Option<u64>) -> Result<bool, Failed>
    {
        let set = self.begin(device, wake_delay);
        #[cfg(target_os = "seraph")]
        match (set, wake_delay)
        {
            (Ok(true), Some(delay)) => std::os::seraph::log!("wake alarm: set for {delay} ms"),
            (Ok(false), Some(delay)) =>
            {
                std::os::seraph::log!(warn: "wake alarm: not set for {delay} ms");
            }
            (Err(Failed), _) =>
            {
                std::os::seraph::log!(error: "sleep refused: interrupt line not acknowledged");
            }
            (Ok(_), None) =>
            {}
        }
        set
    }

    fn resume(&mut self, device: &mut C) -> Result<(), Failed>
    {
        let found = self.end(device);
        #[cfg(target_os = "seraph")]
        match found
        {
            Found::None =>
            {}
            Found::NoMatch => std::os::seraph::log!("wake alarm: no match held"),
            Found::Passed { signalled: true } =>
            {
                std::os::seraph::log!("wake alarm: passed, line signalled");
            }
            Found::Passed { signalled: false } =>
            {
                std::os::seraph::log!("wake alarm: passed, line not signalled");
            }
        }
        #[cfg(not(target_os = "seraph"))]
        let _ = found;
        Ok(())
    }
}

/// A wired interrupt line bound to a notification of its own.
#[cfg(target_os = "seraph")]
pub struct WakeLine
{
    irq: u64,
    notification: u64,
}

#[cfg(target_os = "seraph")]
impl WakeLine
{
    /// Bind the clock's line, delivered as its `Interrupt` cap and the mode it
    /// is routed in. It stays masked until the first [`Line::settle`]. `None`,
    /// logged, when the device has none or it cannot be bound.
    #[must_use]
    pub fn bind(wired: Option<(u64, u64)>) -> Option<Self>
    {
        let Some((irq, mode)) = wired
        else
        {
            std::os::seraph::log!(warn: "wake alarm: no interrupt line");
            return None;
        };
        let notification = std::os::seraph::object_slab_retype(
            std::os::seraph::NOTIFICATION_RETYPE_BYTES,
            |slab| syscall::cap_create_notification(slab).ok(),
        );
        let Some(notification) = notification
        else
        {
            std::os::seraph::log!(warn: "wake alarm: no memory for a notification");
            return None;
        };
        if let Err(e) = syscall::irq_register(irq, notification, mode)
        {
            std::os::seraph::log!(warn: "wake alarm: interrupt line not bound, err={e}");
            let _ = syscall::cap_delete(notification);
            return None;
        }
        Some(Self { irq, notification })
    }
}

#[cfg(target_os = "seraph")]
impl Line for WakeLine
{
    fn settle(&mut self) -> Result<(), Failed>
    {
        self.take();
        syscall::irq_ack(self.irq).map_err(|_| Failed)
    }

    fn take(&mut self) -> bool
    {
        syscall::notification_try_wait(self.notification).is_ok_and(|bits| bits != 0)
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Step
    {
        Quiet,
        Settle,
        Take,
        Arm(u64),
    }

    type Steps = Rc<RefCell<Vec<Step>>>;

    struct Clock
    {
        steps: Steps,
        passed: bool,
        arms: bool,
    }

    impl AlarmClock for Clock
    {
        fn quiet(&mut self) -> bool
        {
            self.steps.borrow_mut().push(Step::Quiet);
            self.passed
        }

        fn arm(&mut self, delay_ms: u64) -> bool
        {
            self.steps.borrow_mut().push(Step::Arm(delay_ms));
            self.arms
        }
    }

    struct Wire(Steps, Result<(), Failed>);

    impl Line for Wire
    {
        fn settle(&mut self) -> Result<(), Failed>
        {
            self.0.borrow_mut().push(Step::Settle);
            self.1
        }

        fn take(&mut self) -> bool
        {
            self.0.borrow_mut().push(Step::Take);
            true
        }
    }

    fn clock() -> Clock
    {
        Clock {
            steps: Rc::default(),
            passed: false,
            arms: true,
        }
    }

    fn wired(clock: &Clock) -> Alarm<Wire>
    {
        Alarm::new(Some(Wire(Rc::clone(&clock.steps), Ok(()))))
    }

    // Defect caught: a line acknowledged after the alarm was set, which hides
    // an alarm that already passed from the kernel's check before the sleep.
    #[test]
    fn the_line_is_acknowledged_on_a_quiet_clock_before_the_alarm_is_set()
    {
        let mut clock = clock();
        let mut alarm = wired(&clock);
        assert_eq!(alarm.suspend(&mut clock, Some(8000)), Ok(true));
        assert_eq!(
            *clock.steps.borrow(),
            [Step::Quiet, Step::Settle, Step::Arm(8000)]
        );
    }

    // Defect caught: a resume that acknowledges the line, or leaves the alarm
    // on.
    #[test]
    fn a_resume_turns_the_alarm_off_and_acknowledges_nothing()
    {
        let mut clock = clock();
        let mut alarm = wired(&clock);
        assert_eq!(alarm.begin(&mut clock, Some(1)), Ok(true));
        clock.steps.borrow_mut().clear();
        assert_eq!(alarm.resume(&mut clock), Ok(()));
        assert_eq!(*clock.steps.borrow(), [Step::Quiet, Step::Take]);
    }

    #[test]
    fn a_resume_tells_whether_the_alarm_it_set_passed()
    {
        let mut clock = clock();
        let mut alarm = wired(&clock);
        assert_eq!(alarm.begin(&mut clock, Some(1)), Ok(true));
        assert_eq!(alarm.end(&mut clock), Found::NoMatch);
        assert_eq!(alarm.begin(&mut clock, Some(1)), Ok(true));
        clock.passed = true;
        assert_eq!(alarm.end(&mut clock), Found::Passed { signalled: true });
        // A match the clock holds with no alarm set is not one.
        assert_eq!(alarm.begin(&mut clock, None), Ok(false));
        assert_eq!(alarm.end(&mut clock), Found::None);
    }

    #[test]
    fn a_sleep_without_a_delay_sets_no_alarm()
    {
        let mut clock = clock();
        let mut alarm = wired(&clock);
        assert_eq!(alarm.suspend(&mut clock, None), Ok(false));
        assert!(
            !clock
                .steps
                .borrow()
                .iter()
                .any(|s| matches!(s, Step::Arm(_)))
        );
    }

    // Defect caught: an alarm that was refused half set left to raise its
    // interrupt in the sleep.
    #[test]
    fn an_alarm_that_cannot_be_set_leaves_the_clock_quiet()
    {
        let mut clock = clock();
        clock.arms = false;
        let mut alarm = wired(&clock);
        assert_eq!(alarm.suspend(&mut clock, Some(5)), Ok(false));
        assert_eq!(clock.steps.borrow().last(), Some(&Step::Quiet));
    }

    #[test]
    fn a_clock_without_a_line_suspends_without_an_alarm()
    {
        let mut clock = clock();
        let mut alarm = Alarm::<Wire>::new(None);
        assert_eq!(alarm.suspend(&mut clock, Some(5)), Ok(false));
        assert_eq!(*clock.steps.borrow(), [Step::Quiet]);
    }

    #[test]
    fn a_line_that_is_not_acknowledged_refuses_the_sleep()
    {
        let mut clock = clock();
        let mut alarm = Alarm::new(Some(Wire(Rc::clone(&clock.steps), Err(Failed))));
        assert_eq!(alarm.suspend(&mut clock, Some(5)), Err(Failed));
        assert_eq!(*clock.steps.borrow(), [Step::Quiet, Step::Settle]);
    }
}
