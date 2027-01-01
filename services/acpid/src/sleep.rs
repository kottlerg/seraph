// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/acpid/src/sleep.rs

//! acpid's part of a sleep the machine wakes from
//! (docs/power-management.md § Overview): what it does before the kernel's
//! sleep call ([`Machine::prepare`]), when the call has returned
//! ([`Machine::left`]), and when the devices are back ([`Machine::done`]).
//!
//! From the first to the last, acpid neither scans an event, nor clears a
//! status outside those three, nor acknowledges an interrupt line. An event
//! that comes once the last take has found none then leaves its line owing an
//! acknowledgement, by which the kernel refuses the sleep, and a line the wake
//! masked stays so until the devices, and the IOMMU that routes its interrupt,
//! are back. The threads that take the events run each turn in
//! [`Hold::pass`], which waits while the evaluation thread holds them.
//!
//! The registers and the lines are reached through [`Registers`], [`Sci`] and
//! [`Lines`], which the binary implements with the hardware and the tests with
//! simulated ones.

use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use aml::encoding::Seg;
use aml::namespace::{NodeId, Object};
use aml::{Data, Evaluator, Fault};
use ipc::{acpid_labels, devmgr_labels};

use crate::event_device::{self, EventLine, Lines};
use crate::events::{self, Fired, Handled, Layout, Registers, WakeEvents};
use crate::{Failure, Why, child, power};

/// The sleep state: S3, which SBI's suspend to RAM stands for on RISC-V.
pub const STATE: u8 = 3;

/// How the kernel's sleep call ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End
{
    /// The machine slept and woke.
    Woke,
    /// The machine did not sleep.
    NoSleep,
}

/// The place where the evaluation thread stops a thread that takes events, one
/// for each such thread.
#[derive(Default)]
pub struct Hold
{
    state: Mutex<Held>,
    changed: Condvar,
}

#[derive(Default)]
struct Held
{
    held: bool,
    /// Whether the thread waits to take an event.
    waiting: bool,
}

impl Hold
{
    fn lock(&self) -> MutexGuard<'_, Held>
    {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Run `turn`, which takes an event and acknowledges its line, once no
    /// hold is on. A hold does not begin before it has returned.
    pub fn pass<T>(&self, turn: impl FnOnce() -> T) -> T
    {
        let mut state = self.lock();
        while state.held
        {
            state.waiting = true;
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        state.waiting = false;
        // The lock is held through the turn.
        let result = turn();
        drop(state);
        result
    }

    /// Hold the thread until [`Hold::release`]: a turn under way ends first,
    /// and none begins.
    pub fn take(&self)
    {
        self.lock().held = true;
    }

    /// Whether the thread waits to take an event, whose notification it may
    /// have consumed.
    pub fn waiting(&self) -> bool
    {
        self.lock().waiting
    }

    /// Let the thread go on.
    pub fn release(&self)
    {
        self.lock().held = false;
        self.changed.notify_all();
    }
}

/// The SCI at the interrupt controller.
pub trait Sci
{
    /// Take what the line has signalled since the last take, without waiting;
    /// whether it had.
    fn take(&mut self) -> bool;
    /// Acknowledge the line, so that it can signal again.
    fn acknowledge(&mut self);
}

/// A device that can wake the machine from S3: its `_PRW` names the GPE that
/// does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WakeDevice
{
    /// The device.
    pub node: NodeId,
    /// The GPE, below the `GPE0` block's count.
    pub gpe: u16,
}

/// Why a device with a `_PRW` is no [`WakeDevice`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoWake
{
    /// It does not wake the machine from S3.
    State,
    /// Its GPE is not one of the `GPE0` block.
    Gpe,
    /// It needs power resources on, which acpid does not drive.
    PowerResources,
}

/// The devices of `present` that can wake the machine from S3 by one of the
/// `gpes` GPEs of the `GPE0` block, those of them that name a wake event but
/// cannot, and the `_PRW` evaluations that failed (ACPI 6.5 § 7.3.13).
pub fn wake_devices(
    ev: &mut Evaluator<'_>,
    present: &[NodeId],
    gpes: u16,
) -> (Vec<WakeDevice>, Vec<(NodeId, NoWake)>, Vec<Failure>)
{
    let (mut found, mut left_out, mut failures) = (Vec::new(), Vec::new(), Vec::new());
    for &node in present
    {
        let Some(prw) = child(ev.namespace(), node, *b"_PRW")
        else
        {
            continue;
        };
        let read = ev
            .evaluate(prw, Vec::new())
            .map_err(Why::Fault)
            .and_then(|value| wake_event(&value, gpes));
        match read
        {
            Ok(Ok(gpe)) => found.push(WakeDevice { node, gpe }),
            Ok(Err(why)) => left_out.push((node, why)),
            Err(why) => failures.push(Failure {
                node,
                name: *b"_PRW",
                why,
            }),
        }
    }
    (found, left_out, failures)
}

/// The GPE a `_PRW`'s value `value` names: an integer, the GPE of the FADT's
/// blocks, then the deepest state the device wakes the machine from, then the
/// power resources it needs.
fn wake_event(value: &Data, gpes: u16) -> Result<Result<u16, NoWake>, Why>
{
    let Data::Package(elements) = value
    else
    {
        return Err(Why::Shape);
    };
    let [event, Data::Integer(deepest), resources @ ..] = elements.as_slice()
    else
    {
        return Err(Why::Shape);
    };
    let gpe = match event
    {
        Data::Integer(gpe) => u16::try_from(*gpe).ok().filter(|&gpe| gpe < gpes),
        // An event of a GPE block device, which acpid does not serve.
        Data::Package(_) => None,
        Data::Uninitialized | Data::String(_) | Data::Buffer(_) | Data::Name(_) | Data::Ref(_) =>
        {
            return Err(Why::Shape);
        }
    };
    Ok(
        if *deepest < u64::from(STATE)
        {
            Err(NoWake::State)
        }
        else if !resources.is_empty()
        {
            Err(NoWake::PowerResources)
        }
        else
        {
            gpe.ok_or(NoWake::Gpe)
        },
    )
}

/// The events of a machine with the fixed hardware.
pub struct Fixed<'a, R, S>
{
    /// The event registers.
    pub regs: &'a mut R,
    /// The SCI.
    pub sci: &'a mut S,
    /// Where the registers lie.
    pub layout: &'a Layout,
    /// The events acpid handles.
    pub handled: &'a Handled,
}

/// The machine's fixed hardware and what acpid holds of it.
pub enum FixedEvents<'a, R, S>
{
    /// Hardware-reduced ACPI has none: the clock's alarm wakes the machine by
    /// its own interrupt line.
    Reduced,
    /// The machine has it, and acpid could not take its events.
    NotHeld,
    /// Its events, which acpid holds.
    Held(Fixed<'a, R, S>),
}

impl<'a, R, S> FixedEvents<'a, R, S>
{
    /// The events acpid holds.
    const fn held(&mut self) -> Option<&mut Fixed<'a, R, S>>
    {
        match self
        {
            Self::Held(fixed) => Some(fixed),
            Self::Reduced | Self::NotHeld => None,
        }
    }
}

/// Why [`Machine::prepare`] prepared no sleep.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotPrepared
{
    /// An event had fired that acpid had not taken, or not finished with. The
    /// events are set up as before, and those named, disabled, wait to be
    /// handled as after [`events::scan`]; an event line's is handled already.
    Event(Fired),
    /// The clock's alarm is to wake the machine, which it does through the
    /// fixed hardware's RTC event, and acpid holds none of its events
    /// ([`FixedEvents::NotHeld`]). Nothing was touched.
    Alarm,
}

/// What a sleep needs of the machine, while the threads that take events are
/// held ([`Hold`]).
pub struct Machine<'a, R, S, L>
{
    /// The fixed hardware's events.
    pub fixed: FixedEvents<'a, R, S>,
    /// The event devices' lines taken.
    pub lines: &'a [EventLine],
    /// Those lines at the interrupt controller.
    pub controller: &'a mut L,
    /// The control-method power buttons.
    pub buttons: &'a [Vec<Seg>],
    /// The devices whose wake event the machine has.
    pub devices: &'a [WakeDevice],
    /// The methods that faulted, each by its device, or its own object when it
    /// is one of the root's: the sequence went on.
    pub faults: Vec<(NodeId, Fault)>,
}

impl<R: Registers, S: Sci, L: Lines> Machine<'_, R, S, L>
{
    /// Prepare the sleep: run `\_PTS`, clear every event's status once, enable
    /// the events that wake the machine, the clock's alarm among them when
    /// `sources`, the wake sources the drivers set
    /// (`ipc::devmgr_labels::WAKE_RTC_ALARM`), has it, and take each interrupt
    /// line a last time. Returns what can wake the machine, a mask of
    /// `ipc::acpid_labels::ARMED_*`. No line is acknowledged.
    ///
    /// # Errors
    ///
    /// [`NotPrepared`]; nothing of the sleep is left.
    pub fn prepare(&mut self, ev: &mut Evaluator<'_>, sources: u64) -> Result<u64, NotPrepared>
    {
        if sources & devmgr_labels::WAKE_RTC_ALARM != 0
            && matches!(self.fixed, FixedEvents::NotHeld)
        {
            return Err(NotPrepared::Alarm);
        }
        if let Some(fixed) = self.fixed.held()
            && events::unfinished(fixed.regs, fixed.layout, fixed.handled)
        {
            return Err(NotPrepared::Event(Fired::default()));
        }
        self.run_root(ev, "\\_PTS");
        let prepared = self.arm(ev, sources);
        if prepared.is_err()
        {
            self.undo(ev);
        }
        prepared.map_err(NotPrepared::Event)
    }

    fn arm(&mut self, ev: &mut Evaluator<'_>, sources: u64) -> Result<u64, Fired>
    {
        self.set_wake(ev, STATE);
        let mut armed = 0;
        if let Some(fixed) = self.fixed.held()
        {
            let (mut fired, quiesced) = events::quiesce(fixed.regs, fixed.layout);
            if fired != Fired::default()
            {
                let latched = events::resume(fixed.regs, fixed.layout, fixed.handled, &quiesced);
                fired.gpes.extend(latched.gpes);
                return Err(fired);
            }
            let wake = WakeEvents {
                alarm: sources & devmgr_labels::WAKE_RTC_ALARM != 0,
                gpes: self.devices.iter().map(|device| device.gpe).collect(),
            };
            events::arm_wake(fixed.regs, fixed.layout, fixed.handled, &wake);
            if fixed.handled.power_button
            {
                armed |= acpid_labels::ARMED_POWER_BUTTON;
            }
            if !wake.gpes.is_empty()
            {
                armed |= acpid_labels::ARMED_DEVICE_EVENT;
            }
        }
        let signalled = self.fixed.held().is_some_and(|fixed| fixed.sci.take());
        if self.take_lines(ev) || signalled
        {
            let latched = self.rearm();
            if signalled
            {
                self.acknowledge_sci();
            }
            return Err(latched);
        }
        let lines = event_device::armed(self.lines, self.buttons);
        if lines.button
        {
            armed |= acpid_labels::ARMED_POWER_BUTTON;
        }
        if lines.lines != 0
        {
            armed |= acpid_labels::ARMED_DEVICE_EVENT;
        }
        Ok(armed)
    }

    /// The kernel's call has returned, and the hardware is in ACPI mode: after
    /// a wake (`end`) clear the wake status, the button's and the alarm's; then
    /// turn the devices' wake events off and run `\_WAK`. No line is
    /// acknowledged, and without a wake no status is cleared, since the event
    /// that ended the attempt is still to be handled.
    pub fn left(&mut self, ev: &mut Evaluator<'_>, end: End)
    {
        if end == End::Woke
            && let Some(fixed) = self.fixed.held()
        {
            events::woke(fixed.regs, fixed.layout);
        }
        self.undo(ev);
    }

    /// The devices are back: set the events up again, handle each event line
    /// that has signalled, and acknowledge every line that owes it. Returns the
    /// fixed hardware's events that latched meanwhile, disabled, to be handled
    /// as after [`events::scan`].
    pub fn done(&mut self, ev: &mut Evaluator<'_>) -> Fired
    {
        let latched = self.rearm();
        self.acknowledge_sci();
        self.take_lines(ev);
        latched
    }

    /// Set the fixed hardware's events up as a start does ([`events::arm`]),
    /// which disables those that latched.
    fn rearm(&mut self) -> Fired
    {
        self.fixed.held().map_or_else(Fired::default, |fixed| {
            events::arm(fixed.regs, fixed.layout, fixed.handled)
        })
    }

    /// Take what the SCI has signalled, whose events [`Self::rearm`] took, and
    /// acknowledge it.
    fn acknowledge_sci(&mut self)
    {
        if let Some(fixed) = self.fixed.held()
        {
            let _ = fixed.sci.take();
            fixed.sci.acknowledge();
        }
    }

    /// Handle each event line that has signalled; whether one had.
    fn take_lines(&mut self, ev: &mut Evaluator<'_>) -> bool
    {
        let handled = event_device::last_take(ev, self.lines, self.controller);
        self.faults.extend(
            handled
                .iter()
                .filter_map(|&(index, fault)| Some((self.lines.get(index)?.device, fault?))),
        );
        !handled.is_empty()
    }

    /// Undo what `_PTS` and [`Self::set_wake`] did.
    fn undo(&mut self, ev: &mut Evaluator<'_>)
    {
        self.set_wake(ev, 0);
        self.run_root(ev, "\\_WAK");
    }

    /// Run the root's method `path` with the sleep state, when the tables
    /// define it.
    fn run_root(&mut self, ev: &mut Evaluator<'_>, path: &str)
    {
        if let Some(node) = ev.namespace().find(path)
            && let Some(fault) = power::run_with_state(ev, node, STATE)
        {
            self.faults.push((node, fault));
        }
    }

    /// Turn each wake device's ability to wake the machine on, for a sleep in
    /// the state `system`, or off when that is 0, the working state: its
    /// `_DSW`, or, without one, its `_PSW` (ACPI 6.5 § 7.3.1 and § 7.3.14).
    fn set_wake(&mut self, ev: &mut Evaluator<'_>, system: u8)
    {
        for device in self.devices
        {
            let method = |name| {
                child(ev.namespace(), device.node, name)
                    .filter(|&at| matches!(ev.namespace().object(at), Some(Object::Method(_))))
            };
            // The deepest state the device may enter: D3hot in the sleep, D0
            // out of it.
            let (enable, deepest) = if system == 0 { (0, 0) } else { (1, 3) };
            let (at, arguments) = if let Some(at) = method(*b"_DSW")
            {
                (at, vec![enable, u64::from(system), deepest])
            }
            else if let Some(at) = method(*b"_PSW")
            {
                (at, vec![enable])
            }
            else
            {
                continue;
            };
            if let Err(fault) = ev.evaluate(at, arguments.into_iter().map(Data::Integer).collect())
            {
                self.faults.push((device.node, fault));
            }
        }
    }
}

#[cfg(test)]
mod tests
{
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, mpsc};
    use std::thread;

    use aml::Namespace;

    use super::*;
    use crate::event_device::tests::{Controller, find, machine_with};
    use crate::events::tests::{Regs, q35};
    use crate::sim::{Sim, buffer, device, method_of, name, namespace, package, table};
    use crate::walk;

    /// The `PM1a` status and enable registers of [`q35`], and their high
    /// bytes, whose bits 0 and 2 are the button's and the alarm's.
    const PM1_STS: u16 = 0x600;
    const PM1_EN: u16 = 0x602;
    const PWRBTN: u16 = 1 << 8;
    const RTC: u16 = 1 << 10;
    /// The `GPE0` status and enable registers of [`q35`].
    const GPE_STS: u16 = 0x620;
    const GPE_EN: u16 = 0x628;

    /// `Name (\id, 0xFF)`, and `Store (Arg<n>, \id)`.
    fn unset(id: &[u8]) -> Vec<u8>
    {
        name(&[b"\\", id].concat(), &[0x0A, 0xFF])
    }
    fn store(n: u8, id: &[u8]) -> Vec<u8>
    {
        [&[0x70, 0x68 + n, b'\\'], id].concat()
    }

    /// A `_PRW` of the event `event`, the state `state` and `rest`.
    fn prw(event: Vec<u8>, state: u8, rest: &[Vec<u8>]) -> Vec<u8>
    {
        let mut elements = vec![event, vec![0x0A, state]];
        elements.extend_from_slice(rest);
        name(b"_PRW", &package(&elements))
    }

    /// The GPE `gpe` as a `_PRW`'s event.
    fn gpe(gpe: u8) -> Vec<u8>
    {
        vec![0x0A, gpe]
    }

    /// The event device's machine with `\_PTS` and `\_WAK`, which store their
    /// state, and a device of wake GPE 13 whose `_DSW` stores its first two
    /// arguments.
    fn machine() -> Namespace
    {
        machine_with(&[
            unset(b"PTSA"),
            unset(b"WAKA"),
            unset(b"DSWE"),
            unset(b"DSWS"),
            method_of(b"\\_PTS", 1, &store(0, b"PTSA")),
            method_of(b"\\_WAK", 1, &store(0, b"WAKA")),
            device(
                b"WDEV",
                &[
                    prw(gpe(13), 4, &[]),
                    method_of(b"_DSW", 3, &[store(0, b"DSWE"), store(1, b"DSWS")].concat()),
                ]
                .concat(),
            ),
        ])
    }

    /// The SCI: whether it has signalled, and how often it was acknowledged.
    #[derive(Default)]
    struct Line
    {
        signalled: bool,
        acknowledged: usize,
    }

    impl Sci for Line
    {
        fn take(&mut self) -> bool
        {
            core::mem::take(&mut self.signalled)
        }

        fn acknowledge(&mut self)
        {
            self.acknowledged += 1;
        }
    }

    /// The hardware of a test, its events armed as acpid's start does.
    struct Hardware
    {
        layout: Layout,
        handled: Handled,
        regs: Regs,
        sci: Line,
        controller: Controller,
        ns: Namespace,
        host: Sim,
        lines: Vec<EventLine>,
        buttons: Vec<Vec<Seg>>,
        devices: Vec<WakeDevice>,
    }

    impl Hardware
    {
        fn new() -> Self
        {
            let mut ns = machine();
            let mut host = Sim::new();
            let found = find(&mut ns, &mut host);
            let layout = q35();
            let devices = {
                let mut ev = Evaluator::new(&mut ns, &mut host);
                let present = walk::initialize(&mut ev).present;
                wake_devices(&mut ev, &present, layout.gpe_count()).0
            };
            let handled = Handled {
                power_button: true,
                gpes: vec![1],
            };
            let mut regs = Regs::default();
            events::clear(&mut regs, &layout);
            assert_eq!(events::arm(&mut regs, &layout, &handled), Fired::default());
            Self {
                layout,
                handled,
                regs,
                sci: Line::default(),
                controller: Controller::default(),
                ns,
                host,
                lines: found.lines,
                buttons: found.buttons,
                devices,
            }
        }

        fn run<T>(
            &mut self,
            step: impl FnOnce(&mut Machine<'_, Regs, Line, Controller>, &mut Evaluator<'_>) -> T,
        ) -> T
        {
            let mut machine = Machine {
                fixed: FixedEvents::Held(Fixed {
                    regs: &mut self.regs,
                    sci: &mut self.sci,
                    layout: &self.layout,
                    handled: &self.handled,
                }),
                lines: &self.lines,
                controller: &mut self.controller,
                buttons: &self.buttons,
                devices: &self.devices,
                faults: Vec::new(),
            };
            let result = step(
                &mut machine,
                &mut Evaluator::new(&mut self.ns, &mut self.host),
            );
            assert_eq!(machine.faults, []);
            result
        }

        #[expect(
            clippy::redundant_closure_for_method_calls,
            reason = "the method's path is of one lifetime of the machine, and `run` takes any"
        )]
        fn done(&mut self) -> Fired
        {
            self.run(|m, ev| m.done(ev))
        }

        /// The integer the methods stored at `path`.
        fn stored(&mut self, path: &str) -> u64
        {
            match Evaluator::new(&mut self.ns, &mut self.host).evaluate_path(path, Vec::new())
            {
                Ok(Data::Integer(v)) => v,
                other => panic!("{path}: {other:?}"),
            }
        }

        /// The enables of the fixed events and of GPEs 0 to 15.
        fn enables(&self) -> (u16, u16)
        {
            (self.regs.word(PM1_EN), self.regs.word(GPE_EN))
        }
    }

    const ALARM: u64 = devmgr_labels::WAKE_RTC_ALARM;
    const BOTH: u64 = acpid_labels::ARMED_POWER_BUTTON | acpid_labels::ARMED_DEVICE_EVENT;
    /// What a start enables, and what a prepared sleep does with the alarm.
    const AWAKE: (u16, u16) = (PWRBTN, 1 << 1);
    const ASLEEP: (u16, u16) = (PWRBTN | RTC, 1 << 13);

    // Defect caught: a sleep entered with an event the machine is not to wake
    // by enabled, or with the alarm or a device's wake event off, by which the
    // machine sleeps past its wake; or a line acknowledged after the last take,
    // which drops the kernel's debt of an event that had just come.
    #[test]
    fn a_sleep_arms_the_wake_events_alone_and_acknowledges_nothing_until_it_is_done()
    {
        let mut hw = Hardware::new();
        assert_eq!(hw.enables(), AWAKE);
        assert_eq!(hw.run(|m, ev| m.prepare(ev, ALARM)), Ok(BOTH));
        assert_eq!(hw.enables(), ASLEEP);
        assert_eq!((hw.stored("\\PTSA"), hw.stored("\\WAKA")), (3, 0xFF));
        assert_eq!((hw.stored("\\DSWE"), hw.stored("\\DSWS")), (1, 3));

        // The device's event wakes the machine, and so does an event line.
        hw.regs.raise(PM1_STS + 1, 0x80);
        hw.regs.raise(GPE_STS + 1, 1 << 5);
        hw.sci.signalled = true;
        hw.controller.signalled = vec![0];
        hw.run(|m, ev| m.left(ev, End::Woke));
        assert_eq!((hw.stored("\\WAKA"), hw.stored("\\DSWE")), (3, 0));
        assert_eq!(hw.regs.word(PM1_STS), 0);
        assert_eq!(hw.regs.word(GPE_STS), 1 << 13);
        assert_eq!(hw.sci.acknowledged, 0);
        assert_eq!(hw.controller.acknowledged, []);

        let fired = hw.done();
        // acpid has no method of GPE 13, so its status is cleared with the rest.
        assert_eq!(fired, Fired::default());
        assert_eq!(hw.regs.word(GPE_STS), 0);
        assert_eq!(hw.enables(), AWAKE);
        assert_eq!(hw.sci.acknowledged, 1);
        assert_eq!(hw.controller.acknowledged, [0]);
        // The event line's method reported the press.
        assert_eq!(hw.host.notified.len(), 1);
    }

    // Defect caught: a wake GPE acpid has a method for whose status is cleared
    // unhandled, by which the device's event is lost.
    #[test]
    fn a_gpe_that_woke_the_machine_goes_to_its_method_once_the_devices_are_back()
    {
        let mut hw = Hardware::new();
        hw.handled.gpes = vec![1, 13];
        events::arm(&mut hw.regs, &hw.layout, &hw.handled);
        hw.run(|m, ev| m.prepare(ev, 0)).unwrap();
        hw.regs.raise(GPE_STS + 1, 1 << 5);
        hw.run(|m, ev| m.left(ev, End::Woke));
        assert_eq!(hw.regs.word(GPE_STS), 1 << 13);
        assert_eq!(hw.done().gpes, [13]);
    }

    // Defect caught: the button's press that made the kernel refuse the sleep
    // cleared as if it had woken the machine, or one that did wake it reported
    // as a press.
    #[test]
    fn a_press_is_kept_without_a_wake_and_cleared_after_one()
    {
        for (end, power_button) in [(End::NoSleep, true), (End::Woke, false)]
        {
            let mut hw = Hardware::new();
            hw.run(|m, ev| m.prepare(ev, 0)).unwrap();
            hw.regs.raise(PM1_STS + 1, 1);
            hw.run(|m, ev| m.left(ev, end));
            assert_eq!(
                hw.done(),
                Fired {
                    power_button,
                    gpes: Vec::new(),
                }
            );
        }
    }

    // Defect caught: a sleep entered over an event acpid still handles.
    #[test]
    fn an_event_not_finished_with_refuses_the_sleep_before_anything_is_touched()
    {
        let raise: [fn(&mut Regs); 2] = [
            |regs| regs.raise(PM1_STS + 1, 1),
            |regs| regs.raise(GPE_STS, 1 << 1),
        ];
        for raise in raise
        {
            let mut hw = Hardware::new();
            raise(&mut hw.regs);
            events::scan(&mut hw.regs, &hw.layout);
            let before = hw.enables();
            assert_eq!(
                hw.run(|m, ev| m.prepare(ev, ALARM)),
                Err(NotPrepared::Event(Fired::default()))
            );
            assert_eq!(hw.enables(), before);
            assert_eq!(hw.stored("\\PTSA"), 0xFF);
        }
    }

    // Defect caught: an event that came before the sleep neither refuses it nor
    // is handled, or is handled with the wake events left on.
    #[test]
    fn an_event_that_had_come_refuses_the_sleep_and_is_handled()
    {
        // Latched, with its SCI not yet taken.
        let mut hw = Hardware::new();
        hw.regs.raise(GPE_STS, 1 << 1);
        assert_eq!(
            hw.run(|m, ev| m.prepare(ev, ALARM)),
            Err(NotPrepared::Event(Fired {
                power_button: false,
                gpes: vec![1],
            }))
        );
        // The GPE stays off for its method.
        assert_eq!(hw.enables(), (PWRBTN, 0));
        assert_eq!((hw.stored("\\WAKA"), hw.stored("\\DSWE")), (3, 0));

        let pending = Err(NotPrepared::Event(Fired::default()));
        // An SCI alone, which is acknowledged, since its thread is held.
        let mut hw = Hardware::new();
        hw.sci.signalled = true;
        assert_eq!(hw.run(|m, ev| m.prepare(ev, ALARM)), pending);
        assert_eq!(hw.sci.acknowledged, 1);
        assert_eq!(hw.enables(), AWAKE);

        // An event line, handled and acknowledged, the SCI left alone.
        let mut hw = Hardware::new();
        hw.controller.signalled = vec![1];
        assert_eq!(hw.run(|m, ev| m.prepare(ev, ALARM)), pending);
        assert_eq!(hw.controller.acknowledged, [1]);
        assert_eq!(hw.sci.acknowledged, 0);
        assert_eq!(hw.enables(), AWAKE);
    }

    // Defect caught: a machine without the fixed hardware that prepares by its
    // registers, or states no wake source for its event lines.
    #[test]
    fn hardware_reduced_acpi_sleeps_by_its_event_lines()
    {
        let mut hw = Hardware::new();
        let mut machine = Machine::<'_, Regs, Line, Controller> {
            fixed: FixedEvents::Reduced,
            lines: &hw.lines,
            controller: &mut hw.controller,
            buttons: &hw.buttons,
            devices: &[],
            faults: Vec::new(),
        };
        let mut ev = Evaluator::new(&mut hw.ns, &mut hw.host);
        assert_eq!(machine.prepare(&mut ev, ALARM), Ok(BOTH));
        machine.lines = &[];
        assert_eq!(machine.prepare(&mut ev, ALARM), Ok(0));
        machine.left(&mut ev, End::Woke);
        assert_eq!(machine.done(&mut ev), Fired::default());
    }

    // Defect caught: a machine of the fixed hardware put to sleep until an
    // alarm whose RTC event acpid does not hold, and so cannot enable: nothing
    // would end that sleep.
    #[test]
    fn an_alarm_whose_event_acpid_does_not_hold_refuses_the_sleep()
    {
        let mut hw = Hardware::new();
        let mut machine = Machine::<'_, Regs, Line, Controller> {
            fixed: FixedEvents::NotHeld,
            lines: &hw.lines,
            controller: &mut hw.controller,
            buttons: &hw.buttons,
            devices: &[],
            faults: Vec::new(),
        };
        let mut ev = Evaluator::new(&mut hw.ns, &mut hw.host);
        assert_eq!(machine.prepare(&mut ev, ALARM), Err(NotPrepared::Alarm));
        // Its event lines can still wake it when no alarm is to.
        assert_eq!(machine.prepare(&mut ev, 0), Ok(BOTH));
    }

    // Defect caught: a GPE armed for a device that does not wake the machine
    // from S3, or that acpid cannot power, or a GPE of another block taken for
    // the GPE0 block's.
    #[test]
    fn a_wake_device_names_a_gpe_of_the_block_and_s3_and_needs_no_power()
    {
        let with = |prw: Vec<u8>| {
            let mut ns = namespace(&[table(&device(b"WDEV", &prw))]);
            let node = ns.find("\\WDEV").unwrap();
            let mut host = Sim::new();
            let mut ev = Evaluator::new(&mut ns, &mut host);
            let (found, left_out, failures) = wake_devices(&mut ev, &[node], 64);
            let why: Vec<NoWake> = left_out.iter().map(|&(_, why)| why).collect();
            let gpes: Vec<u16> = found.iter().map(|device| device.gpe).collect();
            (gpes, why, failures.len())
        };
        assert_eq!(with(prw(gpe(13), 3, &[])), (vec![13], vec![], 0));
        assert_eq!(with(prw(gpe(13), 5, &[])), (vec![13], vec![], 0));
        assert_eq!(with(prw(gpe(13), 2, &[])), (vec![], vec![NoWake::State], 0));
        assert_eq!(with(prw(gpe(64), 3, &[])), (vec![], vec![NoWake::Gpe], 0));
        let of_block = package(&[b"WDEV".to_vec(), gpe(1)]);
        assert_eq!(with(prw(of_block, 3, &[])), (vec![], vec![NoWake::Gpe], 0));
        let powered = prw(gpe(13), 3, &[b"WDEV".to_vec()]);
        assert_eq!(with(powered), (vec![], vec![NoWake::PowerResources], 0));
        let short = name(b"_PRW", &package(&[gpe(13)]));
        assert_eq!(with(short), (vec![], vec![], 1));
        assert_eq!(with(prw(buffer(&[1]), 3, &[])), (vec![], vec![], 1));
        assert_eq!(with(Vec::new()), (vec![], vec![], 0));
    }

    // Defect caught: a hold that begins while the thread is between its scan and
    // its acknowledgement, or a thread that takes an event while it is held.
    #[test]
    fn a_hold_waits_for_a_turn_and_keeps_the_next_one_waiting()
    {
        let hold = Arc::new(Hold::default());
        let ended = Arc::new(AtomicBool::new(false));
        let (begun, in_turn) = mpsc::channel();
        let (go, gone) = mpsc::channel::<()>();
        let turns = {
            let (hold, ended) = (Arc::clone(&hold), Arc::clone(&ended));
            thread::spawn(move || {
                hold.pass(|| {
                    begun.send(()).unwrap();
                    gone.recv().unwrap();
                    ended.store(true, Ordering::SeqCst);
                });
                hold.pass(|| ());
            })
        };
        in_turn.recv().unwrap();
        let holder = {
            let (hold, ended) = (Arc::clone(&hold), Arc::clone(&ended));
            thread::spawn(move || {
                hold.take();
                ended.load(Ordering::SeqCst)
            })
        };
        go.send(()).unwrap();
        assert!(holder.join().unwrap(), "the hold began in a turn");
        // The second turn either came before the hold or waits for its end.
        while !hold.waiting() && !turns.is_finished()
        {
            thread::yield_now();
        }
        hold.release();
        turns.join().unwrap();
        assert!(!hold.waiting());
    }
}
