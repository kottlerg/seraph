// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/acpid/src/server/suspend.rs

//! The evaluation thread's side of a sleep the machine wakes from
//! (`acpid_labels::SLEEP_PREPARE`, `SLEEP_LEFT` and `SLEEP_DONE`): the
//! library's sequence ([`acpid::sleep`]) over acpid's registers, interrupt
//! lines and threads, and what it found handed on.

use std::sync::mpsc::Sender;

use acpid::events::{Fired, Presses};
use acpid::power;
use acpid::sleep::{self, End, Fixed, FixedEvents, Hold, Machine, NotPrepared, Sci, WakeDevice};
use aml::{Evaluator, Namespace};
use ipc::acpid_errors;

use super::{Armed, Mailbox, Work, deliver, lock, post_press};
use crate::arch;
use crate::event_lines::EventLines;
use crate::platform::Platform;
use crate::startup::path;

/// How far a sleep has got.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage
{
    /// None is under way: the threads take the events.
    Awake,
    /// The events are held and armed for the sleep.
    Prepared,
    /// The kernel's call has returned; the events are held.
    Left,
}

/// What a sleep needs of the service.
pub struct Suspend<'a>
{
    stage: Stage,
    armed: Option<&'a Armed>,
    event_lines: &'a EventLines,
    devices: &'a [WakeDevice],
    power: &'a arch::current::Power,
    mailbox: &'a Mailbox,
    work: &'a Sender<Work>,
}

/// The SCI of the armed events, whose thread is held.
struct HeldSci<'a>(&'a Armed);

impl Sci for HeldSci<'_>
{
    /// Counts a signal the event thread took before it was held.
    fn take(&mut self) -> bool
    {
        let signalled =
            syscall::notification_try_wait(self.0.notification).is_ok_and(|bits| bits != 0);
        signalled || self.0.hold.waiting()
    }

    fn acknowledge(&mut self)
    {
        let _ = syscall::irq_ack(self.0.sci);
    }
}

impl<'a> Suspend<'a>
{
    /// No sleep under way, on a machine with the fixed hardware's events
    /// `armed`, the lines `event_lines`, the wake `devices` and the sleep
    /// registers `power`; a press goes to `mailbox`, and a GPE to `work`.
    pub const fn new(
        armed: Option<&'a Armed>,
        event_lines: &'a EventLines,
        devices: &'a [WakeDevice],
        power: &'a arch::current::Power,
        mailbox: &'a Mailbox,
        work: &'a Sender<Work>,
    ) -> Self
    {
        Self {
            stage: Stage::Awake,
            armed,
            event_lines,
            devices,
            power,
            mailbox,
            work,
        }
    }

    /// `SLEEP_PREPARE` with the drivers' wake sources `sources`: the wake
    /// sources armed, and the operand of the kernel's sleep call.
    pub fn prepare(
        &mut self,
        mut ns: Option<&mut Namespace>,
        platform: &mut Platform<'_>,
        sources: u64,
    ) -> Result<[u64; 2], u64>
    {
        // A pwrmgr that died in a sleep left it unended.
        self.done(ns.as_deref_mut(), platform);
        let operand = self.operand(ns.as_deref_mut(), platform)?;
        self.holds().for_each(Hold::take);
        let undelivered = {
            let mail = self.mailbox.lock();
            mail.delivered || mail.pending != Presses::default()
        };
        let prepared = if undelivered
        {
            Err(NotPrepared::Event(Fired::default()))
        }
        else
        {
            self.with_machine(ns, platform, |machine, ev| machine.prepare(ev, sources))
                .unwrap_or(Ok(0))
        };
        match prepared
        {
            Ok(armed) =>
            {
                self.stage = Stage::Prepared;
                std::os::seraph::log!("sleep: S{} prepared, armed={armed:#x}", sleep::STATE);
                Ok([armed, operand])
            }
            Err(NotPrepared::Alarm) =>
            {
                self.holds().for_each(Hold::release);
                std::os::seraph::log!(
                    warn: "sleep: S{} refused, the alarm's RTC event is not held",
                    sleep::STATE
                );
                Err(acpid_errors::ALARM_NOT_ARMED)
            }
            Err(NotPrepared::Event(fired)) =>
            {
                deliver(&fired, self.mailbox, self.work);
                post_press(platform, self.mailbox);
                self.holds().for_each(Hold::release);
                std::os::seraph::log!("sleep: S{} refused, an event is pending", sleep::STATE);
                Err(acpid_errors::EVENT_PENDING)
            }
        }
    }

    /// `SLEEP_LEFT`: the kernel's sleep call ended as `end` says.
    pub fn left(&mut self, ns: Option<&mut Namespace>, platform: &mut Platform<'_>, end: End)
    -> u64
    {
        if self.stage == Stage::Prepared
        {
            self.power.left_sleep(end);
            self.with_machine(ns, platform, |machine, ev| machine.left(ev, end));
            self.stage = Stage::Left;
        }
        acpid_errors::SUCCESS
    }

    /// `SLEEP_DONE`: the events are handled again. A sleep that was not left
    /// is left first, as without a wake.
    #[expect(
        clippy::redundant_closure_for_method_calls,
        reason = "the method's path is of one lifetime of the machine, and `with_machine` takes any"
    )]
    pub fn done(&mut self, mut ns: Option<&mut Namespace>, platform: &mut Platform<'_>) -> u64
    {
        if self.stage != Stage::Awake
        {
            self.left(ns.as_deref_mut(), platform, End::NoSleep);
            let fired = self
                .with_machine(ns, platform, |machine, ev| machine.done(ev))
                .unwrap_or_default();
            deliver(&fired, self.mailbox, self.work);
            post_press(platform, self.mailbox);
            self.holds().for_each(Hold::release);
            self.stage = Stage::Awake;
            std::os::seraph::log!("sleep: over, the events are handled again");
        }
        acpid_errors::SUCCESS
    }

    /// The operand of the kernel's sleep call: the `SLP_TYP` values of S3,
    /// where the call takes them, else 0. `NO_DEVICE`, logged, when the
    /// machine has no sleep register or the tables describe no S3.
    fn operand(&self, ns: Option<&mut Namespace>, platform: &mut Platform<'_>) -> Result<u64, u64>
    {
        if !arch::current::SLEEP_BY_TYPE
        {
            return Ok(0);
        }
        let state = sleep::STATE;
        let types = match ns.filter(|_| self.power.can_sleep())
        {
            Some(ns) => power::sleep_types(&mut Evaluator::new(ns, platform), state),
            None => Ok(None),
        };
        match types
        {
            Ok(types) => types
                .and_then(|(a, b)| syscall_abi::sleep_operand(a, b))
                .ok_or_else(|| {
                    std::os::seraph::log!(
                        "sleep: S{state} refused, no sleep register or \\_S{state}_ package"
                    );
                    acpid_errors::NO_DEVICE
                }),
            Err(why) =>
            {
                std::os::seraph::log!(warn: "sleep: S{state} refused, \\_S{state}_ failed: {why:?}");
                Err(acpid_errors::NO_DEVICE)
            }
        }
    }

    /// Where the threads that take events are held.
    fn holds(&self) -> impl Iterator<Item = &Hold>
    {
        let sci = self.armed.map(|armed| &*armed.hold);
        sci.into_iter().chain([self.event_lines.hold()])
    }

    /// Run `step` on the machine, the events held, and log the methods that
    /// faulted. `None` without the namespace, and so without an AML method to
    /// run or an event line taken.
    fn with_machine<T>(
        &self,
        ns: Option<&mut Namespace>,
        platform: &mut Platform<'_>,
        step: impl FnOnce(
            &mut Machine<'_, arch::current::Ports, HeldSci<'_>, crate::event_lines::Bound<'_>>,
            &mut Evaluator<'_>,
        ) -> T,
    ) -> Option<T>
    {
        let ns = ns?;
        let buttons = platform.buttons().to_vec();
        let mut regs = self.armed.map(|armed| lock(&armed.regs));
        let mut sci = self.armed.map(HeldSci);
        let mut controller = self.event_lines.controller();
        let fixed = match self.armed.zip(regs.as_deref_mut()).zip(sci.as_mut())
        {
            Some(((armed, regs), sci)) => FixedEvents::Held(Fixed {
                regs,
                sci,
                layout: &armed.layout,
                handled: &armed.handled,
            }),
            None if self.power.has_fixed_hardware() => FixedEvents::NotHeld,
            None => FixedEvents::Reduced,
        };
        let mut machine = Machine {
            fixed,
            lines: self.event_lines.lines(),
            controller: &mut controller,
            buttons: &buttons,
            devices: self.devices,
            faults: Vec::new(),
        };
        let result = step(&mut machine, &mut Evaluator::new(ns, platform));
        let faults = machine.faults;
        drop(regs);
        for (node, fault) in faults
        {
            std::os::seraph::log!(warn: "sleep: a method of {} faulted: {fault:?}", path(ns, node));
        }
        Some(result)
    }
}
