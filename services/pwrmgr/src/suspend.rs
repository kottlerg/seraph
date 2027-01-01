// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/pwrmgr/src/suspend.rs

//! The order of a system sleep (docs/power-management.md § Overview): the
//! devices taken down through devmgr one step at a time, the platform prepared
//! through acpid, the kernel's sleep call, and the way back, after a wake or
//! from wherever the attempt failed ([`run`]). And what a press of the power
//! button and a request to end the system mean while one is under way
//! ([`Presses`]). The binary passes the calls ([`Machine`]).

use core::time::Duration;

use crate::events;
use ipc::reply::{self, Fault};
use ipc::{IpcMessage, acpid_errors, acpid_labels, devmgr_errors, devmgr_labels, pwrmgr_errors};
use syscall_abi::SyscallError;

/// How long after devmgr's answer to the last [`Step::Sleep`] the kernel's
/// sleep call may still be made. devmgr takes a pwrmgr that sends no step for
/// `devmgr_labels::STEP_TIMEOUT_MS` for gone and brings the devices back
/// itself, and a machine must not go to sleep over devices at work.
pub const ENTRY_BOUND_MS: u64 = 45_000;

const _: () = assert!(ENTRY_BOUND_MS + 10_000 <= devmgr_labels::STEP_TIMEOUT_MS);

/// How long after acpid's last acknowledgement of a sleep, or after its abort,
/// a press of the power button is dropped: the press that woke the machine, or
/// one made while the devices were coming back, reaches pwrmgr within it
/// (docs/power-management.md § Wake Sources).
pub const PRESS_WINDOW: Duration = Duration::from_secs(1);

/// One step of devmgr's device phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step
{
    /// `devmgr_labels::SLEEP_STEP`, with the time to the timed wake in
    /// milliseconds, 0 for none.
    Sleep(u64),
    /// `devmgr_labels::WAKE_STEP`.
    Wake,
    /// `devmgr_labels::ABORT_STEP`.
    Abort,
}

impl Step
{
    /// The request that asks devmgr for it.
    #[must_use]
    pub fn request(self) -> IpcMessage
    {
        match self
        {
            Self::Sleep(delay_ms) => IpcMessage::builder(devmgr_labels::SLEEP_STEP)
                .word(0, delay_ms)
                .build(),
            Self::Wake => IpcMessage::new(devmgr_labels::WAKE_STEP),
            Self::Abort => IpcMessage::new(devmgr_labels::ABORT_STEP),
        }
    }
}

/// How the kernel's sleep call ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End
{
    /// The machine slept and woke.
    Woke,
    /// The machine did not sleep.
    NoSleep,
}

/// The calls a sleep is made of. Each waits no longer than a bound of its own.
pub trait Machine
{
    /// Ask devmgr for `step`; its reply, or the call's error.
    ///
    /// # Errors
    ///
    /// devmgr did not answer.
    fn step(&mut self, step: Step) -> Result<IpcMessage, i64>;
    /// acpid's `SLEEP_PREPARE` with the wake sources the drivers set; its
    /// reply, or the call's error.
    ///
    /// # Errors
    ///
    /// acpid did not answer.
    fn prepare(&mut self, sources: u64) -> Result<IpcMessage, i64>;
    /// The kernel's sleep call. Returns after the wake.
    ///
    /// # Errors
    ///
    /// The kernel's, when the machine did not sleep.
    fn enter(&mut self, operand: u64) -> Result<(), i64>;
    /// acpid's `SLEEP_LEFT`: the kernel's call is over, or not made.
    fn left(&mut self, end: End);
    /// acpid's `SLEEP_DONE`: the devices are back.
    fn done(&mut self);
    /// Whether something wants the machine awake ([`Presses::cancelled`]).
    fn cancelled(&self) -> bool;
    /// The last look before the kernel's call ([`Presses::commit`]).
    fn commit(&mut self) -> bool;
    /// A monotonic clock, which stands while the machine sleeps.
    fn now_ms(&self) -> u64;
    /// Delete a capability a reply should not have carried.
    fn delete(&mut self, cap: u64);
}

/// How a sleep ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome
{
    /// The machine slept and woke, and its devices are back.
    Woke,
    /// Nothing would have ended the sleep.
    NoWakeSource,
    /// Something wanted the machine awake before it slept.
    Interrupted,
    /// A driver, or devmgr, refused a step before the sleep.
    DevicesRefused,
    /// The platform has no sleep.
    NotSupported,
    /// acpid or the kernel failed, or the root disk's driver was lost on the
    /// way back, upon which svcmgr shuts the system down.
    Failed,
    /// The devices are down and devmgr does not bring them back: the machine is
    /// to be powered off at once.
    PowerOff,
}

impl Outcome
{
    /// The status a `SUSPEND` is answered with. After [`Self::PowerOff`] a
    /// caller reads one only when the power-off did not take effect.
    #[must_use]
    pub const fn status(self) -> u64
    {
        match self
        {
            Self::Woke => pwrmgr_errors::SUCCESS,
            Self::NoWakeSource => pwrmgr_errors::NO_WAKE_SOURCE,
            Self::Interrupted => pwrmgr_errors::INTERRUPTED,
            Self::DevicesRefused => pwrmgr_errors::DEVICES_REFUSED,
            Self::NotSupported => pwrmgr_errors::NOT_SUPPORTED,
            Self::Failed | Self::PowerOff => pwrmgr_errors::FAILED,
        }
    }
}

/// Put the machine to sleep for `delay_ms`, or until something else wakes it
/// when that is 0, and bring it back. Every step taken is undone in the reverse
/// order when a later one fails, and whatever the outcome but
/// [`Outcome::PowerOff`] nothing of the sleep is left.
pub fn run(machine: &mut impl Machine, delay_ms: u64) -> Outcome
{
    let sources = match suspend_devices(machine, delay_ms)
    {
        Ok(sources) => sources,
        Err(why) => return abort_devices(machine, why),
    };
    let enter_by = machine.now_ms().saturating_add(ENTRY_BOUND_MS);
    let entered = prepare(machine, delay_ms, sources).and_then(|operand| {
        if machine.now_ms() >= enter_by
        {
            return Err(Outcome::Failed);
        }
        if !machine.commit()
        {
            return Err(Outcome::Interrupted);
        }
        machine.enter(operand).map_err(refused_entry)
    });
    let outcome = match entered
    {
        Ok(()) =>
        {
            machine.left(End::Woke);
            wake_devices(machine)
        }
        Err(why) =>
        {
            machine.left(End::NoSleep);
            abort_devices(machine, why)
        }
    };
    if outcome != Outcome::PowerOff
    {
        machine.done();
    }
    outcome
}

/// Every [`Step::Sleep`]; the wake sources the drivers set.
fn suspend_devices(machine: &mut impl Machine, delay_ms: u64) -> Result<u64, Outcome>
{
    loop
    {
        if machine.cancelled()
        {
            return Err(Outcome::Interrupted);
        }
        match step(machine, Step::Sleep(delay_ms))
        {
            Answer::More =>
            {}
            Answer::Last(sources)
                if delay_ms != 0 && sources & devmgr_labels::WAKE_RTC_ALARM == 0 =>
            {
                return Err(Outcome::NoWakeSource);
            }
            Answer::Last(sources) => return Ok(sources),
            Answer::Over | Answer::RootLost | Answer::Lost => return Err(Outcome::DevicesRefused),
        }
    }
}

/// acpid's part before the sleep; the operand of the kernel's call.
fn prepare(machine: &mut impl Machine, delay_ms: u64, sources: u64) -> Result<u64, Outcome>
{
    let reply = machine.prepare(sources).map_err(|_| Outcome::Failed)?;
    let refusals = [
        acpid_errors::EVENT_PENDING,
        acpid_errors::ALARM_NOT_ARMED,
        acpid_errors::NO_DEVICE,
    ];
    let (armed, operand) =
        match reply::take_with::<2, 0>(&reply, &refusals, |cap| machine.delete(cap))
        {
            Ok((words, [])) => words.into(),
            Err(Fault::Refused(acpid_errors::EVENT_PENDING)) => return Err(Outcome::Interrupted),
            Err(Fault::Refused(acpid_errors::ALARM_NOT_ARMED)) =>
            {
                return Err(Outcome::NoWakeSource);
            }
            Err(Fault::Refused(acpid_errors::NO_DEVICE)) => return Err(Outcome::NotSupported),
            Err(_) => return Err(Outcome::Failed),
        };
    let wakes = acpid_labels::ARMED_POWER_BUTTON | acpid_labels::ARMED_DEVICE_EVENT;
    if delay_ms == 0 && armed & wakes == 0
    {
        return Err(Outcome::NoWakeSource);
    }
    Ok(operand)
}

/// What the kernel's refusal `e` of the sleep call means.
fn refused_entry(e: i64) -> Outcome
{
    if e == SyscallError::Interrupted as i64
    {
        Outcome::Interrupted
    }
    else if e == SyscallError::NotSupported as i64
    {
        Outcome::NotSupported
    }
    else
    {
        Outcome::Failed
    }
}

/// Every [`Step::Wake`].
fn wake_devices(machine: &mut impl Machine) -> Outcome
{
    bring_back(machine, Step::Wake, Outcome::Woke)
}

/// Every [`Step::Abort`], after an attempt that ended with `why`.
fn abort_devices(machine: &mut impl Machine, why: Outcome) -> Outcome
{
    bring_back(machine, Step::Abort, why)
}

/// Take `each` until the devices are back, which gives `outcome`. They are
/// too when devmgr has no phase of pwrmgr's open: it opened none, or took
/// pwrmgr for gone and ended the phase itself. Nothing but devmgr brings them
/// back, so a devmgr that cannot, or does not answer, leaves only the power-off.
fn bring_back(machine: &mut impl Machine, each: Step, outcome: Outcome) -> Outcome
{
    loop
    {
        match step(machine, each)
        {
            Answer::More =>
            {}
            Answer::Last(_) | Answer::Over => return outcome,
            Answer::RootLost => return Outcome::Failed,
            Answer::Lost => return Outcome::PowerOff,
        }
    }
}

/// devmgr's answer to a step.
enum Answer
{
    /// Another step follows.
    More,
    /// The last step is done; the wake sources the drivers set, after
    /// [`Step::Sleep`].
    Last(u64),
    /// The step follows none, or the phase is not pwrmgr's.
    Over,
    /// The root disk's driver is lost, and no step follows.
    RootLost,
    /// Any other refusal, a reply that is none the protocol allows, or no
    /// answer.
    Lost,
}

fn step(machine: &mut impl Machine, step: Step) -> Answer
{
    let Ok(reply) = machine.step(step)
    else
    {
        return Answer::Lost;
    };
    let refusals = [
        devmgr_errors::NOT_OWNER,
        devmgr_errors::OUT_OF_ORDER,
        devmgr_errors::ROOT_DISK_LOST,
    ];
    match reply::take_with::<2, 0>(&reply, &refusals, |cap| machine.delete(cap))
    {
        Ok(([1, _], [])) => Answer::More,
        Ok(([0, sources], [])) => Answer::Last(sources),
        Err(Fault::Refused(devmgr_errors::ROOT_DISK_LOST)) => Answer::RootLost,
        Err(Fault::Refused(_)) => Answer::Over,
        Ok(_) | Err(Fault::Malformed) => Answer::Lost,
    }
}

/// How far a sleep has come, as a press of the button sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage
{
    /// None is under way.
    None,
    /// One is, and the kernel's call is not made: something that wants the
    /// machine awake still ends it.
    Before
    {
        cancelled: bool
    },
    /// The kernel's call is made, and maybe over.
    Committed,
}

/// What a press of the power button does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Press
{
    /// Shut the machine down. An end of the system is then under way
    /// ([`Presses::end_began`]).
    ShutDown,
    /// It ended a sleep before the machine slept.
    Cancelled,
    /// Nothing: the press woke the machine, or came while the devices were
    /// coming back.
    Dropped,
}

impl Press
{
    /// How long the watch waits before it asks acpid again
    /// ([`events::watch`]): a press made before then is not judged until then,
    /// so one of a sleep is followed at once.
    #[must_use]
    pub const fn again(self) -> Duration
    {
        match self
        {
            Self::ShutDown => events::WAIT_EVENT_RETRY,
            Self::Cancelled | Self::Dropped => events::PRESS_RETRY,
        }
    }
}

/// Whether a sleep and an end of the system may begin, and what a press does,
/// by what is under way. One sleep runs at a time, and none begins while the
/// system ends. An end begins at any time, and ends a sleep whose call is not
/// made.
#[derive(Debug)]
pub struct Presses
{
    /// Whether acpid holds nothing of a sleep of an earlier pwrmgr.
    ready: bool,
    stage: Stage,
    /// Ends of the system under way: a `SHUTDOWN`, a `REBOOT` or a press, each
    /// until it has failed.
    ends: u32,
}

impl Default for Presses
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl Presses
{
    /// No sleep, and none until [`Self::set_ready`].
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            ready: false,
            stage: Stage::None,
            ends: 0,
        }
    }

    /// acpid holds nothing of an earlier sleep.
    pub fn set_ready(&mut self)
    {
        self.ready = true;
    }

    /// Begin a sleep, until [`Self::finish`]; `false` when none may begin.
    pub fn begin(&mut self) -> bool
    {
        let may = self.ready && self.stage == Stage::None && self.ends == 0;
        if may
        {
            self.stage = Stage::Before { cancelled: false };
        }
        may
    }

    /// Whether something wanted the machine awake since [`Self::begin`].
    #[must_use]
    pub fn cancelled(&self) -> bool
    {
        self.stage == Stage::Before { cancelled: true }
    }

    /// The kernel's call is made next, unless the sleep is cancelled: then
    /// `false`, and it is not.
    pub fn commit(&mut self) -> bool
    {
        let may = !self.cancelled();
        if may
        {
            self.stage = Stage::Committed;
        }
        may
    }

    /// The sleep is over, and a press shuts the machine down again.
    pub fn finish(&mut self)
    {
        self.stage = Stage::None;
    }

    /// The power button was pressed.
    pub fn press(&mut self) -> Press
    {
        match self.stage
        {
            Stage::None =>
            {
                self.end_began();
                Press::ShutDown
            }
            Stage::Before { .. } =>
            {
                self.stage = Stage::Before { cancelled: true };
                Press::Cancelled
            }
            Stage::Committed => Press::Dropped,
        }
    }

    /// An end of the system begins, whatever is under way.
    pub fn end_began(&mut self)
    {
        self.ends = self.ends.saturating_add(1);
        if let Stage::Before { cancelled } = &mut self.stage
        {
            *cancelled = true;
        }
    }

    /// An end of the system failed, and the machine runs on.
    pub fn end_failed(&mut self)
    {
        self.ends = self.ends.saturating_sub(1);
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use std::collections::VecDeque;

    /// What [`run`] asked of the machine.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Did
    {
        Sleep(u64),
        Wake,
        Abort,
        Prepare(u64),
        Enter(u64),
        Left(End),
        Done,
    }

    const ALARM: u64 = devmgr_labels::WAKE_RTC_ALARM;
    const BUTTON: u64 = acpid_labels::ARMED_POWER_BUTTON;
    const OPERAND: u64 = 0x105;

    /// A devmgr of two steps down and two back, an acpid and a kernel, each of
    /// which can be made to answer otherwise.
    struct Fake
    {
        did: Vec<Did>,
        /// What each step in turn is answered; then as a devmgr at work.
        steps: VecDeque<Result<IpcMessage, i64>>,
        /// Steps left in the direction taken last.
        left: usize,
        way: Option<Step>,
        /// The sources the last step down states.
        sources: u64,
        prepared: Result<IpcMessage, i64>,
        entered: Result<(), i64>,
        presses: Presses,
        /// The button is pressed as this is done.
        press_at: Option<Did>,
        prepare_ms: u64,
        now: u64,
        deleted: Vec<u64>,
    }

    fn answer(label: u64, words: &[u64]) -> IpcMessage
    {
        IpcMessage::builder(label).words(0, words).build()
    }

    fn armed(sources: u64) -> IpcMessage
    {
        answer(acpid_errors::SUCCESS, &[sources, OPERAND])
    }

    fn refusal(label: u64) -> IpcMessage
    {
        answer(label, &[])
    }

    impl Fake
    {
        fn new() -> Self
        {
            let mut presses = Presses::new();
            presses.set_ready();
            assert!(presses.begin());
            Self {
                did: Vec::new(),
                steps: VecDeque::new(),
                left: 0,
                way: None,
                sources: ALARM,
                prepared: Ok(armed(BUTTON)),
                entered: Ok(()),
                presses,
                press_at: None,
                prepare_ms: 0,
                now: 1000,
                deleted: Vec::new(),
            }
        }

        /// The first steps are answered so.
        fn steps(mut self, steps: impl IntoIterator<Item = Result<IpcMessage, i64>>) -> Self
        {
            self.steps.extend(steps);
            self
        }

        fn note(&mut self, did: Did)
        {
            self.did.push(did);
            if self.press_at == Some(did)
            {
                self.press_at = None;
                self.presses.press();
            }
        }

        fn run(&mut self, delay_ms: u64) -> Outcome
        {
            run(self, delay_ms)
        }
    }

    impl Machine for Fake
    {
        fn step(&mut self, step: Step) -> Result<IpcMessage, i64>
        {
            self.note(match step
            {
                Step::Sleep(delay_ms) => Did::Sleep(delay_ms),
                Step::Wake => Did::Wake,
                Step::Abort => Did::Abort,
            });
            if let Some(answer) = self.steps.pop_front()
            {
                return answer;
            }
            if self.way != Some(step)
            {
                (self.way, self.left) = (Some(step), 2);
            }
            self.left -= 1;
            Ok(
                if self.left > 0
                {
                    answer(devmgr_errors::SUCCESS, &[1, 0])
                }
                else
                {
                    let sources = if matches!(step, Step::Sleep(_))
                    {
                        self.sources
                    }
                    else
                    {
                        0
                    };
                    answer(devmgr_errors::SUCCESS, &[0, sources])
                },
            )
        }

        fn prepare(&mut self, sources: u64) -> Result<IpcMessage, i64>
        {
            self.note(Did::Prepare(sources));
            self.now += self.prepare_ms;
            self.prepared
        }

        fn enter(&mut self, operand: u64) -> Result<(), i64>
        {
            self.note(Did::Enter(operand));
            self.entered
        }

        fn left(&mut self, end: End)
        {
            self.note(Did::Left(end));
        }

        fn done(&mut self)
        {
            self.note(Did::Done);
        }

        fn cancelled(&self) -> bool
        {
            self.presses.cancelled()
        }

        fn commit(&mut self) -> bool
        {
            self.presses.commit()
        }

        fn now_ms(&self) -> u64
        {
            self.now
        }

        fn delete(&mut self, cap: u64)
        {
            self.deleted.push(cap);
        }
    }

    const DOWN: [Did; 2] = [Did::Sleep(5), Did::Sleep(5)];
    const BACK: [Did; 2] = [Did::Abort, Did::Abort];

    // Defect caught: a device brought back before the hardware is in ACPI mode,
    // or acpid told to acknowledge its lines before the last device is back.
    #[test]
    fn a_sleep_runs_in_order_and_ends_with_acpids_acknowledgement()
    {
        let mut fake = Fake::new();
        assert_eq!(fake.run(5), Outcome::Woke);
        assert_eq!(
            fake.did,
            [
                Did::Sleep(5),
                Did::Sleep(5),
                Did::Prepare(ALARM),
                Did::Enter(OPERAND),
                Did::Left(End::Woke),
                Did::Wake,
                Did::Wake,
                Did::Done
            ]
        );
    }

    // Defect caught: a machine put to sleep that nothing armed wakes, or a
    // refusal that leaves the devices down.
    #[test]
    fn a_sleep_nothing_would_end_is_refused_and_undone()
    {
        // A delay whose alarm no driver set, whatever else could wake it.
        let mut fake = Fake::new();
        fake.sources = 0;
        assert_eq!(fake.run(5), Outcome::NoWakeSource);
        assert_eq!(fake.did, [DOWN, BACK].concat());

        // No delay, and neither a button nor a device event.
        let mut fake = Fake::new();
        (fake.sources, fake.prepared) = (0, Ok(armed(0)));
        assert_eq!(fake.run(0), Outcome::NoWakeSource);
        assert_eq!(
            fake.did[2..],
            [
                Did::Prepare(0),
                Did::Left(End::NoSleep),
                Did::Abort,
                Did::Abort,
                Did::Done
            ]
        );

        // Each source alone is enough for the request it serves.
        for (delay_ms, sources, armed_by) in [
            (5, ALARM, 0),
            (0, 0, BUTTON),
            (0, 0, acpid_labels::ARMED_DEVICE_EVENT),
        ]
        {
            let mut fake = Fake::new();
            (fake.sources, fake.prepared) = (sources, Ok(armed(armed_by)));
            assert_eq!(fake.run(delay_ms), Outcome::Woke);
        }
    }

    // Defect caught: a refusal before the sleep not followed by the abort, or
    // one that reads as another.
    #[test]
    fn a_refusal_before_the_sleep_brings_the_devices_back()
    {
        for refused in [
            Ok(refusal(devmgr_errors::REFUSED)),
            Ok(refusal(devmgr_errors::DRIVER_REFUSED)),
            Ok(refusal(devmgr_errors::DRIVER_MISSED)),
            Ok(refusal(devmgr_errors::STILL_MASTER)),
            Ok(refusal(devmgr_errors::NOT_OWNER)),
            Err(-6),
        ]
        {
            let mut fake = Fake::new().steps([refused]);
            assert_eq!(fake.run(5), Outcome::DevicesRefused);
            assert_eq!(fake.did, [Did::Sleep(5), Did::Abort, Did::Abort]);
        }
        let interrupted = SyscallError::Interrupted as i64;
        let unsupported = SyscallError::NotSupported as i64;
        for (prepared, entered, outcome) in [
            (
                Ok(refusal(acpid_errors::ALARM_NOT_ARMED)),
                None,
                Outcome::NoWakeSource,
            ),
            (
                Ok(refusal(acpid_errors::EVENT_PENDING)),
                None,
                Outcome::Interrupted,
            ),
            (
                Ok(refusal(acpid_errors::NO_DEVICE)),
                None,
                Outcome::NotSupported,
            ),
            (Ok(refusal(9)), None, Outcome::Failed),
            (Err(-6), None, Outcome::Failed),
            (Ok(armed(BUTTON)), Some(interrupted), Outcome::Interrupted),
            (Ok(armed(BUTTON)), Some(unsupported), Outcome::NotSupported),
            (Ok(armed(BUTTON)), Some(-4), Outcome::Failed),
        ]
        {
            let mut fake = Fake::new();
            fake.prepared = prepared;
            fake.entered = entered.map_or(Ok(()), Err);
            assert_eq!(fake.run(5), outcome);
            let mut did = DOWN.to_vec();
            did.push(Did::Prepare(ALARM));
            did.extend(entered.map(|_| Did::Enter(OPERAND)));
            did.push(Did::Left(End::NoSleep));
            did.extend(BACK);
            did.push(Did::Done);
            assert_eq!(fake.did, did);
        }
    }

    // Defect caught: a machine put to sleep over devices devmgr has brought
    // back by itself, since acpid took too long.
    #[test]
    fn the_kernels_call_is_not_made_once_devmgr_may_end_the_phase()
    {
        for (prepare_ms, outcome) in [
            (ENTRY_BOUND_MS - 1, Outcome::Woke),
            (ENTRY_BOUND_MS, Outcome::Failed),
        ]
        {
            let mut fake = Fake::new();
            fake.prepare_ms = prepare_ms;
            assert_eq!(fake.run(5), outcome);
            let entered = fake.did.contains(&Did::Enter(OPERAND));
            assert_eq!(entered, outcome == Outcome::Woke);
        }
    }

    // Defect caught: a machine that woke without its devices left running, or
    // powered off when devmgr had brought them back itself.
    #[test]
    fn a_wake_devmgr_does_not_finish_powers_the_machine_off()
    {
        let sleep = |last| {
            [
                Ok(answer(devmgr_errors::SUCCESS, &[1, 0])),
                Ok(answer(devmgr_errors::SUCCESS, &[0, ALARM])),
                Ok(answer(devmgr_errors::SUCCESS, &[1, 0])),
                last,
            ]
        };
        for (last, outcome) in [
            (
                Ok(refusal(devmgr_errors::NO_INTERRUPT_ROUTE)),
                Outcome::PowerOff,
            ),
            (Err(SyscallError::WouldBlock as i64), Outcome::PowerOff),
            (Ok(answer(devmgr_errors::SUCCESS, &[])), Outcome::PowerOff),
            (
                Ok(answer(devmgr_errors::SUCCESS, &[2, 0])),
                Outcome::PowerOff,
            ),
            (Ok(refusal(devmgr_errors::ROOT_DISK_LOST)), Outcome::Failed),
            (Ok(refusal(devmgr_errors::OUT_OF_ORDER)), Outcome::Woke),
        ]
        {
            let mut fake = Fake::new().steps(sleep(last));
            assert_eq!(fake.run(5), outcome);
            // acpid handles its lines again only on a machine that goes on.
            let end: &[Did] = if outcome == Outcome::PowerOff
            {
                &[Did::Left(End::Woke), Did::Wake, Did::Wake]
            }
            else
            {
                &[Did::Left(End::Woke), Did::Wake, Did::Wake, Did::Done]
            };
            assert_eq!(fake.did[4..], *end);
        }
    }

    // Defect caught: an abort devmgr does not answer taken for one that is done.
    #[test]
    fn an_abort_devmgr_does_not_finish_powers_the_machine_off()
    {
        for (abort, outcome) in [
            (Err(-6), Outcome::PowerOff),
            (
                Ok(refusal(devmgr_errors::NO_INTERRUPT_ROUTE)),
                Outcome::PowerOff,
            ),
            (Ok(refusal(devmgr_errors::ROOT_DISK_LOST)), Outcome::Failed),
            // No phase was open, or devmgr ended it.
            (
                Ok(refusal(devmgr_errors::OUT_OF_ORDER)),
                Outcome::DevicesRefused,
            ),
            (
                Ok(refusal(devmgr_errors::NOT_OWNER)),
                Outcome::DevicesRefused,
            ),
        ]
        {
            let mut fake = Fake::new().steps([Ok(refusal(devmgr_errors::DRIVER_REFUSED)), abort]);
            assert_eq!(fake.run(5), outcome);
            assert_eq!(fake.did, [Did::Sleep(5), Did::Abort]);
        }
    }

    // Defect caught: a capability on a reply of devmgr's or acpid's left in
    // pwrmgr's CSpace.
    #[test]
    fn a_capability_on_a_reply_is_deleted()
    {
        let with_cap = |words| Ok(IpcMessage::builder(0).words(0, words).cap(7).build());
        let mut fake = Fake::new().steps([with_cap(&[1, 0])]);
        assert_eq!(fake.run(5), Outcome::DevicesRefused);
        assert_eq!(fake.deleted, [7]);
        let mut fake = Fake::new();
        fake.prepared = with_cap(&[BUTTON, OPERAND]);
        assert_eq!(fake.run(5), Outcome::Failed);
        assert_eq!(fake.deleted, [7]);
    }

    // Defect caught: a press during the device phase that lets the machine
    // sleep, or one after the kernel's call that undoes a wake.
    #[test]
    fn a_press_before_the_kernels_call_aborts_the_sleep()
    {
        for (at, did) in [
            (Did::Sleep(5), &[Did::Abort, Did::Abort][..]),
            (
                Did::Prepare(ALARM),
                &[Did::Left(End::NoSleep), Did::Abort, Did::Abort, Did::Done],
            ),
        ]
        {
            let mut fake = Fake::new();
            fake.press_at = Some(at);
            assert_eq!(fake.run(5), Outcome::Interrupted);
            let from = fake.did.iter().position(|&did| did == at).unwrap() + 1;
            assert_eq!(fake.did[from..], *did);
        }
        for at in [
            Did::Enter(OPERAND),
            Did::Left(End::Woke),
            Did::Wake,
            Did::Done,
        ]
        {
            let mut fake = Fake::new();
            fake.press_at = Some(at);
            assert_eq!(fake.run(5), Outcome::Woke, "{at:?}");
        }
    }

    // Defect caught: the press that woke the machine, or an event another
    // source's wake makes acpid report as a press, shutting it down.
    #[test]
    fn a_press_shuts_the_machine_down_only_outside_a_sleep()
    {
        let mut presses = Presses::new();
        presses.set_ready();
        assert!(presses.begin());
        assert!(presses.commit());
        assert_eq!(presses.press(), Press::Dropped);
        presses.finish();
        assert_eq!(presses.press(), Press::ShutDown);

        let mut presses = Presses::new();
        presses.set_ready();
        assert!(presses.begin());
        assert_eq!(presses.press(), Press::Cancelled);
        assert!(presses.cancelled() && !presses.commit());
        assert_eq!(presses.press(), Press::Cancelled);
        presses.finish();
        assert!(!presses.cancelled());
        // The cancel does not outlive its sleep.
        assert!(presses.begin() && presses.commit());
    }

    // Defect caught: two sleeps at once, a sleep before acpid let go of an
    // earlier pwrmgr's, or a system put to sleep while it shuts down.
    #[test]
    fn a_sleep_begins_alone_and_not_while_the_system_ends()
    {
        let mut presses = Presses::new();
        assert!(!presses.begin());
        presses.set_ready();
        presses.end_began();
        assert!(!presses.begin());
        presses.end_began();
        presses.end_failed();
        assert!(!presses.begin());
        presses.end_failed();
        assert!(presses.begin());
        assert!(!presses.begin());
        // An end cancels the sleep, and goes on beside one already committed.
        presses.end_began();
        assert!(presses.cancelled());
        presses.end_failed();
        presses.finish();
        assert!(presses.begin() && presses.commit());
        presses.end_began();
        assert!(!presses.cancelled());
        presses.finish();
        assert!(!presses.begin());
    }
}
