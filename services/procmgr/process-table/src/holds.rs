// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/holds.rs

//! The holds of a process's address space: how a stop, a capture and a dump
//! share the kernel's one hold of the space (docs/process-lifecycle.md § Stop,
//! Capture and Dump Holds). [`SpaceHolds`] is the state procmgr keeps in each
//! process's entry, read and changed under the table lock; procmgr's
//! transition (`job_control::transition` in procmgr) plans an event from it,
//! makes the kernel call the plan names with no lock held, and commits the
//! kernel's answer.

use crate::NamedThread;
use syscall_abi::THREAD_STATE_EXITED;

/// What a stop that stands was caused by, which its observers are told.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum StopCause
{
    /// A `STOP` on a handle (`procmgr_labels::OBSERVE_CAUSE_REQUESTED`).
    Requested,
    /// The process's own `STOP_SELF` (`procmgr_labels::OBSERVE_CAUSE_SELF`).
    OwnRequest,
    /// An `INTERRUPT` whose upcall the process could not take, with the stop
    /// default, and its code (`procmgr_labels::OBSERVE_CAUSE_INTERRUPTED`).
    Interrupted(u32),
}

impl StopCause
{
    /// The cause an observer's stop event carries.
    #[must_use]
    pub const fn observed(self) -> u8
    {
        match self
        {
            Self::Requested => ipc::procmgr_labels::OBSERVE_CAUSE_REQUESTED,
            Self::OwnRequest => ipc::procmgr_labels::OBSERVE_CAUSE_SELF,
            Self::Interrupted(_) => ipc::procmgr_labels::OBSERVE_CAUSE_INTERRUPTED,
        }
    }

    /// The code an observer's stop event carries: an interrupt's code, else
    /// 0.
    #[must_use]
    pub const fn code(self) -> u32
    {
        match self
        {
            Self::Requested | Self::OwnRequest => 0,
            Self::Interrupted(code) => code,
        }
    }
}

/// The dump that holds a process's space (`procmgr_labels::HOLD_FAULTED`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Dump
{
    /// The dumper's thread, a cap in procmgr's `CSpace` the request carried:
    /// the dump ends once that thread is destroyed and `faulted`'s fault
    /// stands.
    pub watch: u64,
    /// The process's thread whose fault the dump is of.
    pub faulted: NamedThread,
}

/// An event of a process's holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HoldEvent
{
    /// A capture (`SNAPSHOT` or `CHECKPOINT`) begins.
    CaptureBegins,
    /// The capture that began ends.
    CaptureEnds,
    /// A dump (`HOLD_FAULTED`) begins.
    DumpBegins(Dump),
    /// The dump named ends with its process still living.
    DumpEnds(Dump),
    /// A stop, with its cause.
    Stop(StopCause),
    /// A `CONTINUE`.
    Continue,
    /// The process ends: a destroy marked it, or it exited, faulted or asked
    /// for its end. The hold it takes, or takes over from the others, is never
    /// released, so no thread of the process runs again.
    Ends,
}

/// The kernel call a planned event makes on the process's space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KernelCall
{
    /// `SYS_ASPACE_HOLD`.
    Hold,
    /// `SYS_ASPACE_RELEASE`.
    Release,
}

/// The kernel's answer to a [`KernelCall`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KernelAnswer
{
    /// The call was made.
    Made,
    /// `InvalidState` (or `Interrupted`): a hold of a space a hold procmgr
    /// did not take holds, or a release of a space no hold holds.
    Refused,
    /// Any other error: the space ended, its cap revoked.
    Ended,
    /// procmgr could not make the call: its `CSpace` refused the copy of the
    /// space's cap the call names.
    NotMade,
}

/// The observer event an event that took effect posts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Posted
{
    /// The process stopped, by the cause.
    Stopped(StopCause),
    /// The process continued.
    Continued,
}

/// How an event ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome
{
    /// It took effect, posting the event, if any, to the observers that asked
    /// for stops and continues.
    Made(Option<Posted>),
    /// A capture against a capture, a dump against a dump, or a hold procmgr
    /// did not take, holds the space (`SPACE_HELD`); nothing changed.
    SpaceHeld,
    /// The process ended (`INVALID_BADGE`); nothing changed.
    Ended,
    /// procmgr could not make the kernel call (`OUT_OF_MEMORY`); nothing
    /// changed.
    NotMade,
}

impl Outcome
{
    /// The reply code of a request whose event ended so.
    #[must_use]
    pub const fn code(self) -> u64
    {
        match self
        {
            Self::Made(_) => ipc::procmgr_errors::SUCCESS,
            Self::SpaceHeld => ipc::procmgr_errors::SPACE_HELD,
            Self::Ended => ipc::procmgr_errors::INVALID_BADGE,
            Self::NotMade => ipc::procmgr_errors::OUT_OF_MEMORY,
        }
    }
}

/// What [`SpaceHolds::plan`] found for an event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plan
{
    /// Another event of the process is between its plan and its commit:
    /// wait for that commit and plan again.
    Wait,
    /// The event needs no kernel call and has been committed.
    Done(Outcome),
    /// The event needs the kernel call; it is in flight until
    /// [`SpaceHolds::commit`].
    Call(KernelCall),
}

/// The holds of one process's space (docs/process-lifecycle.md § Stop, Capture
/// and Dump Holds): the stop that stands, whether a capture stands, the dump
/// that stands, whether procmgr's kernel hold stands, and whether an event is
/// in flight. While none is in flight and the process has not ended, `held` is
/// true exactly when a stop, a capture or a dump stands.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is one independent fact of the hold, and every pair of them is reachable"
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpaceHolds
{
    stop: Option<StopCause>,
    capture: bool,
    dump: Option<Dump>,
    held: bool,
    in_flight: bool,
    /// Set by [`HoldEvent::Ends`], for good.
    over: bool,
}

impl SpaceHolds
{
    /// The cause of the stop that stands, `None` when the process is not
    /// stopped.
    #[must_use]
    pub const fn stopped(&self) -> Option<StopCause>
    {
        self.stop
    }

    /// Whether a capture stands.
    #[must_use]
    pub const fn capturing(&self) -> bool
    {
        self.capture
    }

    /// The dump that stands, or that one in flight begins: no debugger is
    /// attached from the plan of a dump on
    /// (`crate::ProcessEntry::takes_debugger`).
    #[must_use]
    pub const fn dump(&self) -> Option<Dump>
    {
        self.dump
    }

    /// Whether procmgr's kernel hold of the space stands.
    #[must_use]
    pub const fn held(&self) -> bool
    {
        self.held
    }

    /// Whether an event is between its plan and its commit.
    #[must_use]
    pub const fn in_flight(&self) -> bool
    {
        self.in_flight
    }

    /// Whether the process is stopped for good ([`HoldEvent::Ends`]): no
    /// thread of it runs, and none will.
    #[must_use]
    pub const fn over(&self) -> bool
    {
        self.over
    }

    /// Plan `event`: [`Plan::Wait`] while another is in flight; else commit
    /// an event that needs no kernel call and return its outcome, or mark the
    /// event in flight and return the kernel call it needs, whose answer
    /// [`SpaceHolds::commit`] takes. Once the process is stopped for good,
    /// every other event finds it ended and makes no call, so none releases
    /// its hold.
    pub fn plan(&mut self, event: HoldEvent) -> Plan
    {
        if self.in_flight
        {
            return Plan::Wait;
        }
        if self.over
        {
            return Plan::Done(match event
            {
                HoldEvent::Ends => Outcome::Made(None),
                HoldEvent::CaptureBegins
                | HoldEvent::CaptureEnds
                | HoldEvent::DumpBegins(_)
                | HoldEvent::DumpEnds(_)
                | HoldEvent::Stop(_)
                | HoldEvent::Continue => Outcome::Ended,
            });
        }
        let call = match event
        {
            HoldEvent::Ends if self.held =>
            {
                self.over = true;
                return Plan::Done(Outcome::Made(None));
            }
            HoldEvent::CaptureBegins if self.capture => return Plan::Done(Outcome::SpaceHeld),
            HoldEvent::CaptureBegins if self.held =>
            {
                self.capture = true;
                return Plan::Done(Outcome::Made(None));
            }
            HoldEvent::CaptureEnds if !self.capture => return Plan::Done(Outcome::Made(None)),
            HoldEvent::CaptureEnds if self.stop.is_some() || self.dump.is_some() =>
            {
                self.capture = false;
                return Plan::Done(Outcome::Made(None));
            }
            HoldEvent::DumpBegins(_) if self.dump.is_some() =>
            {
                return Plan::Done(Outcome::SpaceHeld);
            }
            HoldEvent::DumpBegins(dump) if self.held =>
            {
                self.dump = Some(dump);
                return Plan::Done(Outcome::Made(None));
            }
            HoldEvent::DumpEnds(dump) if self.dump != Some(dump) =>
            {
                return Plan::Done(Outcome::Made(None));
            }
            HoldEvent::DumpEnds(_) if self.stop.is_some() || self.capture =>
            {
                self.dump = None;
                return Plan::Done(Outcome::Made(None));
            }
            HoldEvent::Stop(_) if self.stop.is_some() => return Plan::Done(Outcome::Made(None)),
            HoldEvent::Stop(cause) if self.held =>
            {
                self.stop = Some(cause);
                return Plan::Done(Outcome::Made(Some(Posted::Stopped(cause))));
            }
            HoldEvent::Continue if self.stop.is_none() => return Plan::Done(Outcome::Made(None)),
            HoldEvent::Continue if self.capture || self.dump.is_some() =>
            {
                self.stop = None;
                return Plan::Done(Outcome::Made(Some(Posted::Continued)));
            }
            HoldEvent::CaptureBegins
            | HoldEvent::DumpBegins(_)
            | HoldEvent::Stop(_)
            | HoldEvent::Ends => KernelCall::Hold,
            HoldEvent::CaptureEnds | HoldEvent::DumpEnds(_) | HoldEvent::Continue =>
            {
                KernelCall::Release
            }
        };
        if let HoldEvent::DumpBegins(dump) = event
        {
            self.dump = Some(dump);
        }
        self.in_flight = true;
        Plan::Call(call)
    }

    /// Commit `event`, planned as the kernel call `call`, on the kernel's
    /// `answer`, and end its flight. A hold that was made takes effect; one
    /// refused, or that met an ended space, changes nothing. A release that
    /// was made, was refused (no hold holds the space) or met an ended space
    /// takes effect. A call procmgr could not make changes nothing. The end of
    /// the process takes effect on every answer: a refused hold met a hold
    /// that stands, and a space whose cap is gone runs no thread.
    pub fn commit(&mut self, event: HoldEvent, call: KernelCall, answer: KernelAnswer) -> Outcome
    {
        self.in_flight = false;
        if event == HoldEvent::Ends
        {
            self.over = true;
            self.held = answer == KernelAnswer::Made;
            return Outcome::Made(None);
        }
        if let HoldEvent::DumpBegins(_) = event
        {
            // Planned ahead of the call; a call that made no hold makes none.
            self.dump = None;
        }
        match (call, answer)
        {
            (KernelCall::Hold, KernelAnswer::Refused) => return Outcome::SpaceHeld,
            (KernelCall::Hold, KernelAnswer::Ended) => return Outcome::Ended,
            (_, KernelAnswer::NotMade) => return Outcome::NotMade,
            (KernelCall::Hold, KernelAnswer::Made) => self.held = true,
            (KernelCall::Release, _) => self.held = false,
        }
        match event
        {
            HoldEvent::CaptureBegins =>
            {
                self.capture = true;
                Outcome::Made(None)
            }
            HoldEvent::CaptureEnds =>
            {
                self.capture = false;
                Outcome::Made(None)
            }
            HoldEvent::DumpBegins(dump) =>
            {
                self.dump = Some(dump);
                Outcome::Made(None)
            }
            HoldEvent::DumpEnds(_) =>
            {
                self.dump = None;
                Outcome::Made(None)
            }
            HoldEvent::Stop(cause) =>
            {
                self.stop = Some(cause);
                Outcome::Made(Some(Posted::Stopped(cause)))
            }
            HoldEvent::Continue =>
            {
                self.stop = None;
                Outcome::Made(Some(Posted::Continued))
            }
            // Committed above.
            HoldEvent::Ends => Outcome::Made(None),
        }
    }
}

/// What the thread a dump is of reads as ([`dump_is_over`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dumped
{
    /// Held at a fault, which stands.
    AtFault,
    /// Held at none: its `CAP_INFO_THREAD_STATE` answer, `None` when it is
    /// destroyed or no longer registered.
    Loose(Option<u64>),
}

/// Whether a dump ends with its process still living, so procmgr releases its
/// hold ([`HoldEvent::DumpEnds`]). `watch` is the `CAP_INFO_THREAD_STATE`
/// answer of the dumper's thread, `None` once it is destroyed, `dumped` what
/// the dumped thread reads as, and `end` the held space's
/// `CAP_INFO_ASPACE_END` answer, asked after `dumped`, `None` when the space
/// is gone.
///
/// Two dumps end so. In one the dumper is gone while the fault stands: another
/// handler holds it, and the process lives on by that handler's answer. In
/// the other the thread is gone while the space lives: a registered thread can
/// run in another process's space
/// (`services/procmgr/docs/ipc-interface.md` § Label 22), and its declined
/// fault ends that process, not the one the dump holds.
///
/// A thread of the held space whose fault was declined runs to its end under
/// the hold, and its end is the process's: the hold then stays until the
/// teardown, so no other thread of the process runs again. The kernel records
/// that end before the thread's exit, so a thread read as gone of it finds it
/// in `end`, and one that is not gone yet ends no dump.
#[must_use]
pub fn dump_is_over(watch: Option<u64>, dumped: Dumped, end: Option<u64>) -> bool
{
    match dumped
    {
        Dumped::AtFault => watch.is_none(),
        Dumped::Loose(state) =>
        {
            state.is_none_or(|packed| (packed >> 32) as u32 == THREAD_STATE_EXITED)
                && end == Some(0)
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::{
        Dump, Dumped, HoldEvent, KernelAnswer, KernelCall, Outcome, Plan, Posted, SpaceHolds,
        StopCause, THREAD_STATE_EXITED, dump_is_over,
    };
    use crate::NamedThread;
    use std::collections::{BTreeSet, VecDeque};

    /// The kernel's hold of one space, as `SYS_ASPACE_HOLD` and
    /// `SYS_ASPACE_RELEASE` keep it: one hold, no holder, a second hold and a
    /// release of no hold refused, every call on an ended space refused.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct Kernel
    {
        held: bool,
        ended: bool,
    }

    impl Kernel
    {
        fn call(&mut self, call: KernelCall) -> KernelAnswer
        {
            if self.ended
            {
                return KernelAnswer::Ended;
            }
            match (call, self.held)
            {
                (KernelCall::Hold, false) =>
                {
                    self.held = true;
                    KernelAnswer::Made
                }
                (KernelCall::Release, true) =>
                {
                    self.held = false;
                    KernelAnswer::Made
                }
                _ => KernelAnswer::Refused,
            }
        }
    }

    /// Whether the space lives on across an event's kernel call, or ends
    /// between the call and its commit.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Across
    {
        Lives,
        Ends,
    }

    /// One step of the model: an event procmgr serves, with the space living
    /// or ending across its kernel call, a hold or a release by a holder
    /// procmgr is not, or the end of the space.
    #[derive(Clone, Copy, Debug)]
    enum Step
    {
        Event(HoldEvent, Across),
        ForeignHold,
        ForeignRelease,
        End,
    }

    /// Two dumps of one process, by two dumpers.
    const DUMPS: [Dump; 2] = [
        Dump {
            watch: 11,
            faulted: NamedThread::Main,
        },
        Dump {
            watch: 12,
            faulted: NamedThread::Main,
        },
    ];

    const EVENTS: [HoldEvent; 11] = [
        HoldEvent::CaptureBegins,
        HoldEvent::CaptureEnds,
        HoldEvent::DumpBegins(DUMPS[0]),
        HoldEvent::DumpBegins(DUMPS[1]),
        HoldEvent::DumpEnds(DUMPS[0]),
        HoldEvent::DumpEnds(DUMPS[1]),
        HoldEvent::Stop(StopCause::Requested),
        HoldEvent::Stop(StopCause::OwnRequest),
        HoldEvent::Stop(StopCause::Interrupted(7)),
        HoldEvent::Continue,
        HoldEvent::Ends,
    ];

    /// The model's state: procmgr's, the kernel's, whether a capture began
    /// that has not ended (a capture ends only after it began), and whether a
    /// holder procmgr is not has acted.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct State
    {
        holds: Key,
        kernel: Kernel,
        capturing: bool,
        foreign: bool,
    }

    /// procmgr's state with no event in flight: the stop, the capture, the
    /// dump, the kernel's hold, and whether it is stopped for good.
    type Key = (Option<StopCause>, bool, Option<Dump>, bool, bool);

    fn key(h: SpaceHolds) -> Key
    {
        (h.stopped(), h.capturing(), h.dump(), h.held(), h.over())
    }

    fn holds_of(key: Key) -> SpaceHolds
    {
        SpaceHolds {
            stop: key.0,
            capture: key.1,
            dump: key.2,
            held: key.3,
            in_flight: false,
            over: key.4,
        }
    }

    /// One event served: the state before it and the step, procmgr's holds
    /// before and after, its outcome and the kernel call it made.
    struct Served
    {
        before: State,
        step: Step,
        was: SpaceHolds,
        holds: SpaceHolds,
        outcome: Outcome,
        call: Option<(KernelCall, KernelAnswer)>,
    }

    /// Serve `event` on `holds` against `kernel`, the space living or ending
    /// across its kernel call; return the outcome and the call made, if any.
    fn serve(
        holds: &mut SpaceHolds,
        kernel: &mut Kernel,
        event: HoldEvent,
        across: Across,
    ) -> (Outcome, Option<(KernelCall, KernelAnswer)>)
    {
        match holds.plan(event)
        {
            Plan::Wait => panic!("no event is in flight between steps"),
            Plan::Done(outcome) => (outcome, None),
            Plan::Call(call) =>
            {
                assert!(holds.in_flight());
                assert_eq!(holds.plan(event), Plan::Wait);
                let answer = kernel.call(call);
                if across == Across::Ends
                {
                    kernel.ended = true;
                }
                (holds.commit(event, call, answer), Some((call, answer)))
            }
        }
    }

    /// Check that `s`, the end of one of the space's holders, made no kernel
    /// call and left the space held when one of the `others` holds it, and
    /// released it when none does.
    fn others_keep_the_hold(s: &Served, others: [bool; 2])
    {
        let others = others.contains(&true);
        if others
        {
            assert_eq!(s.call, None);
        }
        assert_eq!(s.holds.held(), others);
    }

    /// Check a served event that ends the process, or that comes after: a
    /// process stopped for good stays so. Every other event finds it ended,
    /// changes nothing and makes no kernel call, a release among them, and its
    /// space is held unless a foreign holder or its end refused procmgr's hold.
    fn check_over(s: &Served, event: HoldEvent)
    {
        let (before, step, was, holds) = (s.before, s.step, s.was, s.holds);
        assert!(holds.over());
        if was.over()
        {
            assert_eq!((s.call, holds), (None, was), "{before:?} {step:?}");
        }
        else
        {
            assert!(
                holds.held() || before.foreign || before.kernel.ended,
                "{before:?} {step:?}"
            );
        }
        let outcome = if event == HoldEvent::Ends
        {
            Outcome::Made(None)
        }
        else
        {
            Outcome::Ended
        };
        assert_eq!(s.outcome, outcome, "{before:?} {step:?}");
    }

    /// Check the invariants of docs/process-lifecycle.md § Stop, Capture and
    /// Dump Holds on one served event.
    fn check(s: &Served, event: HoldEvent)
    {
        let (before, step, was, holds) = (s.before, s.step, s.was, s.holds);
        assert!(!holds.in_flight());
        if was.over() || event == HoldEvent::Ends
        {
            check_over(s, event);
            return;
        }
        // I1: `held` is true exactly when a stop, a capture or a dump stands.
        assert_eq!(
            holds.held(),
            holds.stopped().is_some() || holds.capturing() || holds.dump().is_some(),
            "{before:?} {step:?}"
        );
        // I2: procmgr's own calls are refused only after a foreign holder
        // acted.
        if let Some((_, KernelAnswer::Refused)) = s.call
        {
            assert!(before.foreign, "{before:?} {step:?}");
        }
        // A refused or ended event changes nothing.
        if !matches!(s.outcome, Outcome::Made(_))
        {
            assert_eq!(holds, was, "{before:?} {step:?}");
        }
        match event
        {
            // I3: a capture is refused SPACE_HELD only by a capture, or a hold
            // procmgr did not take; a capture of a stopped process rides its
            // hold.
            HoldEvent::CaptureBegins =>
            {
                if s.outcome == Outcome::SpaceHeld
                {
                    assert!(was.capturing() || before.foreign, "{before:?} {step:?}");
                }
                if was.held()
                {
                    assert_eq!(s.call, None);
                }
            }
            // A dump is refused SPACE_HELD only by a dump, or a hold procmgr did
            // not take, and the dump that stands stays.
            HoldEvent::DumpBegins(dump) =>
            {
                match s.outcome
                {
                    Outcome::SpaceHeld => assert!(was.dump().is_some() || before.foreign),
                    Outcome::Made(_) => assert_eq!(holds.dump(), Some(dump)),
                    Outcome::Ended | Outcome::NotMade =>
                    {}
                }
                if was.held()
                {
                    assert_eq!(s.call, None);
                }
            }
            // The end of a dump that no longer stands ends none that does.
            HoldEvent::DumpEnds(dump) if was.dump() != Some(dump) =>
            {
                assert_eq!(s.call, None);
                assert_eq!(holds, was);
            }
            // I4: none of a capture's end, a dump's end and a continue ends
            // another's hold.
            HoldEvent::DumpEnds(_) =>
            {
                assert_eq!(holds.dump(), None);
                others_keep_the_hold(s, [was.stopped().is_some(), was.capturing()]);
            }
            HoldEvent::CaptureEnds =>
            {
                others_keep_the_hold(s, [was.stopped().is_some(), was.dump().is_some()]);
            }
            HoldEvent::Continue =>
            {
                if was.stopped().is_some()
                {
                    others_keep_the_hold(s, [was.capturing(), was.dump().is_some()]);
                }
                let posted = was.stopped().is_some() && matches!(s.outcome, Outcome::Made(_));
                assert_eq!(
                    s.outcome == Outcome::Made(Some(Posted::Continued)),
                    posted,
                    "{before:?} {step:?}"
                );
            }
            // I5: a stop during a capture or a dump takes no hold of its own
            // and is posted at once; a stop of a stopped process changes
            // nothing, posts nothing, and the first cause stays.
            HoldEvent::Stop(cause) =>
            {
                if was.held()
                {
                    assert_eq!(s.call, None);
                }
                if was.stopped().is_some()
                {
                    assert_eq!(s.outcome, Outcome::Made(None));
                    assert_eq!(holds.stopped(), was.stopped());
                }
                else if matches!(s.outcome, Outcome::Made(_))
                {
                    assert_eq!(s.outcome, Outcome::Made(Some(Posted::Stopped(cause))));
                }
            }
            // Checked above.
            HoldEvent::Ends =>
            {}
        }
    }

    /// Take one step from `before`, checking it, and return the state after
    /// it; `None` for the end of a capture that did not begin, which no
    /// capture makes.
    fn step(before: State, step: Step) -> Option<State>
    {
        let mut kernel = before.kernel;
        let (event, across) = match step
        {
            Step::Event(e, across) => (e, across),
            Step::ForeignHold | Step::ForeignRelease =>
            {
                let call = if matches!(step, Step::ForeignHold)
                {
                    KernelCall::Hold
                }
                else
                {
                    KernelCall::Release
                };
                let _ = kernel.call(call);
                return Some(State {
                    kernel,
                    foreign: true,
                    ..before
                });
            }
            Step::End =>
            {
                kernel.ended = true;
                return Some(State { kernel, ..before });
            }
        };
        if event == HoldEvent::CaptureEnds && !before.capturing
        {
            return None;
        }
        let was = holds_of(before.holds);
        let mut holds = was;
        let (outcome, call) = serve(&mut holds, &mut kernel, event, across);
        let served = Served {
            before,
            step,
            was,
            holds,
            outcome,
            call,
        };
        check(&served, event);
        // procmgr's belief is the kernel's while no foreign holder acted and
        // the space lives.
        if !before.foreign && !kernel.ended
        {
            assert_eq!(holds.held(), kernel.held, "{before:?} {step:?}");
        }
        let capturing = match event
        {
            HoldEvent::CaptureBegins => before.capturing || matches!(outcome, Outcome::Made(_)),
            HoldEvent::CaptureEnds => false,
            HoldEvent::DumpBegins(_)
            | HoldEvent::DumpEnds(_)
            | HoldEvent::Stop(_)
            | HoldEvent::Continue
            | HoldEvent::Ends => before.capturing,
        };
        Some(State {
            holds: key(holds),
            kernel,
            capturing,
            foreign: before.foreign,
        })
    }

    // Defect caught: a stop's hold, a capture's and a dump's disagreeing on who
    // holds the space, so a CONTINUE releases a capture's hold, a capture's
    // end releases a stop's or a dump's, the end of a dead dumper's hold
    // releases the next one's, procmgr asks the kernel for a hold it holds or a
    // release of none, a capture of a stopped process is refused, a stop is
    // posted twice or a continue of a running process posted, a refused
    // event changes the state, or the end of a capture, a dump or a stop lets a
    // process run again that a destroy or its own end stopped for good. Every state the model reaches, from every
    // step, is checked, so every sequence of any length is.
    #[test]
    fn every_reachable_state_keeps_the_invariants_on_every_step()
    {
        let mut steps = Vec::new();
        for e in EVENTS
        {
            steps.push(Step::Event(e, Across::Lives));
            steps.push(Step::Event(e, Across::Ends));
        }
        steps.extend([Step::ForeignHold, Step::ForeignRelease, Step::End]);
        let start = State {
            holds: key(SpaceHolds::default()),
            kernel: Kernel {
                held: false,
                ended: false,
            },
            capturing: false,
            foreign: false,
        };
        let mut seen = BTreeSet::from([start]);
        let mut queue = VecDeque::from([start]);
        while let Some(state) = queue.pop_front()
        {
            for &s in &steps
            {
                if let Some(next) = step(state, s)
                    && seen.insert(next)
                {
                    queue.push_back(next);
                }
            }
        }
        // Every combination of a stop, a capture and a dump is reached with
        // no foreign holder, and an ended space is reached.
        for bits in 0..8u8
        {
            let (stopped, capture, dump) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0);
            assert!(seen.iter().any(|s| {
                s.holds.0.is_some() == stopped
                    && s.holds.1 == capture
                    && s.holds.2.is_some() == dump
                    && !s.foreign
            }));
        }
        assert!(seen.iter().any(|s| s.kernel.ended));
        assert!(seen.iter().any(|s| s.holds.4 && s.holds.1));
    }

    // Defect caught: a second event planned while one is in flight, so two
    // workers make kernel calls on one space at once.
    #[test]
    fn an_event_waits_while_another_is_in_flight()
    {
        let mut holds = SpaceHolds::default();
        assert_eq!(
            holds.plan(HoldEvent::Stop(StopCause::Requested)),
            Plan::Call(KernelCall::Hold)
        );
        for e in EVENTS
        {
            assert_eq!(holds.plan(e), Plan::Wait);
        }
        assert_eq!(
            holds.commit(
                HoldEvent::Stop(StopCause::Requested),
                KernelCall::Hold,
                KernelAnswer::Made
            ),
            Outcome::Made(Some(Posted::Stopped(StopCause::Requested)))
        );
        assert_eq!(
            holds.plan(HoldEvent::Stop(StopCause::OwnRequest)),
            Plan::Done(Outcome::Made(None))
        );
        assert_eq!(holds.stopped(), Some(StopCause::Requested));
        // A continue whose call procmgr could not make changes nothing.
        assert_eq!(
            holds.plan(HoldEvent::Continue),
            Plan::Call(KernelCall::Release)
        );
        assert_eq!(
            holds.commit(
                HoldEvent::Continue,
                KernelCall::Release,
                KernelAnswer::NotMade
            ),
            Outcome::NotMade
        );
        assert_eq!(holds.stopped(), Some(StopCause::Requested));
        assert!(holds.held() && !holds.in_flight());
    }

    // Defect caught: the reply codes of the outcomes swapped.
    #[test]
    fn each_outcome_answers_its_code()
    {
        use ipc::procmgr_errors::{INVALID_BADGE, OUT_OF_MEMORY, SPACE_HELD, SUCCESS};
        assert_eq!(Outcome::Made(None).code(), SUCCESS);
        assert_eq!(Outcome::SpaceHeld.code(), SPACE_HELD);
        assert_eq!(Outcome::Ended.code(), INVALID_BADGE);
        assert_eq!(Outcome::NotMade.code(), OUT_OF_MEMORY);
    }

    // Defect caught: a process held for good by the dump of a registered
    // thread that ran in another process's space, whose fault ended that one;
    // or the hold of a process a declined fault ends released before its
    // teardown, so its other threads run on.
    #[test]
    fn a_dump_ends_when_its_thread_is_gone_and_the_process_is_not()
    {
        use syscall_abi::{EXIT_FAULT_BASE, EXIT_KILLED, THREAD_STATE_ALIVE};
        let exited = |reason: u64| Some((u64::from(THREAD_STATE_EXITED) << 32) | reason);
        let alive = Some(u64::from(THREAD_STATE_ALIVE) << 32);
        let ended = Some(1 << 63);
        for watch in [None, alive, exited(0)]
        {
            for gone in [None, exited(EXIT_FAULT_BASE + 14), exited(EXIT_KILLED)]
            {
                assert!(
                    dump_is_over(watch, Dumped::Loose(gone), Some(0)),
                    "{gone:x?}"
                );
                for end in [None, ended]
                {
                    assert!(!dump_is_over(watch, Dumped::Loose(gone), end), "{gone:x?}");
                }
            }
            // On its way to its end, whose space reads live still.
            assert!(!dump_is_over(watch, Dumped::Loose(alive), Some(0)));
            // The fault stands: only a destroyed dumper ends the dump.
            assert_eq!(
                dump_is_over(watch, Dumped::AtFault, Some(0)),
                watch.is_none()
            );
        }
    }
}
