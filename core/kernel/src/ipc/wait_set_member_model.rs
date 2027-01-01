// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/ipc/wait_set_member_model.rs

//! Exhaustive model of the wait-set membership teardown protocol: a member
//! holds no reference on its source, so the source's teardown and the wait
//! set's teardown ([`super::wait_set::wait_set_drop`]) each detach the
//! member, whichever reaches the source's lock first. Every interleaving of the
//! parties is explored over the protocol's small state space and checked for a
//! use of a freed source or wait set, a lock waited for under the wait set's
//! lock, a member or back-pointer naming a freed object, and a deadlock.
//!
//! The parties, each a sequence of steps atomic with respect to the others (a
//! ticket taken, a lock served, a read or write under held locks):
//! - a signaller holding a pin on the source (`notification_send`,
//!   `event_queue_post`, `endpoint_call`): the source lock, the back-pointer
//!   read, the wait-set lock under it (`SetPass::hold`, and a call's
//!   `SetPass::hold_unwoken`);
//! - a waiter holding a pin on the wait set (`waitset_wait`'s readiness reads):
//!   the wait-set lock, then a read of an occupied member's source state;
//! - a remover and an adder, each pinning both objects (`sys_wait_set_remove`,
//!   `sys_wait_set_add`): the source lock, then the wait-set lock;
//! - the source's teardown, once no pin on the source is left: the source lock;
//!   with the back-pointer set, the wait-set lock under it, the member vacated
//!   and the back-pointer cleared; then the lock taken once more
//!   ([`super::wait_out_tickets`]) and the source freed;
//! - the wait set's teardown, once no pin on it is left: the wait-set lock; for
//!   an occupied member, a ticket on the source lock taken under it, held at
//!   once both locks and the member detached, or queued, the wait-set lock
//!   released, the ticket waited for, the wait-set lock taken under the source
//!   lock and the member checked again; then the wait-set lock taken once more
//!   and the set freed.
//!
//! Each lock is its two ticket counters. A party waiting for a ticket is
//! enabled only once the ticket is served, so a spin is no step.

use std::collections::HashSet;

/// A ticket lock: the next ticket to issue and the one served.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Lock
{
    next: u8,
    serving: u8,
}

impl Lock
{
    const fn new() -> Self
    {
        Self {
            next: 0,
            serving: 0,
        }
    }

    fn take(&mut self) -> u8
    {
        let t = self.next;
        self.next = self.next.wrapping_add(1);
        t
    }

    fn served(self, t: u8) -> bool
    {
        self.serving == t
    }

    fn release(&mut self)
    {
        self.serving = self.serving.wrapping_add(1);
    }

    /// No ticket outstanding: free, with nothing queued.
    fn idle(self) -> bool
    {
        self.next == self.serving
    }
}

/// Which edit a pinning editor makes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Edit
{
    Remove,
    Add,
}

/// The pinned signaller's position.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Signaller
{
    Idle,
    WaitS(u8),
    HoldS,
    WaitW(u8),
    HoldBoth,
    Done,
}

/// The pinned waiter's position.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Waiter
{
    Idle,
    WaitW(u8),
    HoldW,
    Done,
}

/// A remover's or adder's position; each pins both objects.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Editor
{
    Idle,
    WaitS(u8),
    HoldS,
    WaitW(u8),
    HoldBoth,
    Done,
}

/// The source teardown's position.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Arm
{
    Idle,
    WaitS(u8),
    HoldS,
    WaitW(u8),
    HoldBoth,
    /// Detached (or found nothing); takes the lock once more next.
    WaitOut,
    WaitingOut(u8),
    Free,
    Done,
}

/// The wait-set teardown's position.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Drop
{
    Idle,
    /// Takes the wait-set lock next (again, after a queued detach).
    Relock,
    WaitW(u8),
    HoldW,
    /// Holding the wait-set lock and a source ticket; tests whether it is served.
    Ticketed(u8),
    /// Holding both locks, served at once: detaches.
    Fast,
    /// Holding the source ticket alone, waiting for it.
    QueuedS(u8),
    /// Holding the source lock; takes the wait-set lock under it next.
    HoldS,
    WaitWUnderS(u8),
    /// Holding both locks after a queued wait; checks the member again.
    Recheck,
    /// Holding the wait-set lock with a source ticket, waiting for it under
    /// the wait-set lock: the negative control's order.
    QueuedUnderW(u8),
    /// Read the member, released the wait-set lock: takes the source ticket
    /// next (the negative control's late ticket).
    LateTicket,
    WaitOut,
    WaitingOut(u8),
    Free,
    Done,
}

/// Which wait-set teardown the exploration runs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum DropKind
{
    /// The protocol: the source ticket taken under the wait-set lock and, if
    /// queued, waited for with that lock released.
    Handoff,
    /// Negative control: the queued ticket waited for under the wait-set lock.
    WaitUnderWs,
    /// Negative control: the member read under the wait-set lock, the source
    /// ticket taken only after its release.
    TicketAfterRelease,
}

/// Which source teardown the exploration runs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ArmKind
{
    /// The protocol: the source freed after its wait-out.
    WaitOut,
    /// Negative control: the source freed right after its detach.
    NoWaitOut,
}

/// How the two teardowns are scheduled.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Cpus
{
    /// On any CPUs, interleaved.
    Any,
    /// On one CPU's dealloc cascade: once one has started, the other takes no
    /// step until it is done.
    OneCascade,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Config
{
    drop: DropKind,
    arm: ArmKind,
    cpus: Cpus,
}

#[derive(Debug, PartialEq, Eq)]
enum Violation
{
    /// A source lock, state or ticket was used after the source's free.
    UseOfFreedSource,
    /// A wait-set lock, state or ticket was used after the set's free.
    UseOfFreedWs,
    /// The source was freed while a member named it.
    FreedWhileMember,
    /// The set was freed while a source's back-pointer named it.
    FreedWhileNamed,
    /// An occupied member and the back-pointer disagree under both locks.
    Inconsistent,
    /// No party can step, and one is mid-protocol.
    Deadlock,
    /// The exploration ended with an object not freed.
    Unfinished,
}

/// Which protocol paths the exploration reached.
#[derive(Default, Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one flag per protocol path the exploration must reach"
)]
struct Coverage
{
    arm_detached: bool,
    arm_found_none: bool,
    drop_fast: bool,
    drop_queued_detached: bool,
    drop_queued_found_none: bool,
    signal_reached_ws: bool,
    waiter_read_member: bool,
    removed_and_added: bool,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "a model state: each flag is one fact of the protocol the exploration hashes"
)]
struct World
{
    s: Lock,
    w: Lock,
    /// The set's member names the source.
    member: bool,
    /// The source's back-pointer names the set.
    backptr: bool,
    source_dying: bool,
    ws_dying: bool,
    source_freed: bool,
    ws_freed: bool,
    signaller: Signaller,
    waiter: Waiter,
    remover: Editor,
    adder: Editor,
    arm: Arm,
    drop: Drop,
}

impl World
{
    const fn initial() -> Self
    {
        Self {
            s: Lock::new(),
            w: Lock::new(),
            member: true,
            backptr: true,
            source_dying: false,
            ws_dying: false,
            source_freed: false,
            ws_freed: false,
            signaller: Signaller::Idle,
            waiter: Waiter::Idle,
            remover: Editor::Idle,
            adder: Editor::Idle,
            arm: Arm::Idle,
            drop: Drop::Idle,
        }
    }

    fn take_s(&mut self) -> Result<u8, Violation>
    {
        if self.source_freed
        {
            return Err(Violation::UseOfFreedSource);
        }
        Ok(self.s.take())
    }

    fn take_w(&mut self) -> Result<u8, Violation>
    {
        if self.ws_freed
        {
            return Err(Violation::UseOfFreedWs);
        }
        Ok(self.w.take())
    }

    /// Whether a party holds a pin on the source.
    fn source_pinned(&self) -> bool
    {
        !matches!(self.signaller, Signaller::Idle | Signaller::Done)
            || !matches!(self.remover, Editor::Idle | Editor::Done)
            || !matches!(self.adder, Editor::Idle | Editor::Done)
    }

    /// Whether a party holds a pin on the wait set.
    fn ws_pinned(&self) -> bool
    {
        !matches!(self.waiter, Waiter::Idle | Waiter::Done)
            || !matches!(self.remover, Editor::Idle | Editor::Done)
            || !matches!(self.adder, Editor::Idle | Editor::Done)
    }

    fn check(&self) -> Result<(), Violation>
    {
        // A freed object's lock with a ticket outstanding: a party queued or
        // holding on freed memory.
        if self.source_freed && !self.s.idle()
        {
            return Err(Violation::UseOfFreedSource);
        }
        if self.ws_freed && !self.w.idle()
        {
            return Err(Violation::UseOfFreedWs);
        }
        if self.member != self.backptr
        {
            return Err(Violation::Inconsistent);
        }
        Ok(())
    }

    fn step_signaller(&self, cov: &mut Coverage) -> Result<Option<Self>, Violation>
    {
        let mut w = self.clone();
        w.signaller = match self.signaller
        {
            // A pin is taken only on a live count: none once the teardown began.
            Signaller::Idle if !w.source_dying => Signaller::WaitS(w.take_s()?),
            Signaller::WaitS(t) if w.s.served(t) => Signaller::HoldS,
            Signaller::HoldS =>
            {
                if w.backptr
                {
                    Signaller::WaitW(w.take_w()?)
                }
                else
                {
                    w.s.release();
                    Signaller::Done
                }
            }
            Signaller::WaitW(t) if w.w.served(t) => Signaller::HoldBoth,
            Signaller::HoldBoth =>
            {
                // SetPass::tell reads the member under both locks.
                if !w.member
                {
                    return Err(Violation::Inconsistent);
                }
                cov.signal_reached_ws = true;
                w.w.release();
                w.s.release();
                Signaller::Done
            }
            Signaller::Idle | Signaller::WaitS(_) | Signaller::WaitW(_) | Signaller::Done =>
            {
                return Ok(None);
            }
        };
        Ok(Some(w))
    }

    fn step_waiter(&self, cov: &mut Coverage) -> Result<Option<Self>, Violation>
    {
        let mut w = self.clone();
        w.waiter = match self.waiter
        {
            Waiter::Idle if !w.ws_dying => Waiter::WaitW(w.take_w()?),
            Waiter::WaitW(t) if w.w.served(t) => Waiter::HoldW,
            Waiter::HoldW =>
            {
                // The lockless readiness read of an occupied member's source.
                if w.member
                {
                    if w.source_freed
                    {
                        return Err(Violation::UseOfFreedSource);
                    }
                    cov.waiter_read_member = true;
                }
                w.w.release();
                Waiter::Done
            }
            Waiter::Idle | Waiter::WaitW(_) | Waiter::Done => return Ok(None),
        };
        Ok(Some(w))
    }

    /// The remover or the adder.
    fn step_editor(&self, edit: Edit, cov: &mut Coverage) -> Result<Option<Self>, Violation>
    {
        let adds = edit == Edit::Add;
        let mut w = self.clone();
        let at = if adds { self.adder } else { self.remover };
        let next = match at
        {
            Editor::Idle if !w.source_dying && !w.ws_dying => Editor::WaitS(w.take_s()?),
            Editor::WaitS(t) if w.s.served(t) => Editor::HoldS,
            Editor::HoldS => Editor::WaitW(w.take_w()?),
            Editor::WaitW(t) if w.w.served(t) => Editor::HoldBoth,
            Editor::HoldBoth =>
            {
                if adds && !w.backptr
                {
                    w.member = true;
                    w.backptr = true;
                    cov.removed_and_added = true;
                }
                else if !adds && w.member
                {
                    w.member = false;
                    w.backptr = false;
                }
                w.w.release();
                w.s.release();
                Editor::Done
            }
            Editor::Idle | Editor::WaitS(_) | Editor::WaitW(_) | Editor::Done => return Ok(None),
        };
        if adds
        {
            w.adder = next;
        }
        else
        {
            w.remover = next;
        }
        Ok(Some(w))
    }

    fn step_arm(&self, cfg: Config, cov: &mut Coverage) -> Result<Option<Self>, Violation>
    {
        if cfg.cpus == Cpus::OneCascade && !matches!(self.drop, Drop::Idle | Drop::Done)
        {
            return Ok(None);
        }
        let mut w = self.clone();
        w.arm = match self.arm
        {
            Arm::Idle if !w.source_pinned() =>
            {
                w.source_dying = true;
                Arm::WaitS(w.take_s()?)
            }
            Arm::WaitS(t) if w.s.served(t) => Arm::HoldS,
            Arm::HoldS =>
            {
                if w.backptr
                {
                    // The back-pointer, read under the source lock, names the set.
                    Arm::WaitW(w.take_w()?)
                }
                else
                {
                    cov.arm_found_none = true;
                    w.s.release();
                    Arm::WaitOut
                }
            }
            Arm::WaitW(t) if w.w.served(t) => Arm::HoldBoth,
            Arm::HoldBoth =>
            {
                cov.arm_detached = true;
                w.member = false;
                w.backptr = false;
                w.w.release();
                w.s.release();
                Arm::WaitOut
            }
            Arm::WaitOut => match cfg.arm
            {
                ArmKind::WaitOut => Arm::WaitingOut(w.take_s()?),
                ArmKind::NoWaitOut => Arm::Free,
            },
            Arm::WaitingOut(t) if w.s.served(t) =>
            {
                w.s.release();
                Arm::Free
            }
            Arm::Free =>
            {
                if w.member
                {
                    return Err(Violation::FreedWhileMember);
                }
                w.source_freed = true;
                Arm::Done
            }
            Arm::Idle | Arm::WaitS(_) | Arm::WaitW(_) | Arm::WaitingOut(_) | Arm::Done =>
            {
                return Ok(None);
            }
        };
        Ok(Some(w))
    }

    fn step_drop(&self, cfg: Config, cov: &mut Coverage) -> Result<Option<Self>, Violation>
    {
        if cfg.cpus == Cpus::OneCascade && !matches!(self.arm, Arm::Idle | Arm::Done)
        {
            return Ok(None);
        }
        let mut w = self.clone();
        w.drop = match self.drop
        {
            Drop::Idle if !w.ws_pinned() =>
            {
                w.ws_dying = true;
                Drop::WaitW(w.take_w()?)
            }
            Drop::Relock => Drop::WaitW(w.take_w()?),
            Drop::WaitW(t) if w.w.served(t) => Drop::HoldW,
            Drop::HoldW =>
            {
                if !w.member
                {
                    w.w.release();
                    Drop::WaitOut
                }
                else if cfg.drop == DropKind::TicketAfterRelease
                {
                    w.w.release();
                    Drop::LateTicket
                }
                else
                {
                    // The occupied member's source is allocated under the
                    // wait-set lock: its teardown vacates it under this lock
                    // before it frees.
                    Drop::Ticketed(w.take_s()?)
                }
            }
            Drop::LateTicket => Drop::QueuedS(w.take_s()?),
            Drop::Ticketed(t) =>
            {
                if w.s.served(t)
                {
                    Drop::Fast
                }
                else if cfg.drop == DropKind::WaitUnderWs
                {
                    Drop::QueuedUnderW(t)
                }
                else
                {
                    w.w.release();
                    Drop::QueuedS(t)
                }
            }
            Drop::QueuedUnderW(t) if w.s.served(t) => Drop::Fast,
            Drop::Fast =>
            {
                cov.drop_fast = true;
                w.member = false;
                w.backptr = false;
                w.s.release();
                Drop::HoldW
            }
            Drop::QueuedS(t) if w.s.served(t) => Drop::HoldS,
            Drop::HoldS => Drop::WaitWUnderS(w.take_w()?),
            Drop::WaitWUnderS(t) if w.w.served(t) => Drop::Recheck,
            Drop::Recheck =>
            {
                if w.member
                {
                    cov.drop_queued_detached = true;
                    w.member = false;
                    w.backptr = false;
                }
                else
                {
                    cov.drop_queued_found_none = true;
                }
                w.w.release();
                w.s.release();
                Drop::Relock
            }
            Drop::WaitOut => Drop::WaitingOut(w.take_w()?),
            Drop::WaitingOut(t) if w.w.served(t) =>
            {
                w.w.release();
                Drop::Free
            }
            Drop::Free =>
            {
                if w.backptr
                {
                    return Err(Violation::FreedWhileNamed);
                }
                w.ws_freed = true;
                Drop::Done
            }
            Drop::Idle
            | Drop::WaitW(_)
            | Drop::QueuedUnderW(_)
            | Drop::QueuedS(_)
            | Drop::WaitWUnderS(_)
            | Drop::WaitingOut(_)
            | Drop::Done => return Ok(None),
        };
        Ok(Some(w))
    }

    fn successors(&self, cfg: Config, cov: &mut Coverage) -> Result<Vec<Self>, Violation>
    {
        let mut out = Vec::new();
        out.extend(self.step_signaller(cov)?);
        out.extend(self.step_waiter(cov)?);
        out.extend(self.step_editor(Edit::Remove, cov)?);
        out.extend(self.step_editor(Edit::Add, cov)?);
        out.extend(self.step_arm(cfg, cov)?);
        out.extend(self.step_drop(cfg, cov)?);
        Ok(out)
    }

    /// No party is mid-protocol: each has returned or never started, and both
    /// teardowns are done.
    fn at_rest(&self) -> bool
    {
        matches!(self.signaller, Signaller::Idle | Signaller::Done)
            && matches!(self.waiter, Waiter::Idle | Waiter::Done)
            && matches!(self.remover, Editor::Idle | Editor::Done)
            && matches!(self.adder, Editor::Idle | Editor::Done)
            && self.arm == Arm::Done
            && self.drop == Drop::Done
    }
}

/// Explore every interleaving from the initial state; the states visited.
fn explore(cfg: Config, cov: &mut Coverage) -> Result<usize, Violation>
{
    let mut seen = HashSet::new();
    let mut stack = vec![World::initial()];
    while let Some(w) = stack.pop()
    {
        if !seen.insert(w.clone())
        {
            continue;
        }
        w.check()?;
        let next = w.successors(cfg, cov)?;
        if next.is_empty()
        {
            if !w.at_rest()
            {
                return Err(Violation::Deadlock);
            }
            if !w.source_freed || !w.ws_freed
            {
                return Err(Violation::Unfinished);
            }
        }
        stack.extend(next);
    }
    Ok(seen.len())
}

const PROTOCOL: Config = Config {
    drop: DropKind::Handoff,
    arm: ArmKind::WaitOut,
    cpus: Cpus::Any,
};

// Defect guarded: a member that holds no reference lets the source's teardown
// and the wait set's teardown race; an interleaving that used a freed source
// or set, left a member or back-pointer naming one, or deadlocked would be a
// use-after-free or a hang in the kernel.
#[test]
fn every_interleaving_detaches_once_and_frees_both()
{
    let mut cov = Coverage::default();
    let states = explore(PROTOCOL, &mut cov);
    assert!(states.is_ok(), "violation: {states:?}");
    assert!(
        cov.arm_detached
            && cov.arm_found_none
            && cov.drop_fast
            && cov.drop_queued_detached
            && cov.drop_queued_found_none
            && cov.signal_reached_ws
            && cov.waiter_read_member
            && cov.removed_and_added,
        "the exploration missed a path: {cov:?}"
    );
}

// Defect guarded: two teardowns queued on one CPU's dealloc cascade run one
// after the other; a teardown that waited for the other's progress would hang
// that CPU.
#[test]
fn one_cascade_runs_either_teardown_to_its_end()
{
    let mut cov = Coverage::default();
    let cfg = Config {
        cpus: Cpus::OneCascade,
        ..PROTOCOL
    };
    let states = explore(cfg, &mut cov);
    assert!(states.is_ok(), "violation: {states:?}");
    assert!(
        cov.arm_detached && cov.drop_fast && cov.arm_found_none,
        "the exploration missed an order: {cov:?}"
    );
}

#[test]
fn waiting_for_the_source_under_the_wait_set_lock_deadlocks()
{
    let mut cov = Coverage::default();
    let cfg = Config {
        drop: DropKind::WaitUnderWs,
        ..PROTOCOL
    };
    assert_eq!(
        explore(cfg, &mut cov),
        Err(Violation::Deadlock),
        "the model must catch the inverted wait the hand-off avoids"
    );
}

#[test]
fn a_source_ticket_taken_after_the_wait_set_lock_reaches_a_freed_source()
{
    let mut cov = Coverage::default();
    let cfg = Config {
        drop: DropKind::TicketAfterRelease,
        ..PROTOCOL
    };
    assert_eq!(
        explore(cfg, &mut cov),
        Err(Violation::UseOfFreedSource),
        "the model must catch the ticket taken without the wait-set lock"
    );
}

#[test]
fn without_the_wait_out_a_queued_wait_set_teardown_outlives_the_source()
{
    let mut cov = Coverage::default();
    let cfg = Config {
        arm: ArmKind::NoWaitOut,
        ..PROTOCOL
    };
    assert_eq!(
        explore(cfg, &mut cov),
        Err(Violation::UseOfFreedSource),
        "the model must catch the free that the wait-out prevents"
    );
}
