// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/wait_protocol/model/steps.rs

//! The steps of the wait protocol: what each does to the state, and the
//! guarantees it checks as it does it.

use super::super::stand::{Act, On, Only, Told};
use super::word::ALL;
use super::{
    Aim, Broken, Do, Mode, Phase, Place, Queue, Rule, Run, State, Step, Switch, T, Taken, Taking,
    Thread, Wait, Whose, small,
};

impl Taking<'_>
{
    pub fn th(&mut self, at: T) -> &mut Thread
    {
        &mut self.s.threads[usize::from(at)]
    }

    /// The thread whose act the step is part of.
    pub fn me(&self) -> T
    {
        self.s.cpus[self.cpu]
            .current
            .expect("an act belongs to a thread")
    }

    /// Have `steps` come next, before the rest of what the CPU was doing.
    pub fn then(&mut self, steps: &[Do])
    {
        if self.masked
        {
            self.s.cpus[self.cpu].todo.then(steps);
        }
        else
        {
            let me = self.me();
            self.th(me).todo.then(steps);
        }
    }

    /// The state is one the step leads to.
    pub fn done(&mut self)
    {
        self.out.push(self.s);
    }

    /// The step has several outcomes: go on with one, and come back.
    pub fn either(&mut self, one: impl FnOnce(&mut Self))
    {
        let before = self.s;
        one(self);
        self.done();
        self.s = before;
    }

    pub fn act(&self) -> Act
    {
        let me = self.me();
        self.model.acts(me)[usize::from(self.s.threads[usize::from(me)].act)]
    }

    /// The label of the call `at` makes.
    pub fn label(&self, at: T) -> u16
    {
        ((u16::from(at) + 1) << 8) | u16::from(self.s.threads[usize::from(at)].act)
    }

    pub fn is_fault(&self, at: T) -> bool
    {
        let act = usize::from(self.s.threads[usize::from(at)].act);
        self.model.acts(at).get(act) == Some(&Act::Only(Only::Fault))
    }

    /// What `at` is told when its server ends, or receives again, without a
    /// reply.
    pub fn unanswered(&self, at: T) -> Told
    {
        if self.is_fault(at)
        {
            Told::Unhandled
        }
        else
        {
            Told::Interrupted
        }
    }

    /// Take `step`, the next one of this CPU.
    pub fn step(mut self, step: Do) -> Step
    {
        if self.masked
        {
            self.s.cpus[self.cpu].todo.pop();
        }
        else
        {
            let me = self.me();
            self.th(me).todo.pop();
        }
        let taken = match step
        {
            Do::User | Do::TakeUpcall | Do::Begin | Do::Leave | Do::Say(_) | Do::Take =>
            {
                self.between_acts(step)
            }
            Do::Look(..)
            | Do::Peek(_)
            | Do::Raise(_)
            | Do::Announce
            | Do::Post(_)
            | Do::Sleep(_)
            | Do::ListSleep
            | Do::Wake(..)
            | Do::Unpin(_) => self.wait_or_wake(step),
            Do::Call(_)
            | Do::Bind(..)
            | Do::CommitCall(_)
            | Do::CommitQueued
            | Do::Copy(_)
            | Do::HandOver(_)
            | Do::Finish(_) => self.call_step(step),
            Do::LetGo
            | Do::Seek(..)
            | Do::ParkReceive(_)
            | Do::TryReceive
            | Do::Rebind(..)
            | Do::Answer(_)
            | Do::Claim(_)
            | Do::UseUnclaimed(_)
            | Do::Ended(..)
            | Do::WakeCaller(_)
            | Do::MayYield => self.serve(step),
            Do::Upcall(_) | Do::Cancel(..) | Do::Pop => self.end_from_outside(step),
            Do::Kill(_)
            | Do::OffCpu(_)
            | Do::Orphan(_)
            | Do::Unbind(..)
            | Do::Unsleep(_)
            | Do::Unpinned(_)
            | Do::Free(_) => self.kill_step(step),
            Do::Own(..)
            | Do::Strike(..)
            | Do::Recall(_)
            | Do::Quit(_)
            | Do::LeaveQueue(..)
            | Do::TryLeave(..)
            | Do::Past(..)
            | Do::PastInSet(..)
            | Do::PostLate(..)
            | Do::PostFull(..)
            | Do::Unlist
            | Do::Meet(_) => self.word_step(step),
            Do::GoOn => unreachable!("the CPU's own, and in no thread's steps"),
            Do::Close
            | Do::NoReceivers
            | Do::DropCap(_)
            | Do::Detach(_)
            | Do::Drain(_)
            | Do::FreeObject(_) => self.drop_step(step),
            Do::Schedule(..)
            | Do::LinkPassed(_)
            | Do::LastTouch(_)
            | Do::Dispatch(..)
            | Do::SwitchIn(_)
            | Do::Publish(_) => self.switch(step),
            Do::Spin
            | Do::Hog
            | Do::Hold(_)
            | Do::Settled(_)
            | Do::Release(_)
            | Do::Relink(..)
            | Do::Evict(_)
            | Do::LinkEvicted(_)
            | Do::PollParked
            | Do::Unlinked => self.beyond(step),
        }?;
        if taken
        {
            self.done();
        }
        Ok(())
    }

    // ── What every event that ends a wait does ───────────────────────────────

    /// An event ends the wait of `at`: the only one that does.
    pub fn claim(&mut self, at: T) -> Step
    {
        let th = self.th(at);
        if th.run == Run::Freed
        {
            return Err(Broken::Freed);
        }
        if th.phase != Phase::Waiting
        {
            return Err(Broken::TwoEnds);
        }
        th.phase = Phase::Ended;
        Ok(())
    }

    /// The same by the thread itself, or by who ends it: no wake is owed.
    pub fn claim_unwoken(&mut self, at: T) -> Step
    {
        self.claim(at)?;
        self.th(at).phase = Phase::Idle;
        Ok(())
    }

    /// Under the lock of `at`, in the hold that makes it the running thread,
    /// links it, or finds it running or stopped: its event is done with it. An
    /// ended thread can be freed at once, so its event has to let the lock go
    /// first.
    pub fn settle(&mut self, at: T)
    {
        let late = !self.model.keeps(Rule::IdleInHold);
        let last = self.model.keeps(Rule::TouchLast);
        let marks = self.model.keeps(Rule::KeepMarks);
        let th = self.th(at);
        th.unmarked = th.linked.is_some() && !marks;
        let ended = th.run == Run::Exited;
        if !(if ended { last } else { late })
        {
            th.phase = Phase::Idle;
        }
        if ended || late
        {
            self.then(&[Do::LastTouch(at)]);
        }
    }

    /// The event that ended the wait of `at` leaves its result.
    pub fn tell(&mut self, at: T, told: Told) -> Step
    {
        let th = self.th(at);
        if th.run == Run::Freed
        {
            return Err(Broken::Freed);
        }
        if th.phase == Phase::Waiting || th.told.is_some()
        {
            return Err(Broken::ForeignResult);
        }
        th.told = Some(told);
        Ok(())
    }

    pub fn drop_deadline(&mut self, at: T)
    {
        let th = self.th(at);
        th.deadline = 0;
        th.listed = false;
    }

    /// Take `at` out of its queue for the event that ends its wait: one hold
    /// of the source's lock. Its wake is still to come.
    pub fn release(&mut self, at: T, told: Told) -> Step
    {
        self.claim(at)?;
        self.tell(at, told)?;
        self.drop_deadline(at);
        self.th(at).linked = None;
        Ok(())
    }

    /// Release each waiter of `queue` in turn, as one outcome each. False when
    /// there is none.
    pub fn release_one(&mut self, queue: Queue, told: Told, then: &[Do]) -> Result<bool, Broken>
    {
        let waiters = self.waiting(queue);
        for &at in &waiters
        {
            let before = self.s;
            self.release(at, told)?;
            self.then(then);
            self.then(&[Do::Wake(at, Place::Any)]);
            self.done();
            self.s = before;
        }
        Ok(!waiters.is_empty())
    }

    /// What was sent is there to take: tell the wait set of the object.
    /// True when the state goes on as it is: no thread there takes it.
    pub fn ring(&mut self, on: On) -> Result<bool, Broken>
    {
        let badge = (0..)
            .zip(self.model.scene.members)
            .find_map(|(badge, &m)| (m == on).then_some(badge));
        if let Some(badge) = badge
            && self.s.objects[on as usize].member
        {
            // A caller that queued is there to take whatever ends its wait.
            if self.model.keeps(Rule::QueueMember) && (on == On::Endpoint || self.s.is_ready(on))
            {
                self.s.queue_member(small(badge));
            }
            if !self.over(Queue::WaitSet, ALL).is_empty()
            {
                return self.past_in_set(on, ALL);
            }
            let waiters = self.waiting(Queue::WaitSet);
            for &at in &waiters
            {
                let before = self.s;
                self.release(at, Told::Badge(badge))?;
                self.owe_at_set(on, at)?;
                self.done();
                self.s = before;
            }
            return Ok(waiters.is_empty());
        }
        Ok(true)
    }

    /// An arrival at `on` has ended the wait of `at` at the wait set, and owes it
    /// the wake: at once, but for a call, which commits its caller's wait first.
    pub fn owe_at_set(&mut self, on: On, at: T) -> Step
    {
        if on == On::Endpoint
        {
            return self.commit_queued(self.me(), Some(at));
        }
        self.then(&[Do::Wake(at, Place::Any)]);
        Ok(())
    }

    /// A wait of `at` begins, in no queue yet, with its deadline `for_ticks`
    /// ticks from now on this CPU's timer.
    pub fn arm(&mut self, at: T, for_ticks: u8) -> Step
    {
        if self.th(at).linked.is_some()
        {
            return Err(Broken::StaleLink);
        }
        let timer = small(self.cpu);
        let now = self.s.cpus[self.cpu].now;
        let th = self.th(at);
        th.number += 1;
        th.unmarked = false;
        th.refused = false;
        th.wait = Wait::None;
        th.phase = Phase::Waiting;
        th.timer = timer;
        th.deadline = if for_ticks == 0 { 0 } else { now + for_ticks };
        Ok(())
    }

    /// Mark `me` as waiting, under its own lock. An error of true when its wait
    /// is over and its wake has come; a wait that is over before that wake blocks
    /// for it. An error of false when an exit or an upcall came first, which is no
    /// end of a call: the wait is live, and is for `me` to end.
    pub fn commit(&mut self, me: T, wait: Wait) -> Result<(), bool>
    {
        let is_call = matches!(wait, Wait::At(Queue::Send) | Wait::Reply(_));
        let spares = is_call && self.model.keeps(Rule::UpcallSparesCalls);
        let th = self.th(me);
        if th.phase == Phase::Idle || th.phase == Phase::Ended && th.run == Run::Exited
        {
            return Err(true);
        }
        if th.run != Run::Running
        {
            return Err(false);
        }
        if th.upcall && !spares && th.phase == Phase::Waiting
        {
            return Err(false);
        }
        th.run = Run::Blocked;
        // A call names its server from the bind on, and a server that ended
        // meanwhile has taken its name off.
        if !matches!(wait, Wait::Reply(_))
        {
            th.wait = wait;
        }
        th.saved = false;
        th.listed = th.deadline != 0;
        Ok(())
    }

    /// `me` ends its own wait, which its commit refused. It leaves its queue as
    /// after a timeout, and waits for a server that has it in hand, before its next
    /// wait.
    pub fn refuse(&mut self, me: T) -> Step
    {
        self.claim_unwoken(me)?;
        self.tell(me, Told::Interrupted)?;
        self.drop_deadline(me);
        self.th(me).refused = true;
        self.then(&[Do::Recall(me)]);
        Ok(())
    }

    /// Link `me` in `queue` and mark it as waiting, under the source's lock. A
    /// refused commit leaves it linked, with its wait over.
    pub fn park(&mut self, me: T, queue: Queue, for_ticks: u8) -> Result<bool, Broken>
    {
        self.arm(me, for_ticks)?;
        let parked = self.commit(me, Wait::At(queue)).is_ok();
        let th = self.th(me);
        th.linked = Some(queue);
        if !parked
        {
            th.deadline = 0;
            th.refused = true;
            self.claim_unwoken(me)?;
            self.tell(me, Told::Interrupted)?;
        }
        Ok(parked)
    }

    // ── A thread between two acts ────────────────────────────────────────────

    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "`step` routes each kind of step to one function"
    )]
    pub fn between_acts(&mut self, step: Do) -> Result<bool, Broken>
    {
        let me = self.me();
        match step
        {
            Do::User => self.user(me)?,
            Do::TakeUpcall =>
            {
                let th = self.th(me);
                th.upcall &= th.run != Run::Running;
            }
            Do::Begin => self.begin(me),
            Do::Leave =>
            {
                let th = self.th(me);
                th.run = Run::Exited;
                th.marked = false;
                self.then(&[Do::Schedule(Switch::Park, None)]);
            }
            Do::Say(told) =>
            {
                if self.is_fault(me) && matches!(told, Told::Unhandled | Told::NoReceiver)
                {
                    self.then(&[Do::Leave]);
                }
                let th = self.th(me);
                th.said[usize::from(th.act)] = Some(told);
                th.act += 1;
                if let Told::Call(label) = told
                {
                    th.answer = Some(label);
                }
            }
            _ => self.take_result(me)?,
        }
        Ok(true)
    }

    pub fn user(&mut self, me: T) -> Step
    {
        self.may_tick(Do::User);
        let acts = self.model.acts(me).len();
        let th = self.th(me);
        match th.run
        {
            Run::Exited => self.then(&[Do::Schedule(Switch::Park, None)]),
            Run::Running if usize::from(th.act) < acts =>
            {
                self.then(&[Do::TakeUpcall, Do::Begin, Do::User]);
            }
            Run::Running => self.then(&[Do::TakeUpcall, Do::Leave]),
            Run::Ready | Run::Blocked | Run::Stopped | Run::Freed =>
            {
                return Err(Broken::StaleQueued);
            }
        }
        Ok(())
    }

    /// The CPU's timer, or a device, may interrupt the thread, which goes on at
    /// `step`.
    pub fn may_tick(&mut self, step: Do)
    {
        self.may_interrupt(step);
        let own = &self.s.cpus[self.cpu];
        if own.ticks > 0
        {
            let before = self.s;
            self.then(&[step]);
            self.masked = true;
            self.tick();
            self.masked = false;
            self.s = before;
        }
    }

    /// The same for a device alone, in a window between two holds of a lock.
    pub fn may_interrupt(&mut self, step: Do)
    {
        if self.s.cpus[self.cpu].lines > 0 && !self.masked
        {
            let before = self.s;
            self.then(&[step]);
            self.masked = true;
            self.interrupt();
            self.masked = false;
            self.s = before;
        }
    }

    /// Take the reference an act needs, and turn the act into its steps.
    pub fn begin(&mut self, me: T)
    {
        let act = self.act();
        if let Some(on) = act.uses()
            && self.model.drops(on)
        {
            let unpinned = self.is_unpinned_fault();
            let object = &mut self.s.objects[on as usize];
            if !object.capability
            {
                let fault = self.is_fault(me);
                self.then(&[Do::Say(if fault { Told::NoReceiver } else { Told::Gone })]);
                return;
            }
            object.refs += u8::from(!unpinned);
        }
        let th = self.th(me);
        th.told = None;
        th.seen = 0;
        let said = Do::Say(Told::Done);
        match act
        {
            Act::Wait { for_ticks } =>
            {
                self.then(&[Do::Look(Queue::Notification, small(for_ticks))]);
            }
            Act::Take { for_ticks } =>
            {
                self.then(&[Do::Look(Queue::Events, small(for_ticks))]);
            }
            Act::WaitAny { for_ticks } =>
            {
                self.then(&[Do::Look(Queue::WaitSet, small(for_ticks))]);
            }
            Act::TryWait => self.then(&[Do::Peek(On::Notification)]),
            Act::Send(bits) => self.then(&[
                Do::Raise(small(bits)),
                Do::Announce,
                Do::Unpin(On::Notification),
                said,
            ]),
            Act::Post(entry) =>
            {
                self.then(&[Do::Post(small(entry)), Do::Unpin(On::EventQueue), said]);
            }
            Act::Sleep { for_ticks } => self.then(&[Do::Sleep(small(for_ticks))]),
            Act::Call { for_ticks } => self.then(&[Do::Call(small(for_ticks))]),
            Act::Receive { for_ticks } =>
            {
                self.then(&[Do::LetGo, Do::Seek(small(for_ticks), None)]);
            }
            Act::TryReceive => self.then(&[Do::TryReceive]),
            Act::Reply => self.then(&[Do::Answer(None)]),
            Act::ReplyReceive { for_ticks } => self.then(&[Do::Answer(Some(small(for_ticks)))]),
            Act::Upcall(to) => self.then(&[Do::Upcall(small(to))]),
            Act::Kill(to) => self.then(&[Do::Kill(small(to))]),
            Act::Drop(On::Endpoint) => self.then(&[
                Do::Close,
                Do::NoReceivers,
                Do::Drain(On::Endpoint),
                Do::DropCap(On::Endpoint),
                said,
            ]),
            Act::Drop(on) => self.then(&[Do::DropCap(on), said]),
            Act::Yield => self.then(&[Do::Schedule(Switch::Yield, None), said]),
            Act::Only(only) => self.begin_only(only),
        }
    }

    pub fn is_unpinned_fault(&self) -> bool
    {
        !self.model.keeps(Rule::FaultPinsEndpoint) && self.is_fault(self.me())
    }

    pub fn begin_only(&mut self, only: Only)
    {
        let said = Do::Say(Told::Done);
        match only
        {
            Only::Fault => self.then(&[Do::Call(0)]),
            Only::Spin => self.then(&[Do::Spin]),
            Only::Hog => self.then(&[Do::Hog]),
            Only::Rebind(to) => self.then(&[Do::Cancel(small(to), Mode::Rebind), said]),
            Only::Hold(to) => self.then(&[Do::Hold(small(to)), said]),
            Only::Release(to) => self.then(&[Do::Release(small(to)), said]),
            Only::Reprioritise(to) =>
            {
                let Thread { queued, on, .. } = *self.th(small(to));
                if queued && !self.model.keeps(Rule::PriorityUnderLock)
                {
                    self.then(&[Do::Relink(small(to), on), said]);
                }
                else
                {
                    self.then(&[said]);
                }
            }
            Only::Evict(to) => self.then(&[Do::Evict(small(to)), said]),
            Only::Poll =>
            {
                let poll = if self.model.keeps(Rule::PollIsNoWait)
                {
                    Do::Peek(On::EventQueue)
                }
                else
                {
                    Do::PollParked
                };
                self.then(&[poll]);
            }
        }
    }

    pub fn take_result(&mut self, me: T) -> Step
    {
        if self.must_quit(me)
        {
            self.then(&[Do::Quit(me), Do::Take]);
            return Ok(());
        }
        let redelivers = self.model.keeps(Rule::FaultMadeAgain);
        let fault = self.is_fault(me);
        let th = self.th(me);
        let told = th.told.take().ok_or(Broken::NoResult)?;
        if told == Told::Interrupted && fault
        {
            if !redelivers
            {
                return Err(Broken::LostFault);
            }
            // The access faults again.
            self.then(&[Do::Begin]);
            return Ok(());
        }
        self.then(&[Do::Say(told)]);
        Ok(())
    }

    // ── Waits at a source, and the events that end them ──────────────────────

    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "`step` routes each kind of step to one function"
    )]
    pub fn wait_or_wake(&mut self, step: Do) -> Result<bool, Broken>
    {
        match step
        {
            Do::Look(queue, for_ticks) => return self.look(queue, for_ticks),
            Do::Peek(on) =>
            {
                if self.take_offered(on)
                {
                    return Ok(false);
                }
                self.then(&[Do::Unpin(on), Do::Say(Told::Empty)]);
            }
            Do::Raise(bits) => self.s.objects[On::Notification as usize].level |= bits,
            Do::Announce =>
            {
                if self.masked
                {
                    self.whose = Whose::Interrupt;
                }
                if self.s.is_ready(On::Notification)
                {
                    return Ok(!self.strike_later(Queue::Notification, Aim::Announce)
                        && self.past(Queue::Notification, ALL)?);
                }
                if self.waiting(Queue::Notification).is_empty()
                {
                    return self.ring(On::Notification);
                }
            }
            Do::Post(entry) =>
            {
                if self.is_full()
                {
                    return if self.model.keeps(Rule::FullGoesPast)
                    {
                        self.post_full(entry, ALL)
                    }
                    else
                    {
                        self.refuse_post()
                    };
                }
                if self.strike_later(Queue::Events, Aim::Post(entry))
                {
                    return Ok(false);
                }
                let past = self.post_past(entry)?;
                if self.release_one(Queue::Events, Told::Entry(u16::from(entry)), &[])? || past
                {
                    return Ok(false);
                }
                self.s.objects[On::EventQueue as usize].level |= 1 << entry;
                return self.ring(On::EventQueue);
            }
            Do::Sleep(for_ticks) => self.sleep(for_ticks)?,
            Do::ListSleep =>
            {
                let me = self.me();
                let th = self.th(me);
                th.listed = th.deadline != 0;
            }
            Do::Wake(at, place) => return self.wake(at, place),
            Do::Unpin(on) => self.unpin(on),
            _ => unreachable!("no wait and no wake"),
        }
        Ok(true)
    }

    /// Take what is there at the source, as one outcome for each way to: every
    /// bit, some entry, or some ready member's badge. False when nothing is.
    pub fn take_offered(&mut self, on: On) -> bool
    {
        let offers = self.offers(on);
        for &(left, told) in &offers
        {
            self.either(|s| {
                s.s.objects[on as usize].level = left;
                s.then(&[Do::Unpin(on), Do::Say(told)]);
            });
        }
        !offers.is_empty()
    }

    /// Each way to take what is at the source: what it leaves there, and what
    /// the taker is told.
    pub fn offers(&self, on: On) -> Vec<(u8, Told)>
    {
        let level = self.s.objects[on as usize].level;
        let mut offers = Vec::new();
        match on
        {
            On::Notification if level != 0 => offers.push((0, Told::Bits(u16::from(level)))),
            On::EventQueue => offers.extend(
                (0..8)
                    .filter(|entry| level & (1 << entry) != 0)
                    .map(|entry| (level & !(1 << entry), Told::Entry(entry))),
            ),
            On::WaitSet => offers.extend(
                (0..)
                    .zip(self.model.scene.members)
                    .filter(|&(badge, &m)| {
                        self.s.ring.contains(&Some(small(badge))) && self.s.is_ready(m)
                    })
                    .map(|(badge, _)| (0, Told::Badge(badge))),
            ),
            On::Notification | On::Endpoint =>
            {}
        }
        offers
    }

    /// Take the badge of the first member on the ready ring that is ready, which
    /// goes behind the others, and the entries before it off. False when no entry
    /// names a ready member: one that is ready and has none has its arrival's
    /// `ring` still to come.
    fn take_ready(&mut self) -> bool
    {
        while let Some(place) = self.s.ring[0]
        {
            self.s.drop_entry(place);
            if self
                .s
                .is_ready(self.model.scene.members[usize::from(place)])
            {
                if self.model.keeps(Rule::KeepEntry)
                {
                    self.s.queue_member(place);
                }
                self.either(|s| {
                    let told = Told::Badge(u16::from(place));
                    s.then(&[Do::Unpin(On::WaitSet), Do::Say(told)]);
                });
                return true;
            }
        }
        false
    }

    pub fn look(&mut self, queue: Queue, for_ticks: u8) -> Result<bool, Broken>
    {
        let me = self.me();
        let on = queue.on();
        if self.s.objects[on as usize].freed
        {
            return Err(Broken::Freed);
        }
        let taken = match queue
        {
            Queue::WaitSet => self.take_ready(),
            Queue::Notification | Queue::Events | Queue::Send | Queue::Receive =>
            {
                self.take_offered(on)
            }
        };
        if taken
        {
            return Ok(false);
        }
        self.park(me, queue, for_ticks)?;
        self.then(&[Do::Unpin(on), Do::Schedule(Switch::Park, None), Do::Take]);
        Ok(true)
    }

    pub fn sleep(&mut self, for_ticks: u8) -> Step
    {
        let me = self.me();
        self.arm(me, for_ticks)?;
        match self.commit(me, Wait::None)
        {
            Ok(()) =>
            {
                self.th(me).listed = false;
                self.then(&[Do::ListSleep, Do::Schedule(Switch::Park, None), Do::Take]);
            }
            Err(woken) =>
            {
                self.th(me).deadline = 0;
                self.claim_unwoken(me)?;
                self.tell(me, if woken { Told::Done } else { Told::Interrupted })?;
                self.then(&[Do::Schedule(Switch::Park, None), Do::Take]);
            }
        }
        Ok(())
    }

    /// Make a thread whose wait this event ended ready, under its lock, and link
    /// it on any CPU.
    pub fn wake(&mut self, at: T, place: Place) -> Result<bool, Broken>
    {
        let cpus = self.model.scene.cpus;
        let here = self.cpu;
        let fault = self.is_fault(at);
        let th = self.th(at);
        let unhandled = matches!(th.told, Some(Told::Unhandled | Told::NoReceiver));
        if th.run == Run::Blocked && th.marked && fault && unhandled
        {
            th.marked = false;
            th.exits = true;
        }
        if th.run != Run::Exited && th.phase != Phase::Ended
        {
            return Err(Broken::LateWake);
        }
        if th.lent
        {
            return Err(Broken::LentOut);
        }
        if th.run == Run::Freed
        {
            return Err(Broken::Freed);
        }
        self.settle(at);
        let th = self.th(at);
        match th.run
        {
            // Its commit reads the phase.
            Run::Running =>
            {}
            Run::Ready | Run::Stopped | Run::Exited | Run::Freed => th.wait = Wait::None,
            Run::Blocked if th.marked =>
            {
                th.run = Run::Stopped;
                th.marked = false;
                th.wait = Wait::None;
            }
            Run::Blocked =>
            {
                th.run = Run::Ready;
                th.wait = Wait::None;
                th.queued = true;
                for cpu in 0..cpus
                {
                    if cpu == here && place == Place::Elsewhere && cpus > 1
                    {
                        if self.model.keeps(Rule::WakeElsewhere)
                        {
                            continue;
                        }
                        return Err(Broken::Stranded);
                    }
                    self.either(|s| s.th(at).on = small(cpu));
                }
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub fn unpin(&mut self, on: On)
    {
        if !self.model.drops(on) || self.is_unpinned_fault()
        {
            return;
        }
        let object = &mut self.s.objects[on as usize];
        object.refs -= 1;
        if object.refs == 0 && !object.capability
        {
            self.then(&[Do::Detach(on), Do::Drain(on), Do::FreeObject(on)]);
        }
    }

    // ── A call ───────────────────────────────────────────────────────────────

    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "`step` routes each kind of step to one function"
    )]
    pub fn call_step(&mut self, step: Do) -> Result<bool, Broken>
    {
        let me = self.me();
        match step
        {
            Do::Call(for_ticks) => return self.call(me, for_ticks),
            Do::Bind(server, for_ticks) =>
            {
                self.arm(me, for_ticks)?;
                let th = self.th(me);
                th.saved = false;
                th.lent = true;
                th.wait = Wait::Reply(Some(server));
                th.bound = true;
                if self.th(server).owes.replace(me).is_some()
                {
                    return Err(Broken::TwoEnds);
                }
                self.then(&[Do::CommitCall(server)]);
            }
            Do::CommitCall(server) => match self.commit(me, Wait::Reply(Some(server)))
            {
                Ok(()) => self.then(&[Do::Copy(server), Do::HandOver(server), Do::Take]),
                Err(woken) =>
                {
                    self.then(&[
                        Do::Copy(server),
                        Do::Wake(server, Place::Any),
                        Do::Unpin(On::Endpoint),
                        Do::Schedule(Switch::Park, None),
                        Do::Take,
                    ]);
                    self.th(me).saved = true;
                    if !woken
                    {
                        self.refuse(me)?;
                    }
                }
            },
            Do::CommitQueued => self.commit_queued(me, None)?,
            Do::Copy(server) =>
            {
                let label = self.label(me);
                self.tell(server, Told::Call(label))?;
            }
            Do::HandOver(server) =>
            {
                // The switch goes to the server itself, or it is woken as any
                // thread is.
                self.pass(server, Do::Finish(server));
                self.then(&[
                    Do::Wake(server, Place::Any),
                    Do::Unpin(On::Endpoint),
                    Do::Schedule(Switch::Park, None),
                ]);
            }
            Do::Finish(passed) => self.finish(passed),
            _ => unreachable!("no step of a call"),
        }
        Ok(true)
    }

    pub fn call(&mut self, me: T, for_ticks: u8) -> Result<bool, Broken>
    {
        let ep = On::Endpoint;
        if self.s.objects[ep as usize].freed
        {
            return Err(Broken::Freed);
        }
        if !self.s.receivers
        {
            self.then(&[Do::Unpin(ep), Do::Say(Told::NoReceiver)]);
            return Ok(true);
        }
        let servers = self.waiting(Queue::Receive);
        for &server in &servers
        {
            let before = self.s;
            self.claim(server)?;
            self.th(server).linked = None;
            self.go_bind(server, for_ticks);
            self.done();
            self.s = before;
        }
        // The record of a CPU's slot, with no lock: the call finds only then
        // whether the wait is over.
        for server in self.s.linked(Queue::Receive)
        {
            if self.s.threads[usize::from(server)].held
            {
                continue;
            }
            self.either(|s| {
                let th = s.th(server);
                th.held = true;
                let number = th.number;
                s.then(&[Do::Strike(server, number, Aim::Slot(for_ticks))]);
            });
        }
        if self.call_past(me, for_ticks)? || !servers.is_empty()
        {
            return Ok(false);
        }
        self.link(me, Queue::Send, for_ticks)?;
        self.stay_queued(me)
    }

    /// A call that ended the wait of `server` takes its deadline off, and then
    /// binds it.
    pub fn go_bind(&mut self, server: T, for_ticks: u8)
    {
        self.then(&[Do::Bind(server, for_ticks)]);
        if self.th(server).deadline != 0
        {
            self.then(&[Do::Unsleep(server)]);
        }
    }

    /// The caller `me` found no server: it tells the endpoint's wait set, and
    /// commits its wait in the hold that finds a thread there, or none.
    pub fn stay_queued(&mut self, me: T) -> Result<bool, Broken>
    {
        let nobody = self.ring(On::Endpoint)?;
        if nobody
        {
            self.commit_queued(me, None)?;
        }
        Ok(nobody)
    }

    /// Commit the wait of the caller `me`, for a server or already for the reply
    /// of one that took it since. Then wake the thread whose wait at the wait set
    /// the call ended, if any, as a server that a call has bound.
    pub fn commit_queued(&mut self, me: T, told: Option<T>) -> Step
    {
        self.then(&[Do::Take]);
        let wait = self.th(me).wait;
        let commit = self.commit(me, wait);
        if let Some(at) = told
            && commit.is_ok()
        {
            self.then(&[Do::HandOver(at)]);
            return Ok(());
        }
        self.then(&[Do::Unpin(On::Endpoint), Do::Schedule(Switch::Park, None)]);
        if let Some(at) = told
        {
            self.then(&[Do::Wake(at, Place::Any)]);
        }
        if let Err(woken) = commit
        {
            self.th(me).saved = true;
            if !woken
            {
                self.refuse(me)?;
            }
        }
        Ok(())
    }

    /// Reserve the blocked thread `to` for this CPU's switch, as one outcome.
    pub fn pass(&mut self, to: T, next: Do)
    {
        if self.th(to).run != Run::Blocked || self.th(to).marked
        {
            return;
        }
        let here = small(self.cpu);
        let pins = self.model.keeps(Rule::PinToSwitch);
        self.either(|s| {
            let th = s.th(to);
            if !pins
            {
                th.phase = Phase::Idle;
            }
            th.run = Run::Ready;
            th.wait = Wait::None;
            th.on = here;
            s.then(&[next]);
        });
    }

    /// Drop the call's reference, and switch: with the object's last, the
    /// passed thread is linked before the object is ended.
    pub fn finish(&mut self, passed: T)
    {
        let ep = &self.s.objects[On::Endpoint as usize];
        if self.model.drops(On::Endpoint) && ep.refs == 1 && !ep.capability
        {
            self.then(&[Do::Schedule(Switch::Park, None)]);
            self.unpin(On::Endpoint);
            self.then(&[Do::LinkPassed(passed)]);
        }
        else
        {
            self.unpin(On::Endpoint);
            self.then(&[Do::Schedule(Switch::Park, Some(passed))]);
        }
    }

    // ── A receive, and a reply ───────────────────────────────────────────────

    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "`step` routes each kind of step to one function"
    )]
    pub fn serve(&mut self, step: Do) -> Result<bool, Broken>
    {
        let me = self.me();
        match step
        {
            Do::LetGo =>
            {
                if let Some(caller) = self.th(me).owes.take()
                {
                    self.off_link(caller, Taken::Dropped);
                }
            }
            Do::Seek(for_ticks, answered) => return self.seek(me, for_ticks, answered),
            Do::ParkReceive(answered) => match self.commit(me, Wait::At(Queue::Receive))
            {
                Ok(()) => self.receive_parked(answered),
                Err(woken) =>
                {
                    self.th(me).saved = true;
                    self.receive_refused(answered);
                    if !woken
                    {
                        self.refuse(me)?;
                    }
                }
            },
            Do::TryReceive => return self.try_receive(ALL),
            Do::Rebind(caller, answered) => self.receive(me, caller, answered)?,
            Do::Answer(receives) => match self.s.threads[usize::from(me)].owes
            {
                Some(caller) if !self.model.keeps(Rule::ClaimBeforeUse) =>
                {
                    self.then(&[Do::UseUnclaimed(caller), Do::Claim(receives)]);
                }
                _ => self.answer(me, receives)?,
            },
            Do::Claim(receives) => self.answer(me, receives)?,
            Do::UseUnclaimed(caller) =>
            {
                if self.th(caller).run == Run::Freed
                {
                    return Err(Broken::Freed);
                }
            }
            Do::Ended(caller, told) =>
            {
                self.drop_deadline(caller);
                self.tell(caller, told)?;
            }
            Do::WakeCaller(caller) =>
            {
                self.pass(caller, Do::Schedule(Switch::Park, Some(caller)));
                self.then(&[
                    Do::Wake(caller, Place::Any),
                    Do::Schedule(Switch::Park, None),
                ]);
            }
            Do::MayYield =>
            {
                self.either(|s| s.then(&[Do::Schedule(Switch::Yield, None)]));
            }
            _ => unreachable!("no step of a server"),
        }
        Ok(true)
    }

    /// The server parked: it wakes the caller it answered, and switches.
    pub fn receive_parked(&mut self, answered: Option<T>)
    {
        let switch = answered.map_or(Do::Schedule(Switch::Park, None), Do::WakeCaller);
        self.then(&[Do::Unpin(On::Endpoint), switch, Do::Take]);
    }

    pub fn receive_refused(&mut self, answered: Option<T>)
    {
        self.then(&[
            Do::Unpin(On::Endpoint),
            Do::Schedule(Switch::Park, None),
            Do::Take,
        ]);
        if let Some(caller) = answered
        {
            self.then(&[Do::Wake(caller, Place::Any)]);
        }
    }

    /// End a receive that does not park.
    pub fn receive_told(&mut self, answered: Option<T>, told: Told)
    {
        self.then(&[Do::Say(told)]);
        if let Some(caller) = answered
        {
            self.then(&[Do::Wake(caller, Place::Any), Do::MayYield]);
        }
        self.then(&[Do::Unpin(On::Endpoint)]);
    }

    pub fn refused(&self) -> Option<Told>
    {
        if !self.s.receivers
        {
            Some(Told::NoReceiver)
        }
        else if self.s.closed
        {
            Some(Told::Interrupted)
        }
        else
        {
            None
        }
    }

    /// Take a caller of the queue, or link as a receiver.
    pub fn seek(&mut self, me: T, for_ticks: u8, answered: Option<T>) -> Result<bool, Broken>
    {
        if self.s.objects[On::Endpoint as usize].freed
        {
            return Err(Broken::Freed);
        }
        if let Some(told) = self.refused()
        {
            self.receive_told(answered, told);
            return Ok(true);
        }
        let past = self.seek_past(me, for_ticks, answered)?;
        if self.take_callers(answered)? || past
        {
            return Ok(false);
        }
        self.link(me, Queue::Receive, for_ticks)?;
        self.then(&[Do::ParkReceive(answered)]);
        Ok(true)
    }

    /// Link `me`, which runs on, in `queue`: its wait is there to end from now on.
    pub fn link(&mut self, me: T, queue: Queue, for_ticks: u8) -> Step
    {
        self.arm(me, for_ticks)?;
        let th = self.th(me);
        th.saved = false;
        th.listed = th.deadline != 0;
        th.wait = Wait::At(queue);
        th.linked = Some(queue);
        Ok(())
    }

    /// Take each queued caller off the queue, as one outcome each. False when
    /// there is none.
    pub fn take_callers(&mut self, answered: Option<T>) -> Result<bool, Broken>
    {
        let callers = self.waiting(Queue::Send);
        for &caller in &callers
        {
            let before = self.s;
            if self.model.keeps(Rule::BindInHold)
            {
                let me = self.me();
                self.receive(me, caller, answered)?;
            }
            else
            {
                self.th(caller).linked = None;
                self.then(&[Do::Rebind(caller, answered)]);
            }
            self.done();
            self.s = before;
        }
        Ok(!callers.is_empty())
    }

    /// Bind `caller` to the server `me`, which has its call, and goes on.
    pub fn receive(&mut self, me: T, caller: T, answered: Option<T>) -> Step
    {
        if self.th(caller).run == Run::Freed
        {
            return Err(Broken::Freed);
        }
        let displaced = self.bind(me, caller);
        let label = self.label(caller);
        self.receive_told(answered, Told::Call(label));
        if let Some(displaced) = displaced
        {
            self.off_link(displaced, Taken::Dropped);
        }
        Ok(())
    }

    /// Have `caller`, off its queue, wait for the reply of `server`. The caller
    /// it displaces, if any.
    pub fn bind(&mut self, server: T, caller: T) -> Option<T>
    {
        let th = self.th(caller);
        th.linked = None;
        th.wait = Wait::Reply(Some(server));
        th.lent = true;
        th.bound = true;
        self.th(server).owes.replace(caller)
    }

    /// Poll the queue of callers: `seen` are those it has still to look at.
    pub fn try_receive(&mut self, seen: u8) -> Result<bool, Broken>
    {
        if let Some(told) = self.refused()
        {
            self.receive_told(None, told);
            return Ok(true);
        }
        let past = self.take_off(Queue::Send, seen, |s, rest| {
            s.then(&[Do::Past(Queue::Send, rest)]);
            Ok(())
        })?;
        if self.take_callers(None)? || past
        {
            return Ok(false);
        }
        self.receive_told(None, Told::Empty);
        Ok(true)
    }

    /// Claim the caller this thread owes a reply, and answer it. `receives`
    /// says that the act then receives, for that many ticks.
    pub fn answer(&mut self, me: T, receives: Option<u8>) -> Step
    {
        let Some(caller) = self.th(me).owes.take()
        else
        {
            self.no_caller(receives);
            return Ok(());
        };
        let label = self.th(me).answer.take().ok_or(Broken::ForeignResult)?;
        if label != self.label(caller)
        {
            return Err(Broken::ForeignResult);
        }
        self.off_link(caller, Taken::Answered(label, receives));
        Ok(())
    }
}
