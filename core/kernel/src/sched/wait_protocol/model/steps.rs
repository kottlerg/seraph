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
            | Do::UndoCall(_)
            | Do::Copy(_)
            | Do::HandOver(_)
            | Do::Finish(_) => self.call_step(step),
            Do::LetGo
            | Do::Seek(..)
            | Do::ParkReceive(_)
            | Do::Withdraw(_)
            | Do::ParkClaimed(_)
            | Do::TryReceive
            | Do::Rebind(..)
            | Do::Answer(_)
            | Do::Claim(_)
            | Do::UseUnclaimed(_)
            | Do::Ended(..)
            | Do::WakeCaller(_)
            | Do::MayYield => self.serve(step),
            Do::Upcall(_)
            | Do::Cancel(..)
            | Do::Draw(..)
            | Do::AtSource(..)
            | Do::AtReply(..)
            | Do::Unexpire(_)
            | Do::Pop => self.end_from_outside(step),
            Do::Kill(_)
            | Do::Exit(..)
            | Do::OffCpu(_)
            | Do::Orphan(_)
            | Do::Unbind(..)
            | Do::Unsleep(_)
            | Do::Unpinned(_)
            | Do::Unexpired(_)
            | Do::Free(_) => self.kill_step(step),
            Do::Own(..)
            | Do::Strike(..)
            | Do::Recall(_)
            | Do::Quit(_)
            | Do::LeaveQueue(..)
            | Do::Past(..)
            | Do::PastInSet(..)
            | Do::PostLate(..)
            | Do::PostFull(..)
            | Do::Unlist
            | Do::Meet => self.word_step(step),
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
        th.pinned = false;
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
    pub fn release_one(
        &mut self,
        queue: Queue,
        told: Told,
        place: Place,
        then: &[Do],
    ) -> Result<bool, Broken>
    {
        let waiters = self.waiting(queue);
        for &at in &waiters
        {
            let before = self.s;
            self.release(at, told)?;
            self.then(then);
            self.then(&[Do::Wake(at, place)]);
            self.done();
            self.s = before;
        }
        Ok(!waiters.is_empty())
    }

    /// What was sent is there to take: tell the wait set of the object.
    /// True when the state goes on as it is.
    pub fn ring(&mut self, on: On) -> Result<bool, Broken>
    {
        let badge = (0..)
            .zip(self.model.scene.members)
            .find_map(|(badge, &m)| (m == on).then_some(badge));
        if let Some(badge) = badge
            && self.s.objects[on as usize].member
        {
            if !self.over(Queue::WaitSet, ALL).is_empty()
            {
                return self.past_in_set(on, ALL);
            }
            // By the word nothing reaches the set through a thread off its queue.
            let place = if !self.model.by_word() && self.model.keeps(Rule::WakeUnderMember)
            {
                Place::UnderMember
            }
            else
            {
                Place::Any
            };
            return Ok(!self.release_one(Queue::WaitSet, Told::Badge(badge), place, &[])?);
        }
        Ok(true)
    }

    /// A wait of `at` begins, in no queue yet, with its deadline `for_ticks`
    /// ticks from now on this CPU's timer.
    pub fn arm(&mut self, at: T, for_ticks: u8) -> Step
    {
        if self.th(at).linked.is_some()
        {
            return Err(Broken::StaleLink);
        }
        let by_word = self.model.by_word();
        let timer = small(self.cpu);
        let now = self.s.cpus[self.cpu].now;
        let th = self.th(at);
        if by_word
        {
            th.number = (th.number | 1) + 1;
            th.unmarked = false;
            th.wait = Wait::None;
        }
        th.phase = Phase::Waiting;
        th.timer = timer;
        th.deadline = if for_ticks == 0 { 0 } else { now + for_ticks };
        Ok(())
    }

    /// Mark `me` as waiting, under its own lock. An error when a wake or a
    /// cancel came first, true for the wake; an upcall is no cancel of a call.
    /// With a claim by the word the wake shows in the phase, and a wait that is
    /// over before that wake blocks for it. An error of false then says that the
    /// wait is live, and is for `me` to end.
    pub fn commit(&mut self, me: T, wait: Wait) -> Result<(), bool>
    {
        let is_call = matches!(wait, Wait::At(Queue::Send) | Wait::Reply(_));
        let spares = is_call && self.model.keeps(Rule::UpcallSparesCalls);
        let by_word = self.model.by_word();
        let th = self.th(me);
        if by_word && (th.phase == Phase::Idle || th.phase == Phase::Ended && th.run == Run::Exited)
        {
            return Err(true);
        }
        if th.run != Run::Running
        {
            return Err(false);
        }
        if th.pending
        {
            th.pending = false;
            return Err(true);
        }
        if th.upcall && !spares && th.phase == Phase::Waiting
        {
            return Err(false);
        }
        th.run = Run::Blocked;
        // A call by the word names its server from the bind on, and a server
        // that ended meanwhile has taken its name off.
        if !by_word || !matches!(wait, Wait::Reply(_))
        {
            th.wait = wait;
        }
        if !by_word
        {
            th.number = (th.number | 1) + 1;
        }
        th.saved = false;
        th.listed = th.deadline != 0;
        Ok(())
    }

    /// `me` ends its own wait, which its commit refused, and goes to leave its
    /// queue. A server that has it in hand it waits for before its next wait.
    pub fn refuse(&mut self, me: T) -> Step
    {
        self.claim_unwoken(me)?;
        self.tell(me, Told::Interrupted)?;
        self.drop_deadline(me);
        self.leave_queue(me);
        self.then(&[Do::Recall(me)]);
        Ok(())
    }

    /// Link `me` in `queue` and mark it as waiting, under the source's lock.
    pub fn park(&mut self, me: T, queue: Queue, for_ticks: u8) -> Result<bool, Broken>
    {
        self.arm(me, for_ticks)?;
        if self.commit(me, Wait::At(queue)).is_ok()
        {
            self.th(me).linked = Some(queue);
            Ok(true)
        }
        else
        {
            self.th(me).deadline = 0;
            self.claim_unwoken(me)?;
            self.tell(me, Told::Interrupted)?;
            Ok(false)
        }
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
        if own.ticks > 0 || own.carried[0].is_some()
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
                if self.model.by_word() && self.s.is_ready(On::Notification)
                {
                    return Ok(!self.strike_later(Queue::Notification, Aim::Announce)
                        && self.past(Queue::Notification, ALL)?);
                }
                let waiters = self.waiting(Queue::Notification);
                if waiters.is_empty()
                {
                    return self.ring(On::Notification);
                }
                let bits = core::mem::take(&mut self.s.objects[On::Notification as usize].level);
                if bits != 0
                {
                    let told = Told::Bits(u16::from(bits));
                    return Ok(!self.release_one(Queue::Notification, told, Place::Any, &[])?);
                }
            }
            Do::Post(entry) =>
            {
                if self.is_full()
                {
                    let goes_past = self.model.by_word() && self.model.keeps(Rule::FullGoesPast);
                    return if goes_past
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
                if self.release_one(
                    Queue::Events,
                    Told::Entry(u16::from(entry)),
                    Place::Any,
                    &[],
                )? || past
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
                    .filter(|&(_, &m)| self.s.objects[m as usize].member && self.s.is_ready(m))
                    .map(|(badge, _)| (0, Told::Badge(badge))),
            ),
            On::Notification | On::Endpoint =>
            {}
        }
        offers
    }

    pub fn look(&mut self, queue: Queue, for_ticks: u8) -> Result<bool, Broken>
    {
        let me = self.me();
        let on = queue.on();
        if self.s.objects[on as usize].freed
        {
            return Err(Broken::Freed);
        }
        if self.take_offered(on)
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

    /// Make a claimed thread ready, under its lock, and link it on any CPU.
    pub fn wake(&mut self, at: T, place: Place) -> Result<bool, Broken>
    {
        let cpus = self.model.scene.cpus;
        let here = self.cpu;
        let by_word = self.model.by_word();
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
            // By the word its commit reads the phase.
            Run::Running => th.pending = !by_word,
            Run::Ready | Run::Stopped | Run::Exited | Run::Freed => th.wait = Wait::None,
            Run::Blocked if th.marked =>
            {
                th.run = Run::Stopped;
                th.marked = false;
                th.wait = Wait::None;
                th.pending = false;
            }
            Run::Blocked =>
            {
                th.run = Run::Ready;
                th.wait = Wait::None;
                th.pending = false;
                th.queued = true;
                for cpu in 0..cpus
                {
                    if self.s.cpus[cpu].stopped
                    {
                        continue;
                    }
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
                let by_word = self.model.by_word();
                self.drop_deadline(server);
                self.arm(me, for_ticks)?;
                let th = self.th(me);
                th.saved = false;
                th.lent = true;
                if by_word
                {
                    th.wait = Wait::Reply(Some(server));
                }
                *(if by_word
                {
                    &mut th.bound
                }
                else
                {
                    &mut th.pinned
                }) = true;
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
                    if !self.model.by_word()
                    {
                        self.then(&[Do::UndoCall(server)]);
                        return Ok(true);
                    }
                    self.th(me).saved = true;
                    if !woken
                    {
                        self.refuse(me)?;
                    }
                }
            },
            Do::UndoCall(server) =>
            {
                if self.th(server).owes == Some(me)
                {
                    self.th(server).owes = None;
                    self.claim_unwoken(me)?;
                    self.tell(me, Told::Interrupted)?;
                    self.drop_deadline(me);
                    let th = self.th(me);
                    th.bound = false;
                    th.lent = false;
                }
                self.th(me).saved = true;
            }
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
            self.then(&[Do::Bind(server, for_ticks)]);
            self.done();
            self.s = before;
            if self.model.by_word()
            {
                // The record of a CPU's slot, with no lock.
                self.either(|s| {
                    let th = s.th(server);
                    th.held = true;
                    let number = th.number;
                    s.then(&[Do::Strike(server, number, Aim::Slot(for_ticks))]);
                });
            }
        }
        if self.call_past(me, for_ticks)? || !servers.is_empty()
        {
            return Ok(false);
        }
        let parked = self.park(me, Queue::Send, for_ticks)?;
        self.then(&[Do::Unpin(ep), Do::Schedule(Switch::Park, None), Do::Take]);
        if parked { self.ring(ep) } else { Ok(true) }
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
            th.pending = false;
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
                    self.off_link(caller, Taken::Dropped)?;
                }
            }
            Do::Seek(for_ticks, answered) => return self.seek(me, for_ticks, answered),
            Do::ParkReceive(answered) => match self.commit(me, Wait::At(Queue::Receive))
            {
                Ok(()) => self.receive_parked(answered),
                // The caller that claimed this thread was as quick as to wake it.
                Err(true) if !self.model.by_word() && self.th(me).linked.is_some() =>
                {
                    return Err(Broken::LateWake);
                }
                Err(true) =>
                {
                    self.th(me).saved = true;
                    self.receive_refused(answered);
                }
                Err(false) if self.model.by_word() =>
                {
                    self.th(me).saved = true;
                    self.receive_refused(answered);
                    self.refuse(me)?;
                }
                Err(false) => self.then(&[Do::Withdraw(answered)]),
            },
            Do::Withdraw(answered) =>
            {
                if self.th(me).linked.take().is_some()
                {
                    self.drop_deadline(me);
                    self.claim_unwoken(me)?;
                    self.tell(me, Told::Interrupted)?;
                    self.th(me).saved = true;
                    self.receive_refused(answered);
                }
                else
                {
                    self.then(&[Do::ParkClaimed(answered)]);
                }
            }
            Do::ParkClaimed(answered) =>
            {
                // The caller that claimed this thread wakes it: it waits for
                // that wake, whatever cancels it.
                if self.commit_claimed(me)
                {
                    self.receive_parked(answered);
                }
                else
                {
                    self.th(me).saved = true;
                    self.receive_refused(answered);
                }
            }
            Do::TryReceive => return self.try_receive(ALL),
            Do::Rebind(caller, seek) => self.rebind(me, caller, seek)?,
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

    /// The commit of a thread a caller claimed: only its wake, or its end,
    /// refuses it.
    pub fn commit_claimed(&mut self, me: T) -> bool
    {
        let upcall = core::mem::take(&mut self.th(me).upcall);
        let parked = self.commit(me, Wait::At(Queue::Receive)).is_ok();
        self.th(me).upcall = upcall;
        parked
    }

    /// The server parked: it wakes the caller it answered, and switches.
    pub fn receive_parked(&mut self, answered: Option<T>)
    {
        let switch = answered.map_or(Do::Schedule(Switch::Park, None), Do::WakeCaller);
        self.then(&[Do::Unpin(On::Endpoint), switch, Do::Take]);
        let me = self.me();
        if self.th(me).seen != 0
        {
            self.then(&[Do::Meet]);
        }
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
        if self.take_callers(Some((for_ticks, answered)))? || past
        {
            return Ok(false);
        }
        self.link_receiver(me, for_ticks, answered)?;
        Ok(true)
    }

    pub fn link_receiver(&mut self, me: T, for_ticks: u8, answered: Option<T>) -> Step
    {
        self.arm(me, for_ticks)?;
        let th = self.th(me);
        th.saved = false;
        th.linked = Some(Queue::Receive);
        self.then(&[Do::ParkReceive(answered)]);
        Ok(())
    }

    /// Take each queued caller off the queue, as one outcome each. False when
    /// there is none.
    pub fn take_callers(&mut self, seek: Option<(u8, Option<T>)>) -> Result<bool, Broken>
    {
        let callers = self.waiting(Queue::Send);
        for &caller in &callers
        {
            let before = self.s;
            if self.model.by_word()
            {
                let me = self.me();
                self.receive(me, caller, seek.and_then(|(_, answered)| answered))?;
            }
            else
            {
                let th = self.th(caller);
                th.linked = None;
                th.pinned = true;
                self.then(&[Do::Rebind(caller, seek)]);
            }
            self.done();
            self.s = before;
        }
        Ok(!callers.is_empty())
    }

    /// Bind `caller`, off the queue, to the server `me`, or let it go when it
    /// no longer waits.
    pub fn rebind(&mut self, me: T, caller: T, seek: Option<(u8, Option<T>)>) -> Step
    {
        let checks = self.model.keeps(Rule::RebindUnderLock);
        let th = self.th(caller);
        if checks && th.run != Run::Blocked
        {
            th.wait = Wait::None;
            self.claim_unwoken(caller)?;
            self.tell(caller, Told::Interrupted)?;
            self.drop_deadline(caller);
            self.then(&[seek.map_or(Do::TryReceive, |(n, answered)| Do::Seek(n, answered))]);
            return Ok(());
        }
        self.receive(me, caller, seek.and_then(|(_, answered)| answered))
    }

    /// Bind `caller` to the server `me`, which has its call, and goes on.
    pub fn receive(&mut self, me: T, caller: T, answered: Option<T>) -> Step
    {
        let displaced = self.bind(me, caller);
        let label = self.label(caller);
        self.receive_told(answered, Told::Call(label));
        displaced.map_or(Ok(()), |displaced| self.off_link(displaced, Taken::Dropped))
    }

    /// Have `caller`, off its queue, wait for the reply of `server`. The caller
    /// it displaces, if any.
    pub fn bind(&mut self, server: T, caller: T) -> Option<T>
    {
        let by_word = self.model.by_word();
        let th = self.th(caller);
        th.linked = None;
        th.wait = Wait::Reply(Some(server));
        th.number |= 1;
        th.lent = true;
        th.bound = by_word;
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
        self.off_link(caller, Taken::Answered(label, receives))
    }
}
