// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/wait_protocol/model/word.rs

//! How a wait ends: by one exchange on a word of its thread, apart from the
//! queue that links the thread.
//!
//! An event at the source makes the exchange under the source's lock and takes
//! the thread off the queue in the same hold; any other event makes it with no
//! lock of the source. Who made it then takes the thread off the queue, but a
//! timer leaves that to the thread. So a queue holds threads whose wait is over.
//! One hold takes [`PAST`] of them off, and an event that finds more leaves what
//! it brought at the object first, where a thread that comes takes it in place of
//! a link. It then has only the threads to look at that were there when it came.

use super::super::stand::{On, Told};
use super::{
    Aim, Broken, CPUS, Do, LATE, Mode, Owed, Partner, Phase, Place, Queue, Rule, Run, Step, Switch,
    T, THREADS, TRIES, Taken, Taking, Thread, Wait, Whose, small, takes,
};

/// The most waits that are over one hold takes off a queue: the least, for the
/// kernel's own bound.
const PAST: usize = 1;

/// Every thread, as the threads an event has still to look at.
pub const ALL: u8 = u8::MAX;

const fn bit(at: T) -> u8
{
    1 << at
}

impl Taking<'_>
{
    /// The threads of `queue` whose wait an event at the source may end.
    pub fn waiting(&self, queue: Queue) -> Vec<T>
    {
        let mut waiters = self.s.linked(queue);
        waiters.retain(|&at| {
            let th = &self.s.threads[usize::from(at)];
            th.phase == Phase::Waiting && !th.held
        });
        waiters
    }

    /// Whether `at`, its wait over, is still in a queue or in a server's hand.
    pub fn must_quit(&self, at: T) -> bool
    {
        let th = &self.s.threads[usize::from(at)];
        th.linked.is_some() && self.model.keeps(Rule::QuitBeforeNext)
            || th.bound && self.model.keeps(Rule::AwaitServer)
    }

    /// A server took `caller` off its reply link.
    pub fn off_link(&mut self, caller: T, taken: Taken)
    {
        let own = Do::Own(caller, self.th(caller).number, taken);
        self.then(&[own]);
    }

    /// The server that `caller` waits for.
    fn server_of(&self, caller: T) -> T
    {
        match self.s.threads[usize::from(caller)].wait
        {
            Wait::Reply(Some(server)) => server,
            Wait::None | Wait::At(_) | Wait::Reply(None) => caller,
        }
    }

    /// What a server that ended the wait of `caller` does next.
    fn end_call(&mut self, caller: T, taken: Taken)
    {
        let dropped = Do::Ended(caller, self.unanswered(caller));
        match taken
        {
            Taken::Answered(label, None) => self.then(&[
                Do::Ended(caller, Told::Reply(label)),
                Do::Wake(caller, Place::Any),
                Do::MayYield,
                Do::Say(Told::Done),
            ]),
            Taken::Answered(label, Some(for_ticks)) => self.then(&[
                Do::Ended(caller, Told::Reply(label)),
                Do::Seek(for_ticks, Some(caller)),
            ]),
            Taken::Dropped => self.then(&[dropped, Do::Wake(caller, Place::Any)]),
            Taken::Orphaned => self.then(&[dropped, Do::Wake(caller, Place::Elsewhere)]),
        }
    }

    /// The server has no caller to answer.
    pub fn no_caller(&mut self, receives: Option<u8>)
    {
        self.then(&[Do::Say(Told::Empty)]);
        if receives.is_some()
        {
            self.then(&[Do::Unpin(On::Endpoint)]);
        }
    }

    // ── Waits that are over, in a queue ──────────────────────────────────────

    /// The threads of `queue` and `seen` whose wait is over, and which another
    /// may take off it.
    pub fn over(&self, queue: Queue, seen: u8) -> Vec<T>
    {
        let spares = self.model.keeps(Rule::SpareLeaving);
        let mut over = self.s.linked(queue);
        over.retain(|&at| {
            let th = &self.s.threads[usize::from(at)];
            th.phase != Phase::Waiting && seen & bit(at) != 0 && !th.held && !(th.leaving && spares)
        });
        over
    }

    /// Take a wait that is over off `queue`, as one outcome each, and `go_on`
    /// with the threads still to look at. False when there is none to take off. One
    /// that is not in `seen` was linked after the event came: a thread can be
    /// linked again before each further hold, so an event that goes past such a one
    /// has no end.
    pub fn take_off(
        &mut self,
        queue: Queue,
        seen: u8,
        go_on: impl Fn(&mut Self, u8) -> Step,
    ) -> Result<bool, Broken>
    {
        let stops = self.model.keeps(Rule::StopAtLater);
        let over = self.over(queue, if stops { seen } else { ALL });
        if over.iter().any(|&at| seen & bit(at) == 0)
        {
            return Err(Broken::Unbounded);
        }
        if over.len() > PAST && !self.model.keeps(Rule::PastInTurns)
        {
            return Err(Broken::Unbounded);
        }
        let here: u8 = self.s.linked(queue).into_iter().map(bit).sum();
        // A thread that is about to leave takes one of the places of the hold too, so
        // an event that meets one first may go on in another hold with all it has to
        // look at.
        let leaves = |at: T| self.s.threads[usize::from(at)].leaving && seen & bit(at) != 0;
        if self.model.keeps(Rule::SpareLeaving)
            && (seen & here).count_ones() > 1
            && self.s.linked(queue).into_iter().any(leaves)
        {
            let before = self.s;
            go_on(self, seen & here)?;
            self.done();
            self.s = before;
        }
        for &at in &over
        {
            let before = self.s;
            self.th(at).linked = None;
            go_on(self, seen & here & !bit(at))?;
            self.done();
            self.s = before;
        }
        Ok(!over.is_empty())
    }

    /// Give what is at the object to a thread of `queue` and `seen` that waits,
    /// or go on past one whose wait is over. With neither, what is there is for
    /// the wait set.
    pub fn past(&mut self, queue: Queue, seen: u8) -> Result<bool, Broken>
    {
        if queue == Queue::Send
        {
            return self.try_receive(seen);
        }
        let left = !self.offers(queue.on()).is_empty();
        let through = self.go_past(queue, seen, |rest| Do::Past(queue, rest))?;
        if through && left
        {
            return self.ring(queue.on());
        }
        Ok(through)
    }

    /// The same for a member of the wait set, which holds no reference on the
    /// set: the set's end takes the member's name for it away first, under the
    /// member's lock.
    pub fn past_in_set(&mut self, member: On, seen: u8) -> Result<bool, Broken>
    {
        if !self.s.objects[member as usize].member && self.model.keeps(Rule::RereadSet)
        {
            return Ok(true);
        }
        if member == On::Endpoint && !self.waits_for_server()
        {
            return Ok(true);
        }
        self.go_past(Queue::WaitSet, seen, |rest| Do::PastInSet(member, rest))
    }

    /// Whether this caller, which is queued, still waits for a server that can come.
    fn waits_for_server(&mut self) -> bool
    {
        let receivers = self.s.receivers;
        let me = self.me();
        let th = self.th(me);
        receivers && th.phase == Phase::Waiting && th.linked == Some(Queue::Send)
    }

    /// One hold of the way past the threads of `queue` and `seen`, and the step
    /// that goes on. True when nothing is left to do here.
    fn go_past(
        &mut self,
        queue: Queue,
        seen: u8,
        on_with: impl Fn(u8) -> Do,
    ) -> Result<bool, Broken>
    {
        let on = queue.on();
        if self.s.objects[on as usize].freed
        {
            return Err(Broken::Freed);
        }
        let offers = self.offers(on);
        if offers.is_empty()
        {
            return Ok(true);
        }
        let mut given = false;
        for at in self.waiting(queue)
        {
            for &(left, told) in offers.iter().filter(|_| seen & bit(at) != 0)
            {
                let before = self.s;
                self.s.objects[on as usize].level = left;
                self.release(at, told)?;
                if let Do::PastInSet(member, _) = on_with(0)
                {
                    self.owe_at_set(member, at)?;
                }
                else
                {
                    self.then(&[Do::Wake(at, Place::Any)]);
                }
                self.done();
                self.s = before;
                given = true;
            }
        }
        let past = self.take_off(queue, seen, |s, rest| s.go_on_with(on_with(rest)))?;
        Ok(!given && !past)
    }

    /// The event goes on with `step` after this hold. That of an interrupt is
    /// left to the CPU, on whose list the object is once: a CPU that has it there
    /// starts again for a further interrupt once it is through.
    fn go_on_with(&mut self, step: Do) -> Step
    {
        if self.whose == Whose::Thread
        {
            self.then(&[step]);
            return Ok(());
        }
        let interrupt = self.whose == Whose::Interrupt;
        if self.s.listed_late && interrupt
        {
            return Ok(());
        }
        self.s.listed_late = false;
        if let Some(owed) = &mut self.s.owed
        {
            if interrupt && !self.model.keeps(Rule::FinishOneRound)
            {
                return Err(Broken::Unbounded);
            }
            owed.again = true;
            if !interrupt
            {
                (owed.step, owed.later) = (step, false);
            }
            return Ok(());
        }
        let on = On::Notification;
        self.s.objects[on as usize].refs += u8::from(self.model.drops(on));
        self.s.owed = Some(Owed {
            cpu: small(self.cpu),
            step,
            again: false,
            later: false,
        });
        Ok(())
    }

    /// One hold of the event this CPU owes. The object leaves the list, with the
    /// list's reference, and is on it again in the same hold if the event is not
    /// over. It stays there for an interrupt that came since.
    pub fn go_on(&mut self) -> Step
    {
        let owed = self.s.owed.take().expect("an event is owed");
        let step = owed.step;
        self.whose = Whose::Owed;
        if owed.again
        {
            self.s.owed = Some(Owed {
                step: Do::Past(Queue::Notification, ALL),
                again: false,
                later: true,
                ..owed
            });
        }
        else
        {
            self.then(&[Do::Unpin(On::Notification)]);
        }
        if !self.model.keeps(Rule::UnlistInHold)
        {
            self.s.listed_late = true;
            self.then(&[Do::Unlist]);
        }
        if self.word_step(step)?
        {
            self.done();
        }
        Ok(())
    }

    /// A post that finds a wait that is over leaves its entry, and goes on.
    pub fn post_past(&mut self, entry: u8) -> Result<bool, Broken>
    {
        let offers = self.model.keeps(Rule::OfferFirst);
        self.take_off(Queue::Events, ALL, |s, rest| {
            if offers
            {
                s.s.objects[Queue::Events.on() as usize].level |= bit(entry);
                s.then(&[Do::Past(Queue::Events, rest)]);
            }
            else
            {
                s.then(&[Do::PostLate(entry, rest)]);
            }
            Ok(())
        })
    }

    /// A post that finds a thread that waits hands it an entry, as one outcome each:
    /// one that is at the queue, with the post's own left in its place, or the
    /// post's own when none is. False when no thread waits.
    pub fn post_one(&mut self, entry: u8) -> Result<bool, Broken>
    {
        let (queue, on) = (Queue::Events, Queue::Events.on() as usize);
        let offers = self.offers(queue.on());
        if offers.is_empty()
        {
            return self.release_one(queue, Told::Entry(u16::from(entry)), &[]);
        }
        let waiters = self.waiting(queue);
        for &at in &waiters
        {
            for &(left, told) in &offers
            {
                let before = self.s;
                self.s.objects[on].level = left | bit(entry);
                self.release(at, told)?;
                self.then(&[Do::Wake(at, Place::Any)]);
                self.done();
                self.s = before;
            }
        }
        Ok(!waiters.is_empty())
    }

    fn post_late(&mut self, entry: u8, seen: u8) -> Result<bool, Broken>
    {
        if self.s.objects[Queue::Events.on() as usize].freed
        {
            return Err(Broken::Freed);
        }
        let past = self.take_off(Queue::Events, seen, |s, rest| {
            s.then(&[Do::PostLate(entry, rest)]);
            Ok(())
        })?;
        if !past
        {
            let on = Queue::Events.on();
            self.s.objects[on as usize].level |= bit(entry);
            return self.ring(on);
        }
        Ok(false)
    }

    /// Whether the event queue has no room for an entry.
    pub fn is_full(&self) -> bool
    {
        let level = self.s.objects[Queue::Events.on() as usize].level;
        level.count_ones() >= self.model.room
    }

    /// The same for a post that found no room, so that its entry cannot be at
    /// the queue first. A thread that waits takes one that is there and makes
    /// room, and with none left the queue is full. Once there is room it leaves
    /// its entry, and starts again: a thread may have come while none was there.
    pub fn post_full(&mut self, entry: u8, seen: u8) -> Result<bool, Broken>
    {
        let (queue, on) = (Queue::Events, Queue::Events.on() as usize);
        if self.s.objects[on].freed
        {
            return Err(Broken::Freed);
        }
        if !self.is_full()
        {
            self.s.objects[on].level |= bit(entry);
            let again = self.model.keeps(Rule::StartAgain);
            self.then(&[Do::Past(queue, if again { ALL } else { seen })]);
            return Ok(true);
        }
        let mut given = false;
        for at in self.waiting(queue)
        {
            for (left, told) in self.offers(queue.on())
            {
                if seen & bit(at) == 0
                {
                    continue;
                }
                let before = self.s;
                self.s.objects[on].level = left | bit(entry);
                self.release(at, told)?;
                self.then(&[Do::Wake(at, Place::Any), Do::Past(queue, seen & !bit(at))]);
                self.done();
                self.s = before;
                given = true;
            }
        }
        let past = self.take_off(queue, seen, |s, rest| {
            s.then(&[Do::PostFull(entry, rest)]);
            Ok(())
        })?;
        if given || past
        {
            return Ok(false);
        }
        self.refuse_post()
    }

    /// The post ends without its entry: no thread waits for one.
    pub fn refuse_post(&mut self) -> Result<bool, Broken>
    {
        if !self.waiting(Queue::Events).is_empty()
        {
            return Err(Broken::Missed);
        }
        let me = self.me();
        // In the place of its last two steps, which say that it is done.
        self.th(me).todo.pop();
        self.th(me).todo.pop();
        self.then(&[Do::Unpin(On::EventQueue), Do::Say(Told::Full)]);
        Ok(true)
    }

    // ── An exchange a step after its thread was found ────────────────────────

    /// Without `ClaimInHold`: find each thread of `queue` that waits, as one
    /// outcome each, for a claim in another hold. False when it is kept, or
    /// there is none.
    pub fn strike_later(&mut self, queue: Queue, aim: Aim) -> bool
    {
        if self.model.keeps(Rule::ClaimInHold)
        {
            return false;
        }
        let waiters = self.waiting(queue);
        for &at in &waiters
        {
            self.either(|s| {
                let number = s.th(at).number;
                s.then(&[Do::Strike(at, number, aim)]);
            });
        }
        !waiters.is_empty()
    }

    /// End the wait of `at`, found a step before in the wait `number`. With the
    /// wait over, the claimant looks again, or has nothing to do.
    fn strike(&mut self, at: T, number: u8, aim: Aim) -> Step
    {
        let live = self.is_live(at, number)?;
        match aim
        {
            Aim::Slot(for_ticks) =>
            {
                let th = self.th(at);
                th.held = false;
                if live
                {
                    th.linked = None;
                    self.claim(at)?;
                    self.go_bind(at, for_ticks);
                    return Ok(());
                }
                // Who is about to take it off finds it there.
                if !th.leaving
                {
                    th.linked = None;
                }
                self.then(&[Do::Call(for_ticks)]);
            }
            Aim::Announce if live =>
            {
                let bits = core::mem::take(&mut self.s.objects[On::Notification as usize].level);
                if bits != 0
                {
                    self.release(at, Told::Bits(u16::from(bits)))?;
                    self.then(&[Do::Wake(at, Place::Any)]);
                }
            }
            Aim::Announce => self.then(&[Do::Announce]),
            Aim::Post(entry) if live =>
            {
                self.release(at, Told::Entry(u16::from(entry)))?;
                self.then(&[Do::Wake(at, Place::Any)]);
            }
            Aim::Post(entry) => self.then(&[Do::Post(entry)]),
            Aim::Time if live => self.time_out(at)?,
            Aim::Outside(mode) =>
            {
                if live
                {
                    self.end_outside(at, mode)?;
                }
                if mode == Mode::Kill
                {
                    self.exit(at);
                }
            }
            Aim::Time =>
            {}
        }
        Ok(())
    }

    /// Whether the exchange on the word of `at` ends its wait, which has to be
    /// the one the claimant came for: `number`.
    fn is_live(&mut self, at: T, number: u8) -> Result<bool, Broken>
    {
        let th = self.th(at);
        if th.run == Run::Freed
        {
            return Err(Broken::Freed);
        }
        let live = th.phase == Phase::Waiting;
        if live && th.number != number
        {
            return Err(Broken::WrongWait);
        }
        Ok(live)
    }

    /// A call that finds a receive that is over queues its caller, and goes on.
    pub fn call_past(&mut self, me: T, for_ticks: u8) -> Result<bool, Broken>
    {
        self.take_off(Queue::Receive, ALL, |s, rest| {
            s.link(me, Queue::Send, for_ticks)?;
            s.th(me).seen = rest;
            s.then(&[Do::Meet(Partner::Server)]);
            Ok(())
        })
    }

    /// A receive that finds a call that is over queues its server, and goes on.
    pub fn seek_past(&mut self, me: T, for_ticks: u8, answered: Option<T>) -> Result<bool, Broken>
    {
        self.take_off(Queue::Send, ALL, |s, rest| {
            s.link(me, Queue::Receive, for_ticks)?;
            s.th(me).seen = rest;
            s.then(&[Do::Meet(Partner::Caller(answered))]);
            Ok(())
        })
    }

    /// This thread is linked at the endpoint, and runs. While no event has ended
    /// its wait or taken its call, and the endpoint has receivers, give it a partner
    /// of the threads it has still to look at, or go on past one whose wait is over.
    /// With a partner, or with none left, it goes on as one whose first hold found
    /// that.
    fn meet(&mut self, partner: Partner) -> Result<bool, Broken>
    {
        let me = self.me();
        let th = *self.th(me);
        let (commit, other) = match partner
        {
            Partner::Server => (Do::CommitQueued, Queue::Receive),
            Partner::Caller(answered) => (Do::ParkReceive(answered), Queue::Send),
        };
        if !self.s.receivers || th.linked.is_none() || th.phase != Phase::Waiting
        {
            self.then(&[commit]);
            return Ok(true);
        }
        let mut met = false;
        for at in self.waiting(other)
        {
            if th.seen & bit(at) == 0
            {
                continue;
            }
            let before = self.s;
            match partner
            {
                Partner::Server =>
                {
                    self.claim(at)?;
                    self.th(at).linked = None;
                    let ticks = self.take_back(me)?;
                    self.go_bind(at, ticks);
                }
                Partner::Caller(answered) =>
                {
                    self.take_back(me)?;
                    self.receive(me, at, answered)?;
                }
            }
            self.done();
            self.s = before;
            met = true;
        }
        let past = self.take_off(other, th.seen, |s, rest| {
            s.th(me).seen = rest;
            s.then(&[Do::Meet(partner)]);
            Ok(())
        })?;
        if met || past
        {
            return Ok(false);
        }
        if partner == Partner::Server
        {
            return self.stay_queued(me);
        }
        self.then(&[commit]);
        Ok(true)
    }

    /// This thread ends its own wait, which it has yet to commit, and leaves the
    /// queue. The ticks that were left of it, 0 for a wait without an end.
    fn take_back(&mut self, me: T) -> Result<u8, Broken>
    {
        let now = self.s.cpus[self.cpu].now;
        self.claim_unwoken(me)?;
        let th = self.th(me);
        let left = th.deadline.saturating_sub(now);
        th.linked = None;
        th.wait = Wait::None;
        th.saved = true;
        self.drop_deadline(me);
        Ok(left)
    }

    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "`step` routes each kind of step to one function"
    )]
    pub fn word_step(&mut self, step: Do) -> Result<bool, Broken>
    {
        if step.is_window() && !self.masked
        {
            // The timer has only the wait of this thread to end.
            let me = self.me();
            if self.th(me).listed
            {
                self.may_tick(step);
            }
            else
            {
                self.may_interrupt(step);
            }
        }
        match step
        {
            Do::Past(queue, seen) => return self.past(queue, seen),
            Do::PastInSet(member, seen) =>
            {
                let over = self.past_in_set(member, seen)?;
                if over && member == On::Endpoint
                {
                    self.commit_queued(self.me(), None)?;
                }
                return Ok(over);
            }
            Do::PostLate(entry, seen) => return self.post_late(entry, seen),
            Do::PostFull(entry, seen) => return self.post_full(entry, seen),
            Do::Unlist => self.s.listed_late = false,
            Do::Meet(partner) => return self.meet(partner),
            Do::Own(caller, number, taken) => self.own(caller, number, taken)?,
            Do::Strike(at, number, aim) => self.strike(at, number, aim)?,
            Do::Recall(at) => self.recall(at)?,
            Do::Quit(at) =>
            {
                let awaits = self.model.keeps(Rule::AwaitServer);
                let th = self.th(at);
                if th.leaving
                {
                    return Ok(false);
                }
                let bound = th.bound;
                if !self.leave_queue(at)
                {
                    return Ok(!(bound && awaits));
                }
            }
            Do::LeaveQueue(at, queue) =>
            {
                if self.s.objects[queue.on() as usize].freed
                {
                    return Err(Broken::Freed);
                }
                if !self.model.keeps(Rule::WaitInTurn)
                {
                    self.then(&[Do::TryLeave(at, queue, 1)]);
                    return Ok(true);
                }
                return Ok(self.take_away(at));
            }
            Do::TryLeave(at, queue, tries) =>
            {
                if self.source_busy()
                {
                    if tries > TRIES
                    {
                        return Err(Broken::Unbounded);
                    }
                    self.either(|s| s.then(&[Do::TryLeave(at, queue, tries + 1)]));
                }
                return Ok(self.take_away(at));
            }
            _ => unreachable!("no step of a wait's end by the word"),
        }
        Ok(true)
    }

    /// End the wait of a caller this server has in hand, or let it go when
    /// another event ended it. Then the caller's name for the server goes first,
    /// under the caller's lock, since the one that ended the wait goes by that
    /// name to take the caller back. Letting it go is the last touch of it.
    fn own(&mut self, caller: T, number: u8, taken: Taken) -> Step
    {
        let live = self.is_live(caller, number)?;
        let named = matches!(self.th(caller).wait, Wait::Reply(Some(_)));
        if !live && named && self.model.keeps(Rule::UnbindServer)
        {
            let server = self.server_of(caller);
            self.then(&[Do::Unbind(caller, server), Do::Own(caller, number, taken)]);
            return Ok(());
        }
        let th = self.th(caller);
        th.bound = false;
        th.lent = false;
        if live
        {
            self.claim(caller)?;
            self.end_call(caller, taken);
        }
        else if let Taken::Answered(_, receives) = taken
        {
            self.no_caller(receives);
        }
        Ok(())
    }

    /// Take `at`, whose wait is over, off its queue, unless a call has its record
    /// in hand: then not yet.
    fn take_away(&mut self, at: T) -> bool
    {
        let awaits = self.model.keeps(Rule::AwaitRecord);
        let th = self.th(at);
        if th.held && awaits
        {
            return false;
        }
        th.linked = None;
        th.leaving = false;
        true
    }

    /// Mark that `at`, whose wait is over, goes to leave its queue: it does so
    /// next, or who ended its wait does it for it. False when it is in none.
    pub fn leave_queue(&mut self, at: T) -> bool
    {
        let th = self.th(at);
        let Some(queue) = th.linked
        else
        {
            return false;
        };
        th.leaving = true;
        self.then(&[Do::LeaveQueue(at, queue)]);
        true
    }

    /// Under the lock of the caller whose wait is over: take its turn back, and take it off
    /// the reply link unless its server has.
    fn recall(&mut self, at: T) -> Step
    {
        let Wait::Reply(Some(server)) = self.th(at).wait
        else
        {
            return Ok(());
        };
        if self.th(server).run == Run::Freed
        {
            return Err(Broken::Freed);
        }
        self.th(at).lent = false;
        if self.th(server).owes == Some(at)
        {
            self.th(server).owes = None;
            self.th(at).bound = false;
        }
        Ok(())
    }

    /// Whether another CPU may hold a source's lock, or the object's own thread
    /// keeps it busy.
    fn source_busy(&self) -> bool
    {
        (0..CPUS)
            .filter(|&cpu| cpu != self.cpu)
            .filter_map(|cpu| self.s.next_of(cpu))
            .any(|step| takes(step).is_some() || step == Do::Hog)
    }

    /// Take the due deadlines off this CPU's list, and end each wait that no
    /// event has ended.
    pub fn pop(&mut self) -> Step
    {
        let now = self.s.cpus[self.cpu].now;
        for at in 0..small(THREADS)
        {
            let cpu = self.cpu;
            let th = self.th(at);
            if !th.listed || usize::from(th.timer) != cpu || th.deadline > now
            {
                continue;
            }
            let late = th.deadline + LATE < now;
            if !self.model.keeps(Rule::TimerTakesNoLock) && self.source_busy()
            {
                if late
                {
                    return Err(Broken::Unbounded);
                }
                // The lock is busy: again at the next tick.
                continue;
            }
            self.drop_deadline(at);
            let Thread { phase, number, .. } = *self.th(at);
            if phase != Phase::Waiting
            {
                continue;
            }
            if self.model.keeps(Rule::ClaimInHold)
            {
                self.time_out(at)?;
            }
            else
            {
                self.then(&[Do::Strike(at, number, Aim::Time)]);
            }
        }
        Ok(())
    }

    /// The timer ends the wait of `at`.
    fn time_out(&mut self, at: T) -> Step
    {
        let told = if self.th(at).wait == Wait::None
        {
            Told::Done
        }
        else
        {
            Told::TimedOut
        };
        self.claim(at)?;
        self.tell(at, told)?;
        self.then(&[Do::Recall(at), Do::Wake(at, Place::Any)]);
        Ok(())
    }

    /// The end of `at`: its wait ends and it is marked as exited in one hold of
    /// its lock.
    pub fn kill(&mut self, at: T) -> Step
    {
        self.tear_down(at);
        if !self.model.keeps(Rule::CancelBeforeExit) || !self.cancel(at, Mode::Kill)?
        {
            self.exit(at);
        }
        Ok(())
    }

    /// End the wait of `at` under its own lock, unless an event has. Whether
    /// the claim is left to another step.
    pub fn cancel(&mut self, at: T, mode: Mode) -> Result<bool, Broken>
    {
        let spares = self.model.keeps(Rule::UpcallSparesCalls);
        let th = self.th(at);
        if th.run == Run::Freed
        {
            return Err(Broken::Freed);
        }
        let call = matches!(th.wait, Wait::At(Queue::Send) | Wait::Reply(_));
        let upcall = mode == Mode::Upcall;
        if th.run != Run::Blocked
            || th.phase != Phase::Waiting
            || upcall && (!th.upcall || spares && call)
        {
            return Ok(false);
        }
        if upcall && call
        {
            return Err(Broken::CutCall);
        }
        let number = th.number;
        if !self.model.keeps(Rule::ClaimInHold)
        {
            self.then(&[Do::Strike(at, number, Aim::Outside(mode))]);
            return Ok(true);
        }
        self.end_outside(at, mode)?;
        Ok(false)
    }

    /// End the wait of `at`, and go to take the thread off what it waits at.
    fn end_outside(&mut self, at: T, mode: Mode) -> Step
    {
        let goes_on = mode != Mode::Kill;
        if goes_on
        {
            self.claim(at)?;
        }
        else
        {
            self.claim_unwoken(at)?;
        }
        if self.model.keeps(Rule::CancelTells)
        {
            self.tell(at, Told::Interrupted)?;
        }
        self.drop_deadline(at);
        if goes_on
        {
            self.then(&[Do::Wake(at, Place::Any)]);
        }
        if self.model.keeps(Rule::OutsiderQuits)
        {
            // For a server that has it in hand.
            self.then(&[Do::Quit(at)]);
            self.leave_queue(at);
        }
        self.then(&[Do::Recall(at)]);
        Ok(())
    }

    /// Whether a thread is about to leave one of these `queues` of an object
    /// that ends, or a call has yet to let its record there go.
    pub fn leaves(&self, queues: &[Queue]) -> bool
    {
        self.s
            .threads
            .iter()
            .any(|th| (th.leaving || th.held) && th.linked.is_some_and(|q| queues.contains(&q)))
    }
}
