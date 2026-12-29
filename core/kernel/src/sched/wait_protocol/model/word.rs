// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/wait_protocol/model/word.rs

//! The wait protocol with its claim apart from the queues: the design of
//! `core/kernel/docs/wait-protocol.md` § Design Intent, not what the kernel
//! does.
//!
//! One exchange on a word of the thread ends its wait. An event at the source
//! makes it under the source's lock and takes the thread off the queue in the
//! same hold; any other event makes it with no lock of the source. Who made it
//! then takes the thread off the queue, but a timer leaves that to the thread.
//! So a queue holds threads whose wait is over. One hold takes [`PAST`] of them
//! off, and an event that finds more leaves what it brought at the object
//! first, where a thread that comes takes it in place of a link. It then has
//! only the threads to look at that were there when it came.

use super::super::stand::{On, Told};
use super::{
    Broken, Do, Mode, Phase, Place, Queue, Rule, Run, Step, Switch, T, THREADS, Taken, Taking,
    Wait, small,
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
        if self.model.by_word()
        {
            waiters.retain(|&at| self.s.threads[usize::from(at)].phase == Phase::Waiting);
        }
        waiters
    }

    /// Whether `at`, its wait over, is still in a queue or in a server's hand.
    pub fn must_quit(&self, at: T) -> bool
    {
        let th = &self.s.threads[usize::from(at)];
        th.linked.is_some() && self.model.by_word() && self.model.keeps(Rule::QuitBeforeNext)
            || th.bound && self.model.keeps(Rule::AwaitServer)
    }

    /// A server took `caller` off its reply link.
    pub fn off_link(&mut self, caller: T, taken: Taken) -> Step
    {
        if !self.model.by_word()
        {
            self.claim(caller)?;
            self.th(caller).lent = false;
            self.end_call(caller, taken);
            return Ok(());
        }
        let own = Do::Own(caller, taken);
        if taken == Taken::Orphaned
        {
            // The caller's name for the server goes while the server has it.
            let server = self.dying(caller);
            self.then(&[Do::Unbind(caller, server), own]);
        }
        else
        {
            self.then(&[own]);
        }
        Ok(())
    }

    /// The server that `caller` waits for.
    fn dying(&self, caller: T) -> T
    {
        match self.s.threads[usize::from(caller)].wait
        {
            Wait::Reply(Some(server)) => server,
            Wait::None | Wait::At(_) | Wait::Reply(None) => caller,
        }
    }

    /// What a server that claimed `caller` does next.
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
            Taken::Orphaned =>
            {
                let wake = Do::Wake(caller, Place::Elsewhere);
                if self.model.by_word()
                {
                    self.then(&[dropped, wake]);
                }
                else
                {
                    let server = self.dying(caller);
                    self.then(&[dropped, Do::Unbind(caller, server), wake]);
                }
            }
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
            let is_over = self.model.by_word() && th.phase != Phase::Waiting;
            is_over && seen & bit(at) != 0 && !(th.leaving && spares)
        });
        over
    }

    /// Take a wait that is over off `queue`, as one outcome each, and `go_on`
    /// with the threads still to look at. False when there is none.
    pub fn take_off(
        &mut self,
        queue: Queue,
        seen: u8,
        go_on: impl Fn(&mut Self, u8) -> Step,
    ) -> Result<bool, Broken>
    {
        let over = self.over(queue, seen);
        if over.len() > PAST && !self.model.keeps(Rule::PastInTurns)
        {
            return Err(Broken::Unbounded);
        }
        let here: u8 = self.s.linked(queue).into_iter().map(bit).sum();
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
        self.go_past(Queue::WaitSet, seen, |rest| Do::PastInSet(member, rest))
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
                self.then(&[Do::Wake(at, Place::Any)]);
                self.done();
                self.s = before;
                given = true;
            }
        }
        let past = self.take_off(queue, seen, |s, rest| {
            s.then(&[on_with(rest)]);
            Ok(())
        })?;
        Ok(!given && !past)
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

    /// A call that finds a receive that is over queues its caller, and goes on.
    pub fn call_past(&mut self, me: T, for_ticks: u8) -> Result<bool, Broken>
    {
        self.take_off(Queue::Receive, ALL, |s, rest| {
            let parked = s.park(me, Queue::Send, for_ticks)?;
            s.then(&[
                Do::Unpin(On::Endpoint),
                Do::Schedule(Switch::Park, None),
                Do::Take,
            ]);
            if parked
            {
                s.th(me).seen = rest;
                s.then(&[Do::Meet]);
            }
            Ok(())
        })
    }

    /// A receive that finds a call that is over queues its server, and goes on.
    pub fn seek_past(&mut self, me: T, for_ticks: u8, answered: Option<T>) -> Result<bool, Broken>
    {
        self.take_off(Queue::Send, ALL, |s, rest| {
            s.link_receiver(me, for_ticks, answered)?;
            s.th(me).seen = rest;
            Ok(())
        })
    }

    /// This thread waits at the endpoint, and no other has ended its wait: bind
    /// it to a thread it has still to look at, or go on past one whose wait is
    /// over.
    fn meet(&mut self) -> Result<bool, Broken>
    {
        let me = self.me();
        let th = *self.th(me);
        let Some(queue) = th.linked.filter(|_| th.phase == Phase::Waiting)
        else
        {
            return Ok(true);
        };
        let calls = queue == Queue::Send;
        let other = if calls { Queue::Receive } else { Queue::Send };
        let mut met = false;
        for at in self.waiting(other)
        {
            if th.seen & bit(at) == 0
            {
                continue;
            }
            let before = self.s;
            let (server, caller) = if calls { (at, me) } else { (me, at) };
            let label = self.label(caller);
            self.release(server, Told::Call(label))?;
            if self.bind(server, caller).is_some()
            {
                return Err(Broken::TwoEnds);
            }
            self.then(&[Do::Wake(server, Place::Any)]);
            self.done();
            self.s = before;
            met = true;
        }
        let past = self.take_off(other, th.seen, |s, rest| {
            s.th(me).seen = rest;
            s.then(&[Do::Meet]);
            Ok(())
        })?;
        if met || past
        {
            return Ok(false);
        }
        if calls
        {
            self.ring(On::Endpoint)
        }
        else
        {
            Ok(true)
        }
    }

    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "`step` routes each kind of step to one function"
    )]
    pub fn word_step(&mut self, step: Do) -> Result<bool, Broken>
    {
        match step
        {
            Do::Past(queue, seen) => return self.past(queue, seen),
            Do::PastInSet(member, seen) => return self.past_in_set(member, seen),
            Do::PostLate(entry, seen) => return self.post_late(entry, seen),
            Do::Meet => return self.meet(),
            Do::Own(caller, taken) => self.own(caller, taken)?,
            Do::Recall(at) => self.recall(at)?,
            Do::Quit(at) =>
            {
                let awaits = self.model.keeps(Rule::AwaitServer);
                let th = self.th(at);
                if let Some(queue) = th.linked
                {
                    th.leaving = true;
                    self.then(&[Do::LeaveQueue(at, queue)]);
                    return Ok(true);
                }
                return Ok(!(th.bound && awaits));
            }
            Do::LeaveQueue(at, queue) =>
            {
                if self.s.objects[queue.on() as usize].freed
                {
                    return Err(Broken::Freed);
                }
                let th = self.th(at);
                th.linked = None;
                th.leaving = false;
            }
            _ => unreachable!("no step of a claim by the word"),
        }
        Ok(true)
    }

    /// End the wait of a caller this server has in hand, or let it go when
    /// another event ended it. Either is the last touch of one that lost.
    fn own(&mut self, caller: T, taken: Taken) -> Step
    {
        let th = self.th(caller);
        if th.run == Run::Freed
        {
            return Err(Broken::Freed);
        }
        th.bound = false;
        th.lent = false;
        if th.phase == Phase::Waiting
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

    /// Under the claimed caller's lock: take its turn back, and take it off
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

    /// Take the due deadlines off this CPU's list, and end each wait that no
    /// event has ended.
    pub fn pop_by_word(&mut self) -> Step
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
            let told = if th.wait == Wait::None
            {
                Told::Done
            }
            else
            {
                Told::TimedOut
            };
            self.drop_deadline(at);
            if self.th(at).phase != Phase::Waiting
            {
                continue;
            }
            self.claim(at)?;
            self.tell(at, told)?;
            self.then(&[Do::Recall(at), Do::Wake(at, Place::Any)]);
        }
        Ok(())
    }

    /// End the wait of `at` under its own lock, unless an event has.
    pub fn cancel_by_word(&mut self, at: T, mode: Mode) -> Step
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
            return Ok(());
        }
        if upcall && call
        {
            return Err(Broken::CutCall);
        }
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
            self.then(&[Do::Quit(at)]);
        }
        self.then(&[Do::Recall(at)]);
        Ok(())
    }

    /// Whether a thread is about to leave one of these `queues` of an object
    /// that ends.
    pub fn leaves(&self, queues: &[Queue]) -> bool
    {
        self.s
            .threads
            .iter()
            .any(|th| th.leaving && th.linked.is_some_and(|queue| queues.contains(&queue)))
    }
}
