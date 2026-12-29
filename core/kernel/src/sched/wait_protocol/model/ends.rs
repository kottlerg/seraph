// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/wait_protocol/model/ends.rs

//! The steps of the wait protocol that end a wait from outside: a timeout, an
//! upcall, the end of a thread and the end of an object. And the steps of the
//! switch, which every wait goes through, and those no scene of the kernel's
//! code takes.

use super::super::stand::{On, Told};
use super::word::ALL;
use super::{
    Broken, CPUS, Do, Expiry, Flip, Hold, LATE, Mode, Phase, Place, Queue, Rule, Run, State, Step,
    Switch, T, THREADS, TRIES, Taken, Taking, Thread, Todo, Wait, may_expire, small, takes,
};

/// The bit an interrupt sends.
const LINE: u8 = 1 << 7;

impl Taking<'_>
{
    /// A device interrupts the CPU, and its line sends a bit. The line has a
    /// reference to the notification till that is gone.
    pub fn interrupt(&mut self)
    {
        self.s.cpus[self.cpu].lines -= 1;
        let on = On::Notification;
        let counts = self.model.drops(on);
        let object = &mut self.s.objects[on as usize];
        if object.capability
        {
            object.refs += u8::from(counts);
            self.then(&[Do::Raise(LINE), Do::Announce, Do::Unpin(on)]);
        }
        self.done();
    }

    /// The idle CPU stops, if it is asked to. It keeps the threads it queues and
    /// the deadlines of its timer.
    pub fn stop(&mut self)
    {
        let own = &mut self.s.cpus[self.cpu];
        if !own.stops || own.carried[0].is_some()
        {
            return;
        }
        (own.stops, own.stopped) = (false, true);
        self.done();
    }

    /// The stopped CPU starts again. What its line raised meanwhile it cannot
    /// tell, and takes for one interrupt.
    pub fn start(&mut self)
    {
        let lines = u8::from(self.model.lines[self.cpu] != 0);
        let own = &mut self.s.cpus[self.cpu];
        (own.stopped, own.lines) = (false, lines);
        self.done();
    }

    /// A timer interrupt: it finishes the timeouts it owes, and takes those
    /// that are due.
    pub fn tick(&mut self)
    {
        let in_turn = self.model.keeps(Rule::CarryInTurn);
        let own = &mut self.s.cpus[self.cpu];
        own.now += 1;
        own.ticks = own.ticks.saturating_sub(1);
        let carried = core::mem::take(&mut own.carried);
        self.then(&[Do::Pop]);
        for (at, expiry) in carried.into_iter().flatten()
        {
            let expiry = Expiry {
                waits: in_turn,
                ..expiry
            };
            self.then(&[Do::Cancel(at, Mode::Timeout(expiry))]);
        }
        self.done();
    }

    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "`step` routes each kind of step to one function"
    )]
    pub fn end_from_outside(&mut self, step: Do) -> Result<bool, Broken>
    {
        match step
        {
            Do::Upcall(to) => self.upcall(to),
            Do::Cancel(at, mode) if self.model.by_word() =>
            {
                self.cancel_by_word(at, mode)?;
            }
            Do::Pop if self.model.by_word() => self.pop_by_word()?,
            Do::Cancel(at, mode) => self.cancel(at, mode)?,
            Do::Draw(at, mode, queue, number) =>
            {
                let th = self.th(at);
                if th.wait == Wait::At(queue) && th.number == number
                {
                    self.then(&[Do::AtSource(at, mode, queue, number, 0)]);
                }
                else
                {
                    self.lost(at, mode);
                }
            }
            Do::AtSource(at, mode, queue, number, tries) =>
            {
                return self.at_source(at, mode, (queue, number), tries);
            }
            Do::AtReply(at, mode, server, number) => self.at_reply(at, mode, server, number)?,
            Do::Unexpire(at) => self.th(at).expiring -= 1,
            Do::Pop => self.pop_due()?,
            _ => unreachable!("nothing that ends a wait from outside"),
        }
        Ok(true)
    }

    pub fn upcall(&mut self, to: T)
    {
        let th = self.th(to);
        if matches!(th.run, Run::Exited | Run::Freed) || th.upcall
        {
            self.then(&[Do::Say(Told::Empty)]);
            return;
        }
        th.upcall = true;
        self.then(&[Do::Cancel(to, Mode::Upcall), Do::Say(Told::Done)]);
    }

    /// Take the due deadlines off this CPU's list. A sleep ends with that; the
    /// end of any other wait is still to be won.
    pub fn pop_due(&mut self) -> Step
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
            let expiry = Expiry {
                popped: th.wait,
                number: th.number,
                due: th.deadline,
                waits: false,
                again: false,
            };
            th.deadline = 0;
            th.listed = false;
            if th.wait == Wait::None
            {
                self.claim(at)?;
                self.tell(at, Told::Done)?;
                self.then(&[Do::Wake(at, Place::Any)]);
            }
            else
            {
                th.expiring += 1;
                self.then(&[Do::Cancel(at, Mode::Timeout(expiry))]);
            }
        }
        Ok(())
    }

    /// The canceller found nothing left to end.
    pub fn lost(&mut self, at: T, mode: Mode)
    {
        match mode
        {
            Mode::Timeout(expiry) if !expiry.again =>
            {
                let again = Expiry {
                    again: true,
                    ..expiry
                };
                self.then(&[Do::Cancel(at, Mode::Timeout(again))]);
            }
            Mode::Timeout(_) => self.then(&[Do::Unexpire(at)]),
            Mode::Kill | Mode::Upcall | Mode::Rebind =>
            {}
        }
    }

    /// The canceller ended the wait: it leaves the result, and the wake if the
    /// thread is to run on.
    pub fn won(&mut self, at: T, mode: Mode) -> Step
    {
        let told = match mode
        {
            Mode::Timeout(_) => Told::TimedOut,
            Mode::Kill | Mode::Upcall | Mode::Rebind => Told::Interrupted,
        };
        let call = matches!(self.th(at).wait, Wait::At(Queue::Send) | Wait::Reply(_));
        if call && mode == Mode::Upcall
        {
            return Err(Broken::CutCall);
        }
        if mode == Mode::Kill
        {
            self.claim_unwoken(at)?;
        }
        else
        {
            self.claim(at)?;
        }
        if self.model.keeps(Rule::CancelTells)
        {
            self.tell(at, told)?;
        }
        self.drop_deadline(at);
        let th = self.th(at);
        th.linked = None;
        th.wait = Wait::None;
        match mode
        {
            Mode::Timeout(_) => self.then(&[Do::Wake(at, Place::Any), Do::Unexpire(at)]),
            Mode::Upcall | Mode::Rebind => self.then(&[Do::Wake(at, Place::Any)]),
            Mode::Kill =>
            {}
        }
        Ok(())
    }

    /// Look, under the thread's own lock, at what it waits for, and go there.
    pub fn cancel(&mut self, at: T, mode: Mode) -> Step
    {
        let spares = self.model.keeps(Rule::UpcallSparesCalls);
        let th = self.th(at);
        if th.run == Run::Freed
        {
            return Err(Broken::Freed);
        }
        let (wait, number) = (th.wait, th.number);
        let refused = match mode
        {
            Mode::Kill | Mode::Rebind => false,
            Mode::Upcall =>
            {
                !th.upcall || spares && matches!(wait, Wait::At(Queue::Send) | Wait::Reply(_))
            }
            Mode::Timeout(expiry) =>
            {
                expiry.again && !matches!(wait, Wait::Reply(_))
                    || !may_expire((expiry.popped, expiry.number), (wait, number))
            }
        };
        if th.run != Run::Blocked || refused
        {
            self.lost(at, mode);
            return Ok(());
        }
        match wait
        {
            Wait::None if th.deadline != 0 => self.won(at, mode)?,
            Wait::None | Wait::Reply(None) => self.lost(at, mode),
            Wait::At(queue) =>
            {
                let tries = match mode
                {
                    Mode::Timeout(expiry) => !expiry.waits,
                    Mode::Kill | Mode::Upcall | Mode::Rebind => false,
                };
                let step = if tries
                {
                    Do::AtSource(at, mode, queue, number, 1)
                }
                else if !self.model.keeps(Rule::TicketPinsSource)
                {
                    Do::AtSource(at, mode, queue, number, 0)
                }
                else if !self.model.keeps(Rule::WaitInTurn)
                {
                    Do::AtSource(at, mode, queue, number, 1)
                }
                else
                {
                    Do::Draw(at, mode, queue, number)
                };
                self.then(&[step]);
            }
            Wait::Reply(Some(server)) => self.then(&[Do::AtReply(at, mode, server, number)]),
        }
        Ok(())
    }

    /// Whether another CPU may hold a source's lock, or the object's own
    /// thread keeps it busy.
    pub fn source_busy(&self) -> bool
    {
        (0..CPUS)
            .filter(|&cpu| cpu != self.cpu)
            .filter_map(|cpu| self.s.next_of(cpu))
            .any(|step| takes(step).is_some() || step == Do::Hog)
    }

    /// End the wait at the source, under its lock: `tries` counts the tries of
    /// a CPU that does not wait for the lock, 0 for one that does.
    pub fn at_source(
        &mut self,
        at: T,
        mode: Mode,
        (queue, number): (Queue, u8),
        tries: u8,
    ) -> Result<bool, Broken>
    {
        if self.s.objects[queue.on() as usize].freed
            && (tries == 0 || self.bound(at, queue, number))
        {
            return Err(Broken::Freed);
        }
        if tries > 0 && self.source_busy() && self.bound(at, queue, number)
        {
            if tries > TRIES
            {
                return Err(Broken::Unbounded);
            }
            let before = self.s;
            match mode
            {
                Mode::Timeout(expiry) if tries == TRIES => self.carry(at, expiry)?,
                Mode::Kill | Mode::Upcall | Mode::Rebind | Mode::Timeout(_) =>
                {
                    self.then(&[Do::AtSource(at, mode, queue, number, tries + 1)]);
                }
            }
            self.done();
            self.s = before;
        }
        if self.bound(at, queue, number) && self.th(at).linked == Some(queue)
        {
            self.won(at, mode)?;
        }
        else
        {
            self.lost(at, mode);
        }
        Ok(true)
    }

    pub fn bound(&self, at: T, queue: Queue, number: u8) -> bool
    {
        let th = &self.s.threads[usize::from(at)];
        th.wait == Wait::At(queue) && th.number == number
    }

    /// Keep a timeout whose source was busy for this CPU's next tick.
    pub fn carry(&mut self, at: T, expiry: Expiry) -> Step
    {
        let own = &mut self.s.cpus[self.cpu];
        if own.now > expiry.due + LATE
        {
            return Err(Broken::Unbounded);
        }
        let free = own
            .carried
            .iter_mut()
            .find(|slot| slot.is_none_or(|(carried, _)| carried == at))
            .expect("room for a carried timeout");
        if free.replace((at, expiry)).is_some()
        {
            self.th(at).expiring -= 1;
        }
        Ok(())
    }

    /// Claim the caller's end from the server bound to it, under the caller's
    /// lock.
    pub fn at_reply(&mut self, at: T, mode: Mode, server: T, number: u8) -> Step
    {
        let th = self.th(at);
        let bound = th.run == Run::Blocked
            && th.wait == Wait::Reply(Some(server))
            && (th.number == number || !matches!(mode, Mode::Timeout(_)));
        if bound || !self.model.keeps(Rule::UnbindServer)
        {
            if self.th(server).run == Run::Freed
            {
                return Err(Broken::Freed);
            }
            if self.th(server).owes == Some(at)
            {
                self.th(server).owes = None;
                self.th(at).lent = false;
                return self.won(at, mode);
            }
        }
        self.lost(at, mode);
        Ok(())
    }

    // ── The end of a thread ──────────────────────────────────────────────────

    pub fn off_cpu(&self, at: T) -> bool
    {
        self.s.cpus.iter().all(|cpu| cpu.current != Some(at))
            && self.s.threads[usize::from(at)].saved
    }

    /// Whether the kernel's wait for this is over. The CPU has no step till
    /// then.
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "`step` routes each kind of step to one function"
    )]
    pub fn kill_step(&mut self, step: Do) -> Result<bool, Broken>
    {
        match step
        {
            Do::Kill(at) if self.model.by_word() => self.kill_by_word(at)?,
            Do::Kill(at) =>
            {
                let th = self.th(at);
                let (number, waits) = (th.number, th.run == Run::Blocked);
                let exit = Do::Exit(at, number);
                if !self.model.keeps(Rule::CancelBeforeExit)
                {
                    self.then(&[exit]);
                }
                else if waits
                {
                    self.then(&[Do::Cancel(at, Mode::Kill), exit]);
                }
                else
                {
                    self.then(&[exit]);
                }
            }
            Do::Exit(at, number) =>
            {
                let th = self.th(at);
                if th.run != Run::Exited && th.number != number
                {
                    self.then(&[Do::Kill(at)]);
                    return Ok(true);
                }
                self.exit(at);
                self.tear_down(at);
            }
            Do::OffCpu(at) => return Ok(self.off_cpu(at)),
            Do::Orphan(at) =>
            {
                if let Some(caller) = self.th(at).owes.take()
                {
                    self.off_link(caller, Taken::Orphaned)?;
                }
            }
            Do::Unbind(caller, server) =>
            {
                let unbinds = self.model.keeps(Rule::UnbindServer);
                let by_word = self.model.by_word();
                let th = self.th(caller);
                // A caller that no longer finds the server cannot take its turn
                // back from it.
                th.lent &= !by_word;
                if unbinds && th.wait == Wait::Reply(Some(server))
                {
                    th.wait = Wait::Reply(None);
                }
            }
            Do::Unsleep(at) => self.drop_deadline(at),
            Do::Unpinned(at) =>
            {
                if self.must_quit(at)
                {
                    self.then(&[Do::Quit(at), Do::Unpinned(at)]);
                    return Ok(true);
                }
                return Ok(!self.th(at).is_pinned() || !self.model.keeps(Rule::AwaitWake));
            }
            Do::Unexpired(at) => return Ok(self.th(at).expiring == 0),
            Do::Free(at) => self.free_thread(at)?,
            _ => unreachable!("no step of a thread's end"),
        }
        Ok(true)
    }

    /// Mark `at` as exited, under its own lock.
    pub fn exit(&mut self, at: T)
    {
        let th = self.th(at);
        th.run = Run::Exited;
        th.queued = false;
        th.marked = false;
    }

    /// Have the end of the exited thread `at` come next.
    pub fn tear_down(&mut self, at: T)
    {
        let mut waits = [Do::Unpinned(at), Do::Orphan(at)];
        if !self.model.keeps(Rule::BinderFirst)
        {
            waits.reverse();
        }
        self.then(&[
            Do::OffCpu(at),
            Do::Unsleep(at),
            waits[0],
            waits[1],
            Do::Unexpired(at),
            Do::Free(at),
            Do::Say(Told::Done),
        ]);
    }

    pub fn free_thread(&mut self, at: T) -> Step
    {
        let th = *self.th(at);
        let named = self.s.threads.iter().any(|by| by.owes == Some(at))
            || self.s.cpus.iter().any(|cpu| {
                cpu.current == Some(at) || cpu.carried.iter().flatten().any(|c| c.0 == at)
            })
            || self.s.any_step(|step| {
                matches!(
                    step,
                    Do::Wake(to, _) | Do::LastTouch(to) | Do::Cancel(to, _) | Do::Unexpire(to) | Do::Ended(to, _)
                        | Do::Draw(to, ..) | Do::AtSource(to, ..) | Do::Unbind(to, _)
                        | Do::Copy(to) | Do::Rebind(to, _) | Do::Bind(to, _)
                        | Do::CommitCall(to) | Do::UndoCall(to) | Do::HandOver(to)
                        | Do::Finish(to) | Do::Schedule(_, Some(to)) | Do::LinkPassed(to)
                        | Do::WakeCaller(to)
                        | Do::Own(to, ..) | Do::Strike(to, ..) | Do::Recall(to) | Do::Quit(to) | Do::LeaveQueue(to, _)
                        if to == at
                )
            });
        if named || th.queued || th.listed || th.linked.is_some() || th.owes.is_some() || th.bound
        {
            return Err(Broken::Freed);
        }
        let th = self.th(at);
        th.run = Run::Freed;
        th.todo = Todo::NONE;
        Ok(())
    }

    // ── The end of an object ─────────────────────────────────────────────────

    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "`step` routes each kind of step to one function"
    )]
    pub fn drop_step(&mut self, step: Do) -> Result<bool, Broken>
    {
        match step
        {
            Do::Close => self.s.closed = true,
            Do::NoReceivers => self.s.receivers = false,
            Do::DropCap(on) =>
            {
                let object = &mut self.s.objects[on as usize];
                object.capability = false;
                if object.refs == 0
                {
                    self.then(&[Do::Detach(on), Do::Drain(on), Do::FreeObject(on)]);
                }
            }
            Do::Detach(on) =>
            {
                // It takes the lock of each member.
                if self
                    .s
                    .any_step(|step| matches!(step, Do::Wake(_, Place::UnderMember)))
                {
                    return Ok(false);
                }
                for (at, object) in self.s.objects.iter_mut().enumerate()
                {
                    object.member &= on != On::WaitSet && at != on as usize;
                }
            }
            Do::Drain(on) =>
            {
                let (queues, told): (&[Queue], _) = match on
                {
                    On::Notification => (&[Queue::Notification], Told::Interrupted),
                    On::EventQueue => (&[Queue::Events], Told::Interrupted),
                    On::WaitSet => (&[Queue::WaitSet], Told::Interrupted),
                    On::Endpoint => (&[Queue::Send, Queue::Receive], Told::NoReceiver),
                };
                let mut found = false;
                for &queue in queues
                {
                    found |= self.release_one(queue, told, Place::Any, &[Do::Drain(on)])?;
                    found |= self.take_off(queue, ALL, |s, _| {
                        s.then(&[Do::Drain(on)]);
                        Ok(())
                    })?;
                }
                return Ok(!found && !self.leaves(queues));
            }
            Do::FreeObject(on) =>
            {
                let ticketed =
                    |step| matches!(step, Do::AtSource(_, _, queue, _, 0) if queue.on() == on);
                if self.model.keeps(Rule::TicketPinsSource) && self.s.any_step(ticketed)
                {
                    return Ok(false);
                }
                let names = |queue: Queue| queue.on() == on;
                if self.s.threads.iter().any(|th| {
                    th.linked.is_some_and(names)
                        || matches!(th.wait, Wait::At(queue)
                            if names(queue) && th.run == Run::Blocked && th.phase == Phase::Waiting)
                })
                {
                    return Err(Broken::Freed);
                }
                self.s.objects[on as usize].freed = true;
            }
            _ => unreachable!("no step of an object's end"),
        }
        Ok(true)
    }

    // ── The switch ───────────────────────────────────────────────────────────

    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "`step` routes each kind of step to one function"
    )]
    pub fn switch(&mut self, step: Do) -> Result<bool, Broken>
    {
        match step
        {
            Do::Schedule(why, passed) =>
            {
                self.schedule(why, passed)?;
                return Ok(false);
            }
            Do::LinkPassed(to) => self.link_passed(to),
            Do::LastTouch(of) => self.th(of).phase = Phase::Idle,
            Do::Dispatch(flip) => self.dispatch(flip),
            Do::SwitchIn(next) =>
            {
                if !self.th(next).saved
                {
                    return if self.model.keeps(Rule::AwaitSave)
                    {
                        Ok(false)
                    }
                    else
                    {
                        Err(Broken::Unsaved)
                    };
                }
            }
            Do::Publish(from) => self.th(from).saved = true,
            _ => unreachable!("no step of the switch"),
        }
        Ok(true)
    }

    /// Give the CPU to a thread queued on it, to the one `passed`, or to its
    /// idle thread.
    pub fn schedule(&mut self, why: Switch, passed: Option<T>) -> Step
    {
        let cpu = small(self.cpu);
        let (blocked, owned) = (
            self.model.keeps(Rule::LeaveBlocked),
            self.model.keeps(Rule::LeaveOwned),
        );
        let from = self.s.cpus[self.cpu].current;
        if let Some(from) = from
        {
            let th = self.th(from);
            let runs = matches!(th.run, Run::Running | Run::Ready)
                || !blocked && why == Switch::Yield && th.run == Run::Blocked;
            if runs && !th.queued && (th.on == cpu || !owned)
            {
                if th.marked
                {
                    th.marked = false;
                    th.run = Run::Stopped;
                }
                else
                {
                    th.run = Run::Ready;
                    th.queued = true;
                    th.on = cpu;
                }
            }
        }
        let queued: Vec<T> = (0..small(THREADS))
            .filter(|&at| {
                let th = &self.s.threads[usize::from(at)];
                th.queued && th.on == cpu || passed == Some(at)
            })
            .collect();
        for &next in &queued
        {
            // Another CPU has gone to the thread this one still runs.
            let holders = self.s.cpus.iter().filter(|cpu| cpu.current == Some(next));
            if from == Some(next) && holders.count() > 1
            {
                return Err(Broken::TwoCpus);
            }
            self.either(|s| s.switch_to(from, next, passed));
        }
        // The stop of the CPU goes before every thread.
        if queued.is_empty() || self.s.cpus[self.cpu].stops
        {
            self.s.cpus[self.cpu].current = None;
            if let Some(from) = from
            {
                self.th(from).saved = false;
                self.s.cpus[self.cpu].todo.then(&[Do::Publish(from)]);
            }
            let left = passed.map(Do::LinkPassed);
            self.s.cpus[self.cpu].todo.then(left.as_slice());
            self.done();
        }
        Ok(())
    }

    pub fn switch_to(&mut self, from: Option<T>, next: T, passed: Option<T>)
    {
        let left = passed.filter(|&p| p != next).map(Do::LinkPassed);
        self.th(next).queued = false;
        if from == Some(next)
        {
            let th = self.th(next);
            th.run = Run::Running;
            th.pending = false;
            self.s.cpus[self.cpu].todo.then(left.as_slice());
            return;
        }
        if let Some(from) = from
        {
            self.th(from).saved = false;
        }
        let own = &mut self.s.cpus[self.cpu];
        own.current = Some(next);
        own.todo.then(from.map(Do::Publish).as_slice());
        own.todo.then(&[Do::Dispatch(Flip {
            next,
            was_passed: passed == Some(next),
            from_idle: from.is_none(),
        })]);
        own.todo.then(left.as_slice());
    }

    /// Mark the thread this CPU goes to as running, under its lock.
    pub fn dispatch(&mut self, flip: Flip)
    {
        let Flip {
            next,
            was_passed,
            from_idle,
        } = flip;
        let cpu = small(self.cpu);
        let defers = self.model.keeps(Rule::DeferUnsaved);
        let th = self.th(next);
        if th.run != Run::Ready
        {
            self.s.cpus[self.cpu].current = None;
        }
        else if defers && !from_idle && !th.saved
        {
            th.queued = true;
            th.on = cpu;
            self.s.cpus[self.cpu].current = None;
        }
        else
        {
            th.run = Run::Running;
            th.pending = false;
            th.on = cpu;
            self.s.cpus[self.cpu].todo.then(&[Do::SwitchIn(next)]);
        }
        if was_passed
        {
            self.settle(next);
        }
    }

    pub fn link_passed(&mut self, to: T)
    {
        let cpu = small(self.cpu);
        let th = self.th(to);
        if th.run == Run::Ready
        {
            th.queued = true;
            th.on = cpu;
        }
        self.settle(to);
    }

    // ── Steps no scene of the kernel's code takes ────────────────────────────

    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "`step` routes each kind of step to one function"
    )]
    pub fn beyond(&mut self, step: Do) -> Result<bool, Broken>
    {
        let me = self.me();
        match step
        {
            // A program that never leaves user mode, until it is held.
            Do::Spin | Do::Hog =>
            {
                if self.th(me).run == Run::Running
                {
                    self.may_tick(step);
                    // Its tick takes the CPU from it when it is marked, or when
                    // another thread waits for the CPU.
                    let cpu = small(self.cpu);
                    let waits = self.s.threads.iter().any(|th| th.queued && th.on == cpu);
                    let leaves = waits || self.th(me).marked;
                    self.then(&[Do::Schedule(Switch::Yield, None), step]);
                    return Ok(leaves);
                }
                self.then(&[Do::Schedule(Switch::Park, None), step]);
            }
            Do::Hold(at) =>
            {
                let th = self.th(at);
                th.hold = Hold::Holding;
                match th.run
                {
                    Run::Ready =>
                    {
                        th.run = Run::Stopped;
                        th.queued = false;
                    }
                    Run::Running | Run::Blocked => th.marked = true,
                    Run::Stopped | Run::Exited | Run::Freed =>
                    {}
                }
                self.then(&[Do::Settled(at)]);
            }
            Do::Settled(at) =>
            {
                if !self.off_cpu(at)
                {
                    return Ok(false);
                }
                self.th(at).hold = Hold::Held;
            }
            Do::Release(at) => return Ok(self.end_hold(at)),
            // The old change of priority: off the queue it was found in, and
            // onto it again, whatever happened between.
            Do::Relink(at, on) =>
            {
                let th = self.th(at);
                th.queued = true;
                th.on = on;
            }
            Do::Evict(at) =>
            {
                if self.th(at).linked == Some(Queue::Receive)
                    && !self.model.keeps(Rule::EvictedIsClaimable)
                {
                    self.then(&[Do::LinkEvicted(at)]);
                }
            }
            Do::LinkEvicted(at) =>
            {
                let by_word = self.model.by_word();
                let th = self.th(at);
                th.unmarked = by_word && th.linked.is_none();
                th.linked = Some(Queue::Receive);
            }
            Do::PollParked | Do::Unlinked => self.poll_parked(me, step)?,
            _ => unreachable!("a step of the kernel's scenes"),
        }
        Ok(true)
    }

    /// Whether the release has started the thread its hold stopped, or was
    /// refused. It waits for the thread's save, and for a wake under way.
    pub fn end_hold(&mut self, at: T) -> bool
    {
        let refuses = self.model.keeps(Rule::ReleaseAfterHold);
        let settled = self.off_cpu(at);
        let th = self.th(at);
        if refuses && th.hold != Hold::Held
        {
            return true;
        }
        if th.run == Run::Stopped
        {
            if !settled || th.is_pinned()
            {
                return false;
            }
            th.run = Run::Ready;
            th.queued = true;
        }
        th.marked = false;
        th.hold = Hold::Free;
        true
    }

    /// The old poll: a wait it takes back at once.
    pub fn poll_parked(&mut self, me: T, step: Do) -> Step
    {
        if step == Do::PollParked
        {
            if self.s.objects[On::EventQueue as usize].level != 0
            {
                self.then(&[Do::Peek(On::EventQueue)]);
                return Ok(());
            }
            self.park(me, Queue::Events, 0)?;
            self.then(&[Do::Unlinked]);
            return Ok(());
        }
        let th = self.th(me);
        th.saved = true;
        if th.linked.take().is_some()
        {
            th.run = Run::Running;
            th.wait = Wait::None;
            self.claim_unwoken(me)?;
            self.then(&[Do::Say(Told::Empty)]);
        }
        else
        {
            self.then(&[Do::Take]);
        }
        Ok(())
    }
}
