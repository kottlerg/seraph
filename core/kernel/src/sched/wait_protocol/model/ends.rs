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
    Broken, Do, Flip, Hold, Mode, Phase, Queue, Rule, Run, State, Step, Switch, T, THREADS, Taken,
    Taking, Thread, Todo, Wait, small,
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
        if !own.stops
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

    /// A timer interrupt, which takes the timeouts that are due.
    pub fn tick(&mut self)
    {
        let own = &mut self.s.cpus[self.cpu];
        own.now += 1;
        own.ticks = own.ticks.saturating_sub(1);
        self.then(&[Do::Pop]);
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
            Do::Cancel(at, mode) =>
            {
                self.cancel(at, mode)?;
            }
            Do::Pop => self.pop()?,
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
            Do::Kill(at) => self.kill(at)?,
            Do::OffCpu(at) => return Ok(self.off_cpu(at)),
            Do::Orphan(at) =>
            {
                if let Some(caller) = self.th(at).owes.take()
                {
                    self.off_link(caller, Taken::Orphaned);
                }
            }
            Do::Unbind(caller, server) =>
            {
                let th = self.th(caller);
                // A caller that no longer finds the server cannot take its turn
                // back from it.
                th.lent = false;
                if th.wait == Wait::Reply(Some(server))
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
                let waits = self.model.keeps(Rule::AwaitWake);
                return Ok(self.th(at).phase != Phase::Ended || !waits);
            }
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
            Do::Free(at),
            Do::Say(Told::Done),
        ]);
    }

    pub fn free_thread(&mut self, at: T) -> Step
    {
        let th = *self.th(at);
        let named = self.s.threads.iter().any(|by| by.owes == Some(at))
            || self.s.cpus.iter().any(|cpu| cpu.current == Some(at))
            || self.s.any_step(|step| {
                matches!(
                    step,
                    Do::Wake(to, _) | Do::LastTouch(to) | Do::Cancel(to, _) | Do::Ended(to, _)
                        | Do::Unbind(to, _) | Do::Unsleep(to) | Do::TryLeave(to, ..)
                        | Do::Copy(to) | Do::Rebind(to, _) | Do::Bind(to, _)
                        | Do::CommitCall(to) | Do::HandOver(to)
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
                for (at, object) in self.s.objects.iter_mut().enumerate()
                {
                    object.member &= on != On::WaitSet && at != on as usize;
                }
                for (place, &member) in (0..).zip(self.model.scene.members)
                {
                    if !self.s.objects[member as usize].member
                    {
                        self.s.drop_entry(place);
                    }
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
                    found |= self.release_one(queue, told, &[Do::Drain(on)])?;
                    found |= self.take_off(queue, ALL, |s, _| {
                        s.then(&[Do::Drain(on)]);
                        Ok(())
                    })?;
                }
                return Ok(!found && !self.leaves(queues));
            }
            Do::FreeObject(on) =>
            {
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
                let th = self.th(at);
                th.unmarked = th.linked.is_none();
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
            if !settled || th.phase == Phase::Ended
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
