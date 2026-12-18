// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/compose/src/referral/mod.rs

//! The launches the view service refers to a session's leader
//! (`services/viewd/docs/launch.md` § Referrals): one ticket for each
//! `LAUNCH_VIEW` whose paths lie beyond its job's ceiling or are covered
//! only by an ask the rules leave to consent.
//!
//! A ticket is pending until the leader refuses it or its timeout passes,
//! then ended until its launcher reads the end, which releases it; its view's
//! end or its job's releases it too. No thread keeps time: each operation
//! first ends every pending ticket whose deadline has passed, at the time
//! the caller reads from its monotonic clock. The signals the launchers and
//! the leader hand over are capability slots this module keeps and hands
//! back ([`Released`]) for the caller to signal or delete; nothing here
//! makes a syscall.

use alloc::vec::Vec;

use crate::launch::Holdings;

/// The most tickets one job holds, pending or ended and unread
/// (`docs/limits.md`): a launch that would be referred past it is refused.
/// The protocol's `viewd_labels::REFERRALS_PER_JOB`, which the view service
/// asserts equal.
pub const REFERRALS_PER_JOB: usize = 4;

/// Milliseconds a ticket stays pending before it ends timed out
/// (`docs/limits.md`). The protocol's `viewd_labels::REFERRAL_TIMEOUT_MS`,
/// which the view service asserts equal.
pub const REFERRAL_TIMEOUT_MS: u64 = 5000;

/// How a referral ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End
{
    /// The leader refused it.
    Refused,
    /// Its timeout passed first.
    TimedOut,
}

/// What a launcher's read of its ticket finds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer
{
    /// The ticket is pending.
    Pending,
    /// The ticket ended, and the read released it.
    Ended(End),
}

/// A launch referred to the leader.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ticket
{
    /// Its serial, never reused in a session and never zero.
    pub serial: u64,
    /// The job of the badge the launch was sent on.
    pub job: u32,
    /// The view of that badge, 0 for the leader's.
    pub view: u32,
    /// The entries referred.
    pub referred: Holdings,
    /// The launched child's app's identifier.
    pub identifier: Vec<u8>,
    /// The launched child's entry.
    pub entry: Vec<u8>,
    /// When a pending ticket ends timed out, on the caller's clock.
    deadline: u64,
    /// How it ended; `None` while it is pending.
    end: Option<End>,
    /// The launcher's signal, kept while the ticket is pending.
    signal: Option<u64>,
}

/// The signals an operation let go of: the caller sends bit 0 to each of
/// [`Self::signal`] and deletes it, deletes each of [`Self::delete`], and
/// sends bit 0 to [`Self::leader`], which it keeps.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Released
{
    /// The signals of tickets that ended.
    pub signal: Vec<u64>,
    /// Signals no ticket or session keeps any more.
    pub delete: Vec<u64>,
    /// The leader's signal, when the operation queued a referral, or the
    /// leader handed it over while one is pending.
    pub leader: Option<u64>,
}

/// A launch that would be referred past [`REFERRALS_PER_JOB`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Full;

/// The tickets of one session, in serial order.
#[derive(Debug)]
pub struct Referrals
{
    tickets: Vec<Ticket>,
    next: u64,
    /// The leader's signal.
    watch: Option<u64>,
}

impl Default for Referrals
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl Referrals
{
    /// No ticket, and no leader's signal.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            tickets: Vec::new(),
            next: 1,
            watch: None,
        }
    }

    /// End every pending ticket whose deadline is at or before `now`, its
    /// signal into `released`.
    fn expire(&mut self, now: u64, released: &mut Released)
    {
        for ticket in &mut self.tickets
        {
            if ticket.end.is_none() && ticket.deadline <= now
            {
                ticket.end = Some(End::TimedOut);
                released.signal.extend(ticket.signal.take());
            }
        }
    }

    /// The tickets job `job` holds.
    #[must_use]
    pub fn held(&self, job: u32) -> usize
    {
        self.tickets
            .iter()
            .filter(|ticket| ticket.job == job)
            .count()
    }

    /// Refer the launch of the entry `entry` of the app `identifier` on the
    /// badge of job `job` and view `view`, of the entries `referred`, at
    /// `now`: its ticket's serial, the leader's signal to send.
    ///
    /// # Errors
    ///
    /// [`Full`] when the job holds [`REFERRALS_PER_JOB`] tickets.
    pub fn refer(
        &mut self,
        (job, view): (u32, u32),
        referred: Holdings,
        (identifier, entry): (&[u8], &[u8]),
        now: u64,
    ) -> (Result<u64, Full>, Released)
    {
        let mut released = Released::default();
        self.expire(now, &mut released);
        let serial = self.next;
        let Some(next) = serial.checked_add(1)
        else
        {
            return (Err(Full), released);
        };
        if self.held(job) >= REFERRALS_PER_JOB
        {
            return (Err(Full), released);
        }
        self.next = next;
        self.tickets.push(Ticket {
            serial,
            job,
            view,
            referred,
            identifier: identifier.to_vec(),
            entry: entry.to_vec(),
            deadline: now.saturating_add(REFERRAL_TIMEOUT_MS),
            end: None,
            signal: None,
        });
        released.leader = self.watch;
        (Ok(serial), released)
    }

    /// The first pending ticket after the serial `after`, at `now`.
    pub fn next(&mut self, after: u64, now: u64) -> (Option<&Ticket>, Released)
    {
        let mut released = Released::default();
        self.expire(now, &mut released);
        let found = self
            .tickets
            .iter()
            .find(|ticket| ticket.serial > after && ticket.end.is_none());
        (found, released)
    }

    /// The leader refuses the pending ticket `serial`, at `now`: whether
    /// it was pending.
    pub fn refuse(&mut self, serial: u64, now: u64) -> (bool, Released)
    {
        let mut released = Released::default();
        self.expire(now, &mut released);
        let pending = self
            .tickets
            .iter_mut()
            .find(|ticket| ticket.serial == serial && ticket.end.is_none());
        let Some(ticket) = pending
        else
        {
            return (false, released);
        };
        ticket.end = Some(End::Refused);
        released.signal.extend(ticket.signal.take());
        (true, released)
    }

    /// Keep `signal`, the leader's, in place of an earlier one, at `now`;
    /// it is signalled at once when a ticket is pending.
    pub fn watch(&mut self, signal: u64, now: u64) -> Released
    {
        let mut released = Released::default();
        self.expire(now, &mut released);
        released.delete.extend(self.watch.replace(signal));
        if self.tickets.iter().any(|ticket| ticket.end.is_none())
        {
            released.leader = Some(signal);
        }
        released
    }

    /// The launcher on the badge of job `job` and view `view` reads its
    /// ticket `serial` at `now`, handing over `signal`: kept while the
    /// ticket is pending, in place of an earlier one; an ended ticket is
    /// released. `None` for a ticket the badge's job and view do not hold.
    pub fn read(
        &mut self,
        (job, view): (u32, u32),
        serial: u64,
        signal: Option<u64>,
        now: u64,
    ) -> (Option<Answer>, Released)
    {
        let mut released = Released::default();
        self.expire(now, &mut released);
        let found = self.tickets.iter_mut().enumerate().find(|(_, ticket)| {
            ticket.serial == serial && ticket.job == job && ticket.view == view
        });
        match found
        {
            None =>
            {
                released.delete.extend(signal);
                (None, released)
            }
            Some((at, ticket)) =>
            {
                let end = ticket.end;
                match end
                {
                    None =>
                    {
                        if let Some(signal) = signal
                        {
                            released.delete.extend(ticket.signal.replace(signal));
                        }
                        (Some(Answer::Pending), released)
                    }
                    Some(end) =>
                    {
                        released.delete.extend(signal);
                        let ended = self.tickets.remove(at);
                        released.delete.extend(ended.signal);
                        (Some(Answer::Ended(end)), released)
                    }
                }
            }
        }
    }

    /// Release every ticket of the view `view` of job `job`: the view
    /// ended.
    pub fn free_view(&mut self, job: u32, view: u32) -> Released
    {
        self.release(|ticket| ticket.job == job && ticket.view == view)
    }

    /// Release every ticket of job `job`: the job ended.
    pub fn free_job(&mut self, job: u32) -> Released
    {
        self.release(|ticket| ticket.job == job)
    }

    /// Release every ticket `ends` names, its signal deleted unsent.
    fn release(&mut self, ends: impl Fn(&Ticket) -> bool) -> Released
    {
        let mut released = Released::default();
        self.tickets.retain_mut(|ticket| {
            let kept = !ends(ticket);
            if !kept
            {
                released.delete.extend(ticket.signal.take());
            }
            kept
        });
        released
    }
}

#[cfg(test)]
mod tests;
