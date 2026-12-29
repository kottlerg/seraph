// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/session/src/drivers.rs

//! Each session's endpoints to the filesystem drivers it reaches
//! ([`Drivers`]), apart from the syscalls and IPC that make and end them
//! (`services/vfsd/docs/namespace-composition.md` § Per-session driver
//! endpoints).
//!
//! A session that reaches a driver through vfsd (a walk that crosses a mount,
//! a relay to the root filesystem, an anchor) does so on an endpoint vfsd
//! makes for that session and that driver instance, the first time the
//! session reaches it, and hands the driver; the driver mints every cap of the
//! session on it, so the session's end, which ends it, ends them all. A
//! session's row is taken by [`Drivers::start`] when the session opens and
//! freed by [`Drivers::end`] when it ends, and nothing else takes it, so no
//! request served for a session that ended meanwhile reaches the row of the
//! session that takes its slot next. A session holds at most
//! [`MAX_SESSION_DRIVERS`] endpoints, each in one of its row's entries:
//! *making* from [`Drivers::reach`] until [`Drivers::finish`]
//! makes it *live* or [`Drivers::abandon`] frees it, and live until the
//! session ends ([`Drivers::end`]) or the driver instance does
//! ([`Drivers::instance_gone`]). Both of those take every live entry out,
//! for the caller to end, and free every making one, so the finish of an
//! endpoint made across a session's end or a driver's death fails and hands
//! its caps back: no endpoint of an ended session or a dead instance is ever
//! served.
//!
//! Each row also holds the session's run (`R`): the pages, charged to the
//! session, that its endpoints are retyped from, taken at its first reach of
//! a driver and given back once the last of them is gone.
//!
//! Makings are independent of each other: one caller makes a session's
//! endpoint to one instance, and one its run, while others make other
//! sessions' and other instances', and a reach that finds what it needs being
//! made by another caller is told so ([`Reach::Busy`]) and waits for that one
//! making alone. Each making carries a ticket never given again, so one freed
//! under its maker finishes or abandons no later making of the same endpoint.

use alloc::vec::Vec;

use ipc::vfsd_labels::SessionId;

use crate::{MAX_SESSIONS, PAGE_BYTES};

/// The most drivers one session reaches through endpoints of its own
/// (docs/limits.md § vfsd and namespace).
pub const MAX_SESSION_DRIVERS: usize = 8;

/// The pages of a session's run: room for [`MAX_SESSION_DRIVERS`]
/// endpoints of `class` bytes each, the kernel's debit for one endpoint
/// rounded to its retype class.
#[must_use]
pub const fn run_pages(class: u64) -> u64
{
    (MAX_SESSION_DRIVERS as u64)
        .saturating_mul(class)
        .div_ceil(PAGE_BYTES as u64)
}

/// One entry of a session's row.
enum Entry<C>
{
    /// Being made for the driver instance, by the holder of the [`Making`]
    /// of this ticket.
    Making
    {
        instance: u64, ticket: u64
    },
    /// Made for the driver instance: its caps.
    Live(u64, C),
}

impl<C> Entry<C>
{
    const fn instance(&self) -> u64
    {
        match *self
        {
            Self::Making { instance, .. } | Self::Live(instance, _) => instance,
        }
    }
}

/// A session's run in its row.
enum RunSlot<R>
{
    /// None yet.
    Absent,
    /// Being taken by the holder of the [`TakingRun`] of this ticket.
    Taking(u64),
    Held(R),
}

/// One session's endpoints to drivers, and its run.
struct Row<C, R>
{
    /// The open session the row is held for; `None` while none is.
    session: Option<SessionId>,
    entries: Vec<Entry<C>>,
    run: RunSlot<R>,
}

/// An endpoint [`Drivers::reach`] took a making entry for, which
/// [`Drivers::finish`] makes live or [`Drivers::abandon`] frees. Each
/// takes this, the entry's one handle, which is neither copied nor cloned.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct Making
{
    session: SessionId,
    instance: u64,
    ticket: u64,
}

/// A session's run [`Drivers::reach`] left the caller to take, which
/// [`Drivers::set_run`] stores or [`Drivers::abandon_run`] leaves for the
/// next reach to take. Neither copied nor cloned, as [`Making`].
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct TakingRun
{
    session: SessionId,
    ticket: u64,
}

/// What [`Drivers::reach`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum Reach
{
    /// The session holds a live endpoint to the instance ([`Drivers::live`]).
    Found,
    /// None, and no run to make it from: the caller takes the run with the
    /// token, then reaches again.
    TakeRun(TakingRun),
    /// None: the caller makes it and finishes it with the token.
    Make(Making),
    /// Another caller is making it, or taking the session's run: the caller
    /// reaches again once that making ended.
    Busy,
    /// The session holds [`MAX_SESSION_DRIVERS`] endpoints, live or making.
    Full,
    /// The session is not open: it ended, or was never started.
    Closed,
}

/// Every session's endpoints to drivers, `C` each, and its run `R`, one
/// row per session slot.
pub struct Drivers<C, R>
{
    rows: Vec<Row<C, R>>,
    /// The ticket the last making took. A `u64` counted up once a making
    /// does not come round.
    tickets: u64,
}

impl<C, R> Drivers<C, R>
{
    /// No endpoint; `None` when the heap cannot hold the rows.
    #[must_use]
    pub fn new() -> Option<Self>
    {
        let mut rows = Vec::new();
        rows.try_reserve_exact(MAX_SESSIONS).ok()?;
        rows.extend((0..MAX_SESSIONS).map(|_| Row {
            session: None,
            entries: Vec::new(),
            run: RunSlot::Absent,
        }));
        Some(Self { rows, tickets: 0 })
    }

    /// Session `session` opened: take its slot's row for it. What the row
    /// still held for an earlier session, which no end freed, is handed to
    /// `each` and returned, to be ended, so the new session finds none of
    /// it.
    pub fn start(&mut self, session: SessionId, each: impl FnMut(C)) -> Option<R>
    {
        let slot = usize::from(session.slot);
        let earlier = self.rows.get(slot)?.session;
        let left = earlier.and_then(|earlier| self.end_row(slot, earlier, each));
        if let Some(row) = self.rows.get_mut(slot)
        {
            row.session = Some(session);
        }
        left
    }

    /// The row `session` holds, if it is open.
    fn row_of(&self, session: SessionId) -> Option<&Row<C, R>>
    {
        self.rows
            .get(usize::from(session.slot))
            .filter(|row| row.session == Some(session))
    }

    /// The row `session` holds, if it is open, for writing.
    fn row_of_mut(&mut self, session: SessionId) -> Option<&mut Row<C, R>>
    {
        self.rows
            .get_mut(usize::from(session.slot))
            .filter(|row| row.session == Some(session))
    }

    /// Session `session`'s endpoint to driver instance `instance`: found
    /// live, or a making entry taken for the caller, within the bound, once
    /// the session holds its run.
    pub fn reach(&mut self, session: SessionId, instance: u64) -> Reach
    {
        let ticket = self.tickets.wrapping_add(1);
        let Some(row) = self.row_of_mut(session)
        else
        {
            return Reach::Closed;
        };
        match row.entries.iter().find(|e| e.instance() == instance)
        {
            Some(Entry::Live(..)) => return Reach::Found,
            Some(Entry::Making { .. }) => return Reach::Busy,
            None =>
            {}
        }
        let taken = match row.run
        {
            RunSlot::Taking(_) => return Reach::Busy,
            RunSlot::Absent =>
            {
                row.run = RunSlot::Taking(ticket);
                Reach::TakeRun(TakingRun { session, ticket })
            }
            RunSlot::Held(_) =>
            {
                if row.entries.len() >= MAX_SESSION_DRIVERS || row.entries.try_reserve(1).is_err()
                {
                    return Reach::Full;
                }
                row.entries.push(Entry::Making { instance, ticket });
                Reach::Make(Making {
                    session,
                    instance,
                    ticket,
                })
            }
        };
        self.tickets = ticket;
        taken
    }

    /// The run of session `session`, if it holds one.
    #[must_use]
    pub fn run(&self, session: SessionId) -> Option<&R>
    {
        match &self.row_of(session)?.run
        {
            RunSlot::Held(run) => Some(run),
            RunSlot::Absent | RunSlot::Taking(_) => None,
        }
    }

    /// The run slot `taking` was given for, while it still waits for that
    /// taking.
    fn taken_run(&mut self, taking: &TakingRun) -> Option<&mut RunSlot<R>>
    {
        self.row_of_mut(taking.session)
            .map(|row| &mut row.run)
            .filter(|run| matches!(run, RunSlot::Taking(ticket) if *ticket == taking.ticket))
    }

    /// Give the session of `taking` the run `run`.
    ///
    /// # Errors
    ///
    /// `run` back, for the caller to give back, when the session ended
    /// meanwhile.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the token is taken, so the taking it names has one handle until this call"
    )]
    pub fn set_run(&mut self, taking: TakingRun, run: R) -> Result<(), R>
    {
        let Some(slot) = self.taken_run(&taking)
        else
        {
            return Err(run);
        };
        *slot = RunSlot::Held(run);
        Ok(())
    }

    /// Leave the run of the session of `taking` for the next reach to take:
    /// none was given.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the token is taken, so the taking it names has one handle until this call"
    )]
    pub fn abandon_run(&mut self, taking: TakingRun)
    {
        if let Some(slot) = self.taken_run(&taking)
        {
            *slot = RunSlot::Absent;
        }
    }

    /// Make the entry `making` names live with `caps`.
    ///
    /// # Errors
    ///
    /// `caps` back, for the caller to end, when the entry was freed
    /// meanwhile: its session ended, or its driver instance is gone.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the token is taken, so the entry it names has one handle until this call"
    )]
    pub fn finish(&mut self, making: Making, caps: C) -> Result<(), C>
    {
        let Some(row) = self.row_of_mut(making.session)
        else
        {
            return Err(caps);
        };
        let Some(entry) = row
            .entries
            .iter_mut()
            .find(|e| matches!(e, Entry::Making { ticket, .. } if *ticket == making.ticket))
        else
        {
            return Err(caps);
        };
        *entry = Entry::Live(making.instance, caps);
        Ok(())
    }

    /// Session `session`'s live endpoint to driver instance `instance`.
    #[must_use]
    pub fn live(&self, session: SessionId, instance: u64) -> Option<&C>
    {
        self.row_of(session)?.entries.iter().find_map(|e| match e
        {
            Entry::Live(i, caps) if *i == instance => Some(caps),
            Entry::Live(..) | Entry::Making { .. } => None,
        })
    }

    /// Free the making entry `making` names, whose endpoint was not made.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the token is taken, so the entry it names has one handle until this call"
    )]
    pub fn abandon(&mut self, making: Making)
    {
        if let Some(row) = self.row_of_mut(making.session)
        {
            row.entries
                .retain(|e| !matches!(e, Entry::Making { ticket, .. } if *ticket == making.ticket));
        }
    }

    /// Driver instance `instance` is gone: every session's live endpoint to
    /// it taken out and handed to `each`, to end, and every making one
    /// freed.
    pub fn instance_gone(&mut self, instance: u64, mut each: impl FnMut(C))
    {
        for row in &mut self.rows
        {
            for entry in row.entries.extract_if(.., |e| e.instance() == instance)
            {
                if let Entry::Live(_, caps) = entry
                {
                    each(caps);
                }
            }
        }
    }

    /// Session `session` ended: each of its live endpoints taken out and
    /// handed to `each`, to end, and every making entry freed. Returns its
    /// run, for the caller to let go of: it is given back once the endpoints
    /// retyped from it are gone.
    pub fn end(&mut self, session: SessionId, each: impl FnMut(C)) -> Option<R>
    {
        self.end_row(usize::from(session.slot), session, each)
    }

    /// Free row `slot` when `session` holds it, as [`Self::end`] does.
    fn end_row(&mut self, slot: usize, session: SessionId, mut each: impl FnMut(C)) -> Option<R>
    {
        let row = self
            .rows
            .get_mut(slot)
            .filter(|row| row.session == Some(session))?;
        row.session = None;
        for entry in row.entries.drain(..)
        {
            if let Entry::Live(_, caps) = entry
            {
                each(caps);
            }
        }
        match core::mem::replace(&mut row.run, RunSlot::Absent)
        {
            RunSlot::Held(run) => Some(run),
            RunSlot::Absent | RunSlot::Taking(_) => None,
        }
    }

    /// How many entries, live or making, session `session` holds.
    #[must_use]
    pub fn count(&self, session: SessionId) -> usize
    {
        self.row_of(session).map_or(0, |row| row.entries.len())
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn id(slot: u16, generation: u32) -> SessionId
    {
        SessionId { slot, generation }
    }

    fn table() -> Drivers<u64, u64>
    {
        Drivers::new().unwrap()
    }

    fn started(t: &mut Drivers<u64, u64>, slot: u16, generation: u32) -> SessionId
    {
        let session = id(slot, generation);
        assert_eq!(
            t.start(session, |_| panic!("a fresh row holds nothing")),
            None
        );
        session
    }

    /// A started session that holds the run `run`.
    fn running(t: &mut Drivers<u64, u64>, slot: u16, generation: u32, run: u64) -> SessionId
    {
        let session = started(t, slot, generation);
        let Reach::TakeRun(taking) = t.reach(session, 0)
        else
        {
            panic!("a fresh session holds no run");
        };
        assert_eq!(t.set_run(taking, run), Ok(()));
        session
    }

    fn made(t: &mut Drivers<u64, u64>, session: SessionId, instance: u64, caps: u64)
    {
        let Reach::Make(making) = t.reach(session, instance)
        else
        {
            panic!("no endpoint to instance {instance} yet");
        };
        assert_eq!(t.finish(making, caps), Ok(()));
    }

    // Defect caught: a run too small for a session's endpoints at a retype
    // class, so the last driver it may reach is refused.
    #[test]
    fn a_run_holds_every_endpoint_at_each_class()
    {
        for (class, pages) in [(128, 1), (512, 1), (4096, 8)]
        {
            assert_eq!(run_pages(class), pages);
            assert!(run_pages(class) * PAGE_BYTES as u64 >= MAX_SESSION_DRIVERS as u64 * class);
        }
    }

    // Defect caught: two endpoints of one session to one driver instance,
    // one of which no end would find, or a second made while the first is.
    #[test]
    fn an_endpoint_is_made_once_and_found_after()
    {
        let mut t = table();
        let s = running(&mut t, 3, 1, 300);
        let Reach::Make(making) = t.reach(s, 10)
        else
        {
            panic!("first reach makes");
        };
        assert_eq!(t.reach(s, 10), Reach::Busy);
        assert_eq!(t.live(s, 10), None, "a making entry is not served");
        assert_eq!(t.finish(making, 100), Ok(()));
        assert_eq!(t.reach(s, 10), Reach::Found);
        assert_eq!(t.live(s, 10), Some(&100));
        assert_eq!(t.count(s), 1);
    }

    // Defect caught: an endpoint being made for one driver, which may not
    // answer, holding up a session that needs another driver's, or none.
    #[test]
    fn a_making_holds_up_only_who_needs_it()
    {
        let mut t = table();
        let (a, b) = (running(&mut t, 1, 1, 300), running(&mut t, 2, 1, 301));
        made(&mut t, a, 7, 70);
        let Reach::Make(silent) = t.reach(b, 8)
        else
        {
            panic!("b has none");
        };
        assert_eq!(t.reach(a, 7), Reach::Found);
        assert!(matches!(t.reach(a, 8), Reach::Make(_)), "a's own endpoint");
        assert!(matches!(t.reach(b, 7), Reach::Make(_)), "b's to another");
        assert_eq!(t.reach(b, 8), Reach::Busy);
        assert_eq!(t.finish(silent, 80), Ok(()));
        assert_eq!(t.reach(b, 8), Reach::Found);
    }

    // Defect caught: a maker whose entry was freed under it, still waiting for
    // its driver, finishing or freeing the entry another maker took since.
    #[test]
    fn a_freed_making_touches_no_later_one_of_the_same_endpoint()
    {
        let mut t = table();
        let s = running(&mut t, 1, 1, 300);
        for finishes in [true, false]
        {
            let Reach::Make(freed) = t.reach(s, 7)
            else
            {
                panic!("none yet");
            };
            t.instance_gone(7, |_| panic!("none is live"));
            let Reach::Make(later) = t.reach(s, 7)
            else
            {
                panic!("the freed entry is free");
            };
            if finishes
            {
                assert_eq!(t.finish(freed, 70), Err(70));
            }
            else
            {
                t.abandon(freed);
            }
            assert_eq!(t.reach(s, 7), Reach::Busy, "the later making stands");
            assert_eq!(t.finish(later, 71), Ok(()));
            assert_eq!(t.live(s, 7), Some(&71));
            t.instance_gone(7, |_| ());
        }
    }

    // Defect caught: two runs taken for one session, the second leaking or
    // replacing pages its endpoints live in.
    #[test]
    fn a_run_is_taken_once_and_again_only_when_it_was_abandoned()
    {
        let mut t = table();
        let s = started(&mut t, 1, 1);
        let Reach::TakeRun(first) = t.reach(s, 7)
        else
        {
            panic!("no run yet");
        };
        assert_eq!(t.reach(s, 7), Reach::Busy);
        assert_eq!(t.reach(s, 8), Reach::Busy);
        assert_eq!(t.run(s), None);
        t.abandon_run(first);
        let Reach::TakeRun(second) = t.reach(s, 7)
        else
        {
            panic!("the abandoned run is to take");
        };
        assert_eq!(t.set_run(second, 300), Ok(()));
        assert_eq!(t.run(s), Some(&300));
        assert!(matches!(t.reach(s, 7), Reach::Make(_)));
    }

    // Defect caught: the run of a session that ended while it was taken kept
    // with no owner, or given to the session that opened in its slot.
    #[test]
    fn a_run_taken_across_the_sessions_end_goes_back()
    {
        let mut t = table();
        let old = started(&mut t, 1, 1);
        let Reach::TakeRun(taking) = t.reach(old, 7)
        else
        {
            panic!("no run yet");
        };
        assert_eq!(t.end(old, |_| panic!("no endpoint")), None);
        let new = started(&mut t, 1, 2);
        let Reach::TakeRun(theirs) = t.reach(new, 7)
        else
        {
            panic!("the new session's own");
        };
        assert_eq!(t.set_run(taking, 300), Err(300));
        assert_eq!(t.set_run(theirs, 301), Ok(()));
        assert_eq!(t.run(new), Some(&301));
    }

    // Defect caught: a session reaching more drivers than the bound, making
    // entries uncounted.
    #[test]
    fn the_bound_counts_making_entries_and_refuses_the_next()
    {
        let mut t = table();
        let s = running(&mut t, 0, 1, 300);
        for instance in 0..MAX_SESSION_DRIVERS as u64 - 1
        {
            made(&mut t, s, instance, instance);
        }
        let Reach::Make(last) = t.reach(s, 99)
        else
        {
            panic!("the last entry within the bound");
        };
        assert_eq!(t.reach(s, 100), Reach::Full);
        t.abandon(last);
        assert!(matches!(t.reach(s, 100), Reach::Make(_)));
    }

    // Defect caught: an endpoint of a dead driver instance served to a
    // session, or one made across the instance's death kept.
    #[test]
    fn an_instance_gone_takes_its_endpoints_and_fails_its_makes()
    {
        let mut t = table();
        let (a, b) = (running(&mut t, 1, 1, 300), running(&mut t, 2, 1, 301));
        made(&mut t, a, 7, 70);
        made(&mut t, a, 8, 80);
        let Reach::Make(making) = t.reach(b, 7)
        else
        {
            panic!("b has none");
        };
        let mut gone = Vec::new();
        t.instance_gone(7, |caps| gone.push(caps));
        assert_eq!(gone, [70]);
        assert_eq!(t.finish(making, 71), Err(71));
        assert_eq!(t.live(a, 7), None);
        assert_eq!(t.live(a, 8), Some(&80), "another instance's endpoint stays");
        assert!(
            matches!(t.reach(a, 7), Reach::Make(_)),
            "a fresh one is made"
        );
    }

    // Defect caught: an endpoint of an ended session kept, served to the
    // session that takes its slot next, or made across its end and kept.
    #[test]
    fn an_end_takes_every_endpoint_and_the_run_and_fails_its_makes()
    {
        let mut t = table();
        let old = running(&mut t, 5, 1, 500);
        made(&mut t, old, 1, 10);
        assert_eq!(t.run(old), Some(&500));
        let Reach::Make(making) = t.reach(old, 2)
        else
        {
            panic!("a second driver");
        };
        let mut ended = Vec::new();
        assert_eq!(t.end(old, |caps| ended.push(caps)), Some(500));
        assert_eq!(ended, [10]);
        assert_eq!(t.finish(making, 20), Err(20));
        assert_eq!(t.run(old), None);
        assert_eq!(
            t.reach(old, 1),
            Reach::Closed,
            "an ended session reaches nothing"
        );
        let new = started(&mut t, 5, 2);
        assert_eq!(t.live(new, 1), None);
        assert!(
            matches!(t.reach(new, 1), Reach::TakeRun(_)),
            "the new session takes a run of its own"
        );
        assert_eq!(
            t.reach(old, 1),
            Reach::Closed,
            "the slot is the new session's"
        );
        assert_eq!(t.end(old, |_| panic!("not the old session's")), None);
    }

    // Defect caught: a request served for a session that ended meanwhile
    // taking its slot's row, so the session that opens there next finds it
    // held, or finds an endpoint it never made.
    #[test]
    fn only_start_takes_a_row()
    {
        let mut t = table();
        let never = id(4, 1);
        assert_eq!(t.reach(never, 1), Reach::Closed);
        let next = started(&mut t, 4, 2);
        assert!(matches!(t.reach(next, 1), Reach::TakeRun(_)));
    }

    // Defect caught: a row an earlier session left (its end missed) leaking
    // its endpoints and run, or handing them to the next session.
    #[test]
    fn a_start_ends_what_an_earlier_session_left()
    {
        let mut t = table();
        let old = running(&mut t, 6, 1, 600);
        made(&mut t, old, 3, 30);
        let mut ended = Vec::new();
        assert_eq!(t.start(id(6, 2), |caps| ended.push(caps)), Some(600));
        assert_eq!(ended, [30]);
        assert_eq!(t.live(id(6, 2), 3), None);
        assert_eq!(t.run(id(6, 2)), None);
    }
}
