// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/crashd/oom-hold/src/lib.rs

//! What crashd decides about a fault memmgr redirected to it for want of
//! memory: whether it holds it, until when, and which held fault ends how.
//!
//! crashd holds such a fault (memmgr's decline codes 6, 7, 8 and 11) for at
//! most its stall (`CRASHD_OOM_STALL_MS`, [`parse_stall`]), resumes it when the
//! memory it waits for is there ([`Waits`]: for a commit overrun, code 11,
//! memmgr's draw room opening; for code 7, the level falling below `CRITICAL`
//! or the draw room opening; for the others, the level falling below
//! `CRITICAL`), and forwards it to its thread's exception handler when the
//! stall passes first (`services/crashd/docs/operation.md` § Hold).
//!
//! A fault is known by its process and page ([`Key`]), the names memmgr and
//! the kernel give it; nothing here is a value the process chose. A fault of a
//! page crashd resumed is a repeat until the deadline of the hold that ended:
//! it is held to that deadline at most, and resumed no sooner than
//! [`RETRY_MS`] after it arrived, so the holds of one page total at most the
//! stall. crashd remembers [`SLOTS`] pages at once, and while it remembers as
//! many, the resume of another forgets one before its deadline; a first fault
//! that arrives then waits out the same pause ([`Holds::admit`]). So a fault
//! memmgr goes on declining while its memory reads as there costs crashd a
//! bounded rate of resumes, however many pages fault in turn.
//!
//! crashd holds [`SLOTS`] faults. A process has no slot of another's: a fault
//! that takes the one slot past them ends the newest hold of the process that
//! holds the most ([`Holds::crowded`]). Only while each slot holds a fault of
//! a different process is a new one turned away ([`Admit::Full`]).
//!
//! memmgr evicts for a commit overrun from its decline until the draw room
//! next opens, and signals only the opening, which another draw can close
//! again before crashd reads it. A held commit overrun whose room reads short
//! while memmgr reads as not evicting for it ([`Rooms::evicting`]) is
//! therefore re-asked ([`Holds::reasks`]): resumed, so its thread faults into
//! memmgr again, which backs it or declines it again and evicts.
//!
//! A redirected fault reaches its slot's endpoint only when its thread next
//! runs, so a hold ends when its memory is there only once its fault has
//! arrived ([`Holds::arrived`]). A held fault the kernel withdraws from its
//! slot after it arrived (a destroy, a rebind) ends with nothing to answer;
//! one that has not arrived when its stall passes is undelivered, and its
//! slot's endpoint is replaced before the slot is used again. The state takes
//! the time as an argument and holds no capability, so it is host-tested;
//! crashd keeps each slot's endpoint beside it.

#![cfg_attr(not(test), no_std)]

/// Faults crashd holds at once, and pages it remembers a resume of.
pub const SLOTS: usize = 16;

/// The slots crashd makes, one endpoint each at start: [`SLOTS`], and the one
/// a fault past them takes while the hold that makes room for it is ended
/// ([`Holds::crowded`]).
pub const SLOTS_MADE: usize = SLOTS + 1;

/// The longest stall crashd takes, in milliseconds: ten minutes. A longer
/// `CRASHD_OOM_STALL_MS` is clamped to it.
pub const STALL_MAX_MS: u64 = 600_000;

/// How long a repeat waits, in milliseconds, before crashd resumes or re-asks
/// it, and a first fault crashd has no room to remember: 50 resumes a second
/// at most for each held fault that goes on being declined.
pub const RETRY_MS: u64 = 20;

/// The stall `CRASHD_OOM_STALL_MS` sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stall
{
    /// Milliseconds a fault is held at most; 0 holds none.
    pub ms: u64,
    /// Whether the value asked more than [`STALL_MAX_MS`] and was clamped to
    /// it.
    pub clamped: bool,
}

/// A `CRASHD_OOM_STALL_MS` value that is not a decimal number of
/// milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotMilliseconds;

/// The stall the environment value `value` sets: no entry holds no fault, as
/// 0 does, and a value past [`STALL_MAX_MS`] is clamped to it.
///
/// # Errors
/// [`NotMilliseconds`] when the value is not decimal digits alone, an empty
/// one included.
pub fn parse_stall(value: Option<&str>) -> Result<Stall, NotMilliseconds>
{
    let Some(text) = value
    else
    {
        return Ok(Stall {
            ms: 0,
            clamped: false,
        });
    };
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(NotMilliseconds);
    }
    // Digits alone: the parse fails only past u64::MAX, which is past the max.
    let ms = text.parse::<u64>().unwrap_or(u64::MAX);
    Ok(Stall {
        ms: ms.min(STALL_MAX_MS),
        clamped: ms > STALL_MAX_MS,
    })
}

/// What a held fault waits for, by memmgr's decline code ([`waits_on`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Waits
{
    /// memmgr's pressure level below `CRITICAL`: a fault memmgr declined
    /// with code 6 or 8, which a page outside the system reserve backs.
    Level,
    /// Either of the level below `CRITICAL` and the draw room open: a fault
    /// memmgr declined with code 7. That code is a demand page no free page
    /// outside `promised` and the growth floor can back, which waits on the
    /// level, or a restore of an evicted chunk the free frames do not cover
    /// while swap slots are registered, which the evictions that raise the
    /// free frames admit while the level, read from the uncommitted free
    /// pages, stays `CRITICAL` (`services/memmgr/docs/memory-pool.md`
    /// § Eviction, Restore headroom); an open draw room has room for a
    /// chunk's restore. The code does not tell the two apart.
    LevelOrDrawRoom,
    /// memmgr's draw room open, at a demand chunk's bytes or more
    /// (`QUERY_POOL_STATUS` `data[16]`, room for any one committed draw): a commit
    /// overrun, code 11, a committed page the free frames outside the system
    /// reserve back, which write-out to swap can free while the level stays
    /// `CRITICAL` (`services/memmgr/docs/memory-pool.md` § Commit,
    /// Overcommit).
    DrawRoom,
}

/// What a fault memmgr declined with `code` waits for.
#[must_use]
pub const fn waits_on(code: u64) -> Waits
{
    match code
    {
        11 => Waits::DrawRoom,
        7 => Waits::LevelOrDrawRoom,
        _ => Waits::Level,
    }
}

/// Whether the memory a fault waits for is there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Room
{
    /// It is not: the level is `CRITICAL` (at or below memmgr's growth floor,
    /// the system reserve and, while pages are swapped, the restore headroom),
    /// or the draw room is below a demand chunk.
    Short,
    /// It is: the level is `LOW` or `NORMAL`, or the draw room is open.
    Open,
}

/// memmgr's memory as crashd last read it: the room for each kind of fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rooms
{
    /// For a fault that waits on the level.
    pub level: Room,
    /// For a fault that waits on the draw room.
    pub draw: Room,
    /// Whether memmgr evicts for a committed draw it found short since the
    /// draw room last opened (`QUERY_POOL_STATUS` `data[22]`), so the room
    /// opens again and memmgr signals it; true when it cannot be read.
    pub evicting: bool,
}

impl Rooms
{
    /// The room for a fault that waits for `waits`.
    #[must_use]
    pub const fn of(self, waits: Waits) -> Room
    {
        match (waits, self.level, self.draw)
        {
            (Waits::Level, level, _) => level,
            (Waits::DrawRoom, _, draw) => draw,
            (Waits::LevelOrDrawRoom, Room::Open, _) | (Waits::LevelOrDrawRoom, _, Room::Open) =>
            {
                Room::Open
            }
            (Waits::LevelOrDrawRoom, Room::Short, Room::Short) => Room::Short,
        }
    }

    /// Whether a commit overrun is re-asked: the draw room short, and memmgr
    /// not evicting for a short draw.
    const fn idle(self) -> bool
    {
        matches!(self.draw, Room::Short) && !self.evicting
    }
}

/// The page a fault is of: the process, as memmgr's redirect names it, and the
/// page of the faulting address, as the kernel does. Threads of one process
/// that fault at one page share it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Key
{
    /// memmgr's identity of the process, by which the slots are shared.
    pub process: u64,
    /// The faulting address's page.
    pub page: u64,
}

/// A fault memmgr declined for want of memory and redirected to crashd.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault
{
    pub key: Key,
    /// The faulting address.
    pub addr: u64,
    /// memmgr's decline code.
    pub code: u64,
}

/// What crashd does with a fault memmgr redirected to it ([`Holds::admit`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit
{
    /// Hold it in `slot` until `deadline`.
    Hold
    {
        slot: usize, deadline: u64
    },
    /// Resume it at once, its page remembered: its memory came back after
    /// memmgr declined it.
    Resume,
    /// Forward it now: every slot holds a fault, each of another process.
    Full,
}

/// Which fault of its page a held one is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Turn
{
    /// The first, held for a whole stall.
    First,
    /// A repeat of one crashd resumed, its memory short when it arrived.
    Repeat,
    /// A fault whose memory was there when it arrived, held for
    /// [`RETRY_MS`] and resumed: a repeat, or a first one that found crashd
    /// remembering as many pages as it can.
    Retry,
}

/// The slots an answer of [`Holds`] names, in order, taken at once, so crashd
/// ends their holds as it walks them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slots
{
    named: [bool; SLOTS_MADE],
    next: usize,
}

impl Iterator for Slots
{
    type Item = usize;

    fn next(&mut self) -> Option<usize>
    {
        while let Some(&named) = self.named.get(self.next)
        {
            let slot = self.next;
            self.next = slot.saturating_add(1);
            if named
            {
                return Some(slot);
            }
        }
        None
    }
}

/// A fault held in a slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Held
{
    pub fault: Fault,
    pub turn: Turn,
    /// What it waits for: as its code says ([`waits_on`]), but a repeat of a
    /// code-7 fault that found the draw room open waits on the level alone.
    pub waits: Waits,
    /// Whether it is the first of its page held for want of memory, not only
    /// for [`RETRY_MS`], so the one crashd logs as held.
    pub logged: bool,
    /// When the hold began.
    pub since: u64,
    /// The earliest crashd resumes or re-asks it.
    pub resume_at: u64,
    /// When the stall passes: the hold's own, or for a repeat its first
    /// hold's.
    pub deadline: u64,
    /// Whether the fault has been seen queued on the slot's endpoint.
    pub arrived: bool,
}

impl Held
{
    /// Whether its memory is there at `rooms`.
    fn is_open(&self, rooms: Rooms) -> bool
    {
        rooms.of(self.waits) == Room::Open
    }

    /// Whether it is a commit overrun to re-ask at `rooms`.
    fn is_reask(&self, rooms: Rooms) -> bool
    {
        self.arrived && self.waits == Waits::DrawRoom && rooms.idle()
    }
}

/// Why crashd ends a hold ([`Holds::end`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why
{
    /// The memory it waits for is there ([`Rooms::of`]).
    RoomOpened,
    /// The hold's deadline passed ([`Holds::due`]).
    Due,
    /// Its room reads short and memmgr not evicting for it
    /// ([`Holds::reasks`]).
    Reask,
    /// Its slot is needed for a fault past the last one ([`Holds::crowded`],
    /// [`Holds::nearly_full`]).
    Crowded,
}

/// What crashd found on a held fault's slot endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found
{
    /// The held fault, whose reply crashd now holds.
    Fault,
    /// Nothing: the fault has not arrived yet, or was withdrawn after it
    /// arrived.
    Nothing,
}

/// How a hold ended ([`Holds::end`]), with the fault it held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended
{
    /// Resume the fault, whose page crashd remembers for its repeat.
    Resume(Held),
    /// Forward the fault: its stall passed, or its slot was needed.
    Forward(Held),
    /// The fault arrived and was no longer queued on the slot's endpoint;
    /// nothing to answer.
    Withdrawn(Held),
    /// The hold ended before the fault arrived: it may still reach the slot's
    /// endpoint, which crashd replaces before the slot holds another fault.
    Undelivered(Held),
}

/// A page crashd resumed a fault of, remembered until its hold's deadline.
#[derive(Clone, Copy, Debug)]
struct Resumed
{
    key: Key,
    deadline: u64,
    /// Whether a fault of the page was held for want of memory since.
    held: bool,
}

/// The held faults and the pages of the resumed ones. Times are in the
/// caller's milliseconds.
#[derive(Debug)]
pub struct Holds
{
    stall_ms: u64,
    held: [Option<Held>; SLOTS_MADE],
    /// Slots crashd took out of use, their endpoints gone ([`Holds::retire`]).
    retired: [bool; SLOTS_MADE],
    resumed: [Option<Resumed>; SLOTS],
}

impl Holds
{
    /// No fault held; each fault is held for at most `stall_ms`.
    #[must_use]
    pub const fn new(stall_ms: u64) -> Self
    {
        Self {
            stall_ms,
            held: [None; SLOTS_MADE],
            retired: [false; SLOTS_MADE],
            resumed: [None; SLOTS],
        }
    }

    /// Decide `fault`, which arrives at `now` with memmgr's memory at
    /// `rooms`. A first fault of its page is held until the stall passes while
    /// its memory is short, and resumed at once when it is there. A repeat of
    /// a resumed one is held either way, to its first hold's deadline, and
    /// resumed no sooner than [`RETRY_MS`] from now. So is a first fault, to
    /// its own deadline, while crashd remembers as many pages as it can: its
    /// resume forgets one of them, whose next fault would be taken for a first
    /// one, so with more pages faulting in turn than crashd remembers, no
    /// repeat would be known and each resumed at once. A repeat of a code-7
    /// fault that finds the draw room open waits on the level alone: the open
    /// room did not back it, so it is a demand page the level governs. One
    /// that finds it short keeps waiting on either, since another draw can
    /// have taken the room before memmgr read it for a chunk's restore. A
    /// hold takes the slot [`Admit::Hold`] names, which [`Self::end`] frees; an
    /// [`Admit::Resume`] is remembered as the end of a hold is.
    pub fn admit(&mut self, now: u64, fault: Fault, rooms: Rooms) -> Admit
    {
        self.forget_expired(now);
        let before = self.resumed_of(fault.key);
        let waits = match (before, waits_on(fault.code))
        {
            (Some(_), Waits::LevelOrDrawRoom) if rooms.draw == Room::Open => Waits::Level,
            (_, waits) => waits,
        };
        let remembers = self.resumed.iter().any(Option::is_none);
        let stalled = now.saturating_add(self.stall_ms);
        let (turn, deadline, logged) = match (before, rooms.of(waits))
        {
            (Some(first), Room::Short) => (Turn::Repeat, first.deadline, !first.held),
            (Some(first), Room::Open) => (Turn::Retry, first.deadline, false),
            (None, Room::Short) => (Turn::First, stalled, true),
            (None, Room::Open) if !remembers => (Turn::Retry, stalled, false),
            (None, Room::Open) =>
            {
                self.remember(Resumed {
                    key: fault.key,
                    deadline: stalled,
                    held: false,
                });
                return Admit::Resume;
            }
        };
        let resume_at = match turn
        {
            Turn::First if remembers => now,
            Turn::First | Turn::Repeat | Turn::Retry => now.saturating_add(RETRY_MS),
        };
        self.hold(Held {
            fault,
            turn,
            waits,
            logged,
            since: now,
            resume_at,
            deadline,
            arrived: false,
        })
    }

    /// Hold `held` in a free slot. The last free one is taken only where
    /// [`Self::crowded`] then has a hold to end, so the next fault finds one.
    fn hold(&mut self, held: Held) -> Admit
    {
        let shares = self.holds_of(held.fault.key.process) > 0
            || self
                .held
                .iter()
                .flatten()
                .any(|h| self.holds_of(h.fault.key.process) > 1);
        let slot = (0..SLOTS_MADE).find(|&slot| self.is_free(slot));
        let cell = slot
            .filter(|_| !self.nearly_full() || shares)
            .and_then(|slot| self.held.get_mut(slot).map(|cell| (slot, cell)));
        let Some((slot, cell)) = cell
        else
        {
            return Admit::Full;
        };
        *cell = Some(held);
        Admit::Hold {
            slot,
            deadline: held.deadline,
        }
    }

    /// Whether `slot` holds no fault and is in use.
    fn is_free(&self, slot: usize) -> bool
    {
        self.held.get(slot).is_some_and(Option::is_none)
            && !self.retired.get(slot).copied().unwrap_or(true)
    }

    /// The slots free for a fault.
    fn free_slots(&self) -> usize
    {
        (0..SLOTS_MADE).filter(|&slot| self.is_free(slot)).count()
    }

    /// The slots `process` holds.
    fn holds_of(&self, process: u64) -> usize
    {
        self.held
            .iter()
            .flatten()
            .filter(|h| h.fault.key.process == process)
            .count()
    }

    /// Whether the next fault takes the last free slot or finds none, so that
    /// crashd first frees each slot whose fault was withdrawn.
    #[must_use]
    pub fn nearly_full(&self) -> bool
    {
        self.free_slots() < 2
    }

    /// The hold to end ([`Why::Crowded`]) once a fault took the last free
    /// slot, so the next finds one: the newest of the process that holds the
    /// most, two or more, one that has arrived before one that has not, since
    /// only an arrived fault can be forwarded. `None` while a slot is free or
    /// no process holds two. So no process keeps a slot from another by
    /// holding several.
    #[must_use]
    pub fn crowded(&self) -> Option<usize>
    {
        if self.free_slots() > 0
        {
            return None;
        }
        self.slots_where(|_| true)
            .filter_map(|slot| self.held(slot).map(|h| (slot, h)))
            .map(|(slot, h)| (slot, h, self.holds_of(h.fault.key.process)))
            .filter(|&(_, _, holds)| holds > 1)
            .max_by_key(|&(_, h, holds)| (holds, h.arrived, h.since))
            .map(|(slot, ..)| slot)
    }

    /// Record that the fault held in `slot` was seen queued on the slot's
    /// endpoint.
    pub fn arrived(&mut self, slot: usize)
    {
        if let Some(Some(held)) = self.held.get_mut(slot)
        {
            held.arrived = true;
        }
    }

    /// Free `slot` with nothing to end: the redirect that would have queued
    /// its fault failed.
    pub fn cancel(&mut self, slot: usize) -> Option<Held>
    {
        self.held.get_mut(slot).and_then(Option::take)
    }

    /// Take `slot` out of use: crashd could not replace its endpoint after an
    /// undelivered fault.
    pub fn retire(&mut self, slot: usize)
    {
        if let Some(retired) = self.retired.get_mut(slot)
        {
            *retired = true;
        }
    }

    /// End the hold in `slot` because `why`, with what crashd `found` on the
    /// slot's endpoint, and free the slot; `None` when it held no fault, or
    /// when it was to be resumed before its fault arrived, which keeps the hold
    /// until the fault arrives or its deadline passes.
    ///
    /// A fault found is resumed when its memory came back or it is re-asked,
    /// its page remembered until its deadline, or forwarded when its deadline
    /// passed or its slot was needed. Nothing found after the fault arrived
    /// means it was withdrawn: its thread was destroyed with its process, or
    /// its page-fault class rebound, and the kernel ended or redelivered it, so
    /// crashd neither replies to it nor remembers it. Nothing found before it
    /// arrived leaves it undelivered.
    pub fn end(&mut self, slot: usize, why: Why, found: Found) -> Option<Ended>
    {
        let cell = self.held.get_mut(slot)?;
        let held = (*cell)?;
        if let (Found::Nothing, false, Why::RoomOpened | Why::Reask) = (found, held.arrived, why)
        {
            return None;
        }
        *cell = None;
        Some(match (found, why)
        {
            (Found::Nothing, _) if held.arrived => Ended::Withdrawn(held),
            (Found::Nothing, _) => Ended::Undelivered(held),
            (Found::Fault, Why::RoomOpened | Why::Reask) =>
            {
                self.remember(Resumed {
                    key: held.fault.key,
                    deadline: held.deadline,
                    held: held.turn != Turn::Retry,
                });
                Ended::Resume(held)
            }
            (Found::Fault, Why::Due | Why::Crowded) => Ended::Forward(held),
        })
    }

    /// The fault held in `slot`, if any.
    #[must_use]
    pub fn held(&self, slot: usize) -> Option<Held>
    {
        self.held.get(slot).copied().flatten()
    }

    /// Whether any fault is held.
    #[must_use]
    pub fn any(&self) -> bool
    {
        self.held.iter().any(Option::is_some)
    }

    /// The slots that hold a fault `wanted` accepts.
    fn slots_where(&self, wanted: impl Fn(&Held) -> bool) -> Slots
    {
        Slots {
            named: core::array::from_fn(|slot| self.held(slot).is_some_and(|h| wanted(&h))),
            next: 0,
        }
    }

    /// The slots whose fault has arrived.
    #[must_use]
    pub fn arrived_slots(&self) -> Slots
    {
        self.slots_where(|h| h.arrived)
    }

    /// The slots that hold a fault to resume at `now`, its memory there at
    /// `rooms`.
    #[must_use]
    pub fn opened(&self, now: u64, rooms: Rooms) -> Slots
    {
        self.slots_where(|h| h.resume_at <= now && h.is_open(rooms))
    }

    /// The slots that hold a commit overrun that has arrived, to re-ask at
    /// `now`: each, when `rooms` gives the draw room short and memmgr not
    /// evicting for a short draw. memmgr's latch clears only on a turn that
    /// ends with the draw room open, so a draw that closes the room after that
    /// leaves memmgr evicting for nothing while these wait for the room; each
    /// re-ask is backed, or declined again, which sets the latch and comes
    /// back to crashd as a repeat. Every such fault is re-asked at once: one
    /// that memmgr backs sets nothing, so a fault left held would wait with
    /// nothing to read the room again for it. A fault of code 7 is not
    /// re-asked: its decline does not set the latch.
    #[must_use]
    pub fn reasks(&self, now: u64, rooms: Rooms) -> Slots
    {
        self.slots_where(|h| h.resume_at <= now && h.is_reask(rooms))
    }

    /// The slots whose hold's deadline has passed at `now`.
    #[must_use]
    pub fn due(&self, now: u64) -> Slots
    {
        self.slots_where(|h| h.deadline <= now)
    }

    /// When a hold next ends with no signal from memmgr at `rooms`: the
    /// earliest deadline, or the earliest a repeat that arrived and only waits
    /// out [`RETRY_MS`] is resumed. `None` while no fault is held.
    #[must_use]
    pub fn next_end(&self, rooms: Rooms) -> Option<u64>
    {
        self.held
            .iter()
            .flatten()
            .map(|h| {
                if h.arrived && (h.is_open(rooms) || h.is_reask(rooms))
                {
                    h.resume_at.min(h.deadline)
                }
                else
                {
                    h.deadline
                }
            })
            .min()
    }

    /// What is remembered of `key`'s page, when crashd resumed a fault of it.
    fn resumed_of(&self, key: Key) -> Option<Resumed>
    {
        self.resumed
            .iter()
            .flatten()
            .find(|r| r.key == key)
            .copied()
    }

    /// Remember the resume `new` until its deadline. A page
    /// already remembered keeps the earlier deadline, so two threads that
    /// fault at one page do not lengthen each other's holds. With no entry
    /// free, the process that has the most loses the one that expires first,
    /// so no process forgets another's.
    fn remember(&mut self, new: Resumed)
    {
        if let Some(same) = self.resumed.iter_mut().flatten().find(|r| r.key == new.key)
        {
            same.deadline = same.deadline.min(new.deadline);
            same.held |= new.held;
            return;
        }
        let entries_of = |process: u64| {
            self.resumed
                .iter()
                .flatten()
                .filter(|r| r.key.process == process)
                .count()
        };
        let at = self.resumed.iter().position(Option::is_none).or_else(|| {
            self.resumed
                .iter()
                .enumerate()
                .filter_map(|(at, r)| r.map(|r| (at, r)))
                .max_by_key(|(_, r)| (entries_of(r.key.process), core::cmp::Reverse(r.deadline)))
                .map(|(at, _)| at)
        });
        if let Some(cell) = at.and_then(|at| self.resumed.get_mut(at))
        {
            *cell = Some(new);
        }
    }

    /// Forget each page whose deadline has passed at `now`: a fault of it
    /// after that is a first one.
    fn forget_expired(&mut self, now: u64)
    {
        for cell in &mut self.resumed
        {
            if cell.is_some_and(|r| r.deadline <= now)
            {
                *cell = None;
            }
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    const STALL: u64 = 5000;

    const PAGE: u64 = 0x4000_0000;

    /// Memory short for every fault.
    const SHORT: Rooms = Rooms {
        level: Room::Short,
        draw: Room::Short,
        evicting: true,
    };

    /// Memory there for every fault.
    const OPEN: Rooms = Rooms {
        level: Room::Open,
        draw: Room::Open,
        evicting: true,
    };

    /// The level alone below `CRITICAL`.
    const LEVEL_ONLY: Rooms = Rooms {
        draw: Room::Short,
        ..OPEN
    };

    /// The draw room alone open.
    const DRAW_ONLY: Rooms = Rooms {
        level: Room::Short,
        ..OPEN
    };

    /// A commit overrun's room short, memmgr evicting for nothing.
    const IDLE: Rooms = Rooms {
        evicting: false,
        ..SHORT
    };

    /// A fault of `process` at `page` declined with `code`.
    fn fault(process: u64, page: u64, code: u64) -> Fault
    {
        Fault {
            key: Key { process, page },
            addr: page + 8,
            code,
        }
    }

    /// A fault of `process` at [`PAGE`] that waits on the level.
    fn level(process: u64) -> Fault
    {
        fault(process, PAGE, 8)
    }

    /// The slot `admit` holds its fault in.
    fn slot_of(admit: Admit) -> usize
    {
        match admit
        {
            Admit::Hold { slot, .. } => slot,
            other @ (Admit::Resume | Admit::Full) => panic!("not held: {other:?}"),
        }
    }

    /// End the arrived hold in `slot` as crashd's loop does when its memory
    /// is there, and assert that its fault is resumed.
    fn resume(holds: &mut Holds, slot: usize) -> Held
    {
        match holds.end(slot, Why::RoomOpened, Found::Fault)
        {
            Some(Ended::Resume(held)) => held,
            other => panic!("not resumed: {other:?}"),
        }
    }

    #[test]
    fn the_stall_is_parsed_from_decimal_milliseconds_and_clamped()
    {
        let off = Stall {
            ms: 0,
            clamped: false,
        };
        assert_eq!(parse_stall(None), Ok(off));
        assert_eq!(parse_stall(Some("0")), Ok(off));
        assert_eq!(
            parse_stall(Some("10000")),
            Ok(Stall {
                ms: 10000,
                clamped: false
            })
        );
        let max = Stall {
            ms: STALL_MAX_MS,
            clamped: false,
        };
        assert_eq!(parse_stall(Some("600000")), Ok(max));
        let clamped = Stall {
            ms: STALL_MAX_MS,
            clamped: true,
        };
        assert_eq!(parse_stall(Some("600001")), Ok(clamped));
        assert_eq!(parse_stall(Some("99999999999999999999999")), Ok(clamped));
        for bad in ["", "-1", "+5", "5s", " 5", "0x10"]
        {
            assert_eq!(parse_stall(Some(bad)), Err(NotMilliseconds));
        }
    }

    #[test]
    fn each_code_waits_on_its_own_memory()
    {
        assert_eq!(waits_on(11), Waits::DrawRoom);
        assert_eq!(waits_on(7), Waits::LevelOrDrawRoom);
        assert_eq!(waits_on(6), Waits::Level);
        assert_eq!(waits_on(8), Waits::Level);
        let mut holds = Holds::new(STALL);
        let commit = slot_of(holds.admit(0, fault(1, PAGE, 11), SHORT));
        let demand = slot_of(holds.admit(0, fault(2, PAGE, 7), SHORT));
        let record = slot_of(holds.admit(0, fault(3, PAGE, 8), SHORT));
        for slot in [commit, demand, record]
        {
            holds.arrived(slot);
        }
        // The draw room opening while the level stays CRITICAL backs the
        // commit overrun and the evicted chunk's restore a code-7 fault may
        // be; the level falling with the draw room closed backs the others.
        assert_eq!(
            holds.opened(0, DRAW_ONLY).collect::<Vec<_>>(),
            [commit, demand]
        );
        assert_eq!(
            holds.opened(0, LEVEL_ONLY).collect::<Vec<_>>(),
            [demand, record]
        );
        assert_eq!(holds.opened(0, SHORT).count(), 0);
    }

    #[test]
    fn a_fault_with_its_memory_short_is_held_until_the_stall_passes()
    {
        let mut holds = Holds::new(STALL);
        assert!(!holds.any());
        assert_eq!(
            holds.admit(100, level(1), SHORT),
            Admit::Hold {
                slot: 0,
                deadline: 100 + STALL
            }
        );
        assert!(holds.any());
        assert_eq!(holds.next_end(SHORT), Some(100 + STALL));
        assert_eq!(holds.due(100 + STALL - 1).count(), 0);
        assert_eq!(holds.due(100 + STALL).collect::<Vec<_>>(), [0]);
        let Some(Ended::Forward(held)) = holds.end(0, Why::Due, Found::Fault)
        else
        {
            panic!("not forwarded");
        };
        assert_eq!((held.fault, held.since), (level(1), 100));
        assert_eq!(held.turn, Turn::First);
        assert_eq!(holds.end(0, Why::Due, Found::Fault), None);
        assert_eq!(holds.next_end(SHORT), None);
        // A fault forwarded at its deadline is not remembered.
        assert_eq!(holds.admit(200 + STALL, level(1), OPEN), Admit::Resume);
    }

    #[test]
    fn each_hold_is_due_at_its_own_deadline_and_the_earliest_is_waited_for()
    {
        let mut holds = Holds::new(STALL);
        for (now, process) in [(10, 1), (5, 2), (20, 3)]
        {
            slot_of(holds.admit(now, level(process), SHORT));
        }
        assert_eq!(holds.next_end(SHORT), Some(5 + STALL));
        assert_eq!(holds.due(5 + STALL).collect::<Vec<_>>(), [1]);
        for slot in holds.due(10 + STALL)
        {
            assert!(matches!(
                holds.end(slot, Why::Due, Found::Fault),
                Some(Ended::Forward(_))
            ));
        }
        assert_eq!(holds.next_end(SHORT), Some(20 + STALL));
        assert_eq!(holds.due(20 + STALL).collect::<Vec<_>>(), [2]);
    }

    // The defect caught: a repeat with its memory there was killed at once, so
    // a second thread's first fault at a page crashd had resumed died; and one
    // of a commit overrun was resumed again at once, with nothing to bound the
    // rate of a loop memmgr goes on declining.
    #[test]
    fn a_repeat_waits_out_the_retry_pause_and_never_outlasts_its_first_deadline()
    {
        for code in [6, 7, 8, 11]
        {
            let mut holds = Holds::new(STALL);
            let fault = fault(1, PAGE, code);
            assert_eq!(holds.admit(0, fault, OPEN), Admit::Resume);
            let mut now = 1;
            let mut resumes = 0;
            while now < STALL
            {
                let Admit::Hold { slot, deadline } = holds.admit(now, fault, OPEN)
                else
                {
                    panic!("a repeat was not held");
                };
                assert_eq!(deadline, STALL);
                assert_eq!(holds.held(slot).map(|h| h.turn), Some(Turn::Retry));
                // Not arrived, only its deadline ends it.
                assert_eq!(holds.next_end(OPEN), Some(STALL));
                holds.arrived(slot);
                let next = holds.next_end(OPEN).unwrap_or(u64::MAX);
                assert_eq!(next, (now + RETRY_MS).min(STALL));
                assert_eq!(holds.opened(next - 1, OPEN).count(), 0);
                now = next;
                if holds.due(now).any(|due| due == slot)
                {
                    assert!(matches!(
                        holds.end(slot, Why::Due, Found::Fault),
                        Some(Ended::Forward(_))
                    ));
                    break;
                }
                assert_eq!(holds.opened(now, OPEN).collect::<Vec<_>>(), [slot]);
                resume(&mut holds, slot);
                resumes += 1;
            }
            assert!(resumes <= STALL / RETRY_MS, "code {code}: {resumes}");
            assert!(!holds.any());
        }
    }

    #[test]
    fn a_repeat_with_its_memory_short_is_held_to_its_first_deadline()
    {
        let mut holds = Holds::new(STALL);
        let slot = slot_of(holds.admit(0, level(1), SHORT));
        resume(&mut holds, slot);
        assert_eq!(
            holds.admit(1000, level(1), SHORT),
            Admit::Hold {
                slot,
                deadline: STALL
            }
        );
        assert_eq!(holds.held(slot).map(|h| h.turn), Some(Turn::Repeat));
        // Its memory comes back within the pause: resumed after it.
        holds.arrived(slot);
        assert_eq!(holds.opened(1010, OPEN).count(), 0);
        assert_eq!(holds.next_end(OPEN), Some(1000 + RETRY_MS));
        assert_eq!(holds.opened(1000 + RETRY_MS, OPEN).count(), 1);
        resume(&mut holds, slot);
        // A fault after the first hold's deadline is a new one.
        assert_eq!(
            holds.admit(STALL, level(1), SHORT),
            Admit::Hold {
                slot,
                deadline: 2 * STALL
            }
        );
        assert_eq!(holds.held(slot).map(|h| h.turn), Some(Turn::First));
    }

    // The defect caught: with the draw room open and the level CRITICAL, a
    // demand page that memmgr went on declining was resumed every pause until
    // its deadline, and crashd logged no hold of it, though the level that
    // would back it had not moved.
    #[test]
    fn a_repeated_demand_page_waits_on_the_level_and_is_logged_once()
    {
        let mut holds = Holds::new(STALL);
        let demand = fault(1, PAGE, 7);
        assert_eq!(holds.admit(0, demand, DRAW_ONLY), Admit::Resume);
        let slot = slot_of(holds.admit(1, demand, DRAW_ONLY));
        holds.arrived(slot);
        let held = holds.held(slot).expect("no hold");
        assert_eq!((held.turn, held.waits), (Turn::Repeat, Waits::Level));
        assert!(held.logged);
        assert_eq!(holds.opened(1 + RETRY_MS, DRAW_ONLY).count(), 0);
        assert_eq!(holds.next_end(DRAW_ONLY), Some(STALL));
        assert_eq!(holds.opened(1 + RETRY_MS, LEVEL_ONLY).count(), 1);
        resume(&mut holds, slot);
        // The level there: a pause and no line. Short again: held, its line
        // logged already.
        for rooms in [LEVEL_ONLY, DRAW_ONLY]
        {
            let slot = slot_of(holds.admit(100, demand, rooms));
            assert_eq!(holds.held(slot).map(|h| h.logged), Some(false));
            resume(&mut holds, slot);
        }
    }

    #[test]
    fn two_threads_at_one_page_share_the_earlier_deadline()
    {
        let mut holds = Holds::new(STALL);
        let a = slot_of(holds.admit(0, level(1), SHORT));
        let b = slot_of(holds.admit(100, level(1), SHORT));
        assert_ne!(a, b);
        // Ended in either order, the page is remembered to the first's.
        resume(&mut holds, b);
        resume(&mut holds, a);
        for now in [200, 201]
        {
            assert!(matches!(
                holds.admit(now, level(1), SHORT),
                Admit::Hold {
                    deadline: STALL,
                    ..
                }
            ));
        }
        // Another page, or another process at the same address, is not it.
        assert_eq!(
            holds.admit(202, fault(1, PAGE + 0x1000, 8), OPEN),
            Admit::Resume
        );
        assert_eq!(holds.admit(202, level(2), OPEN), Admit::Resume);
    }

    // The defect caught: any free slot went to any fault, so the 16 threads of
    // one process held every slot and the fault of every other process was
    // killed at once.
    #[test]
    fn a_process_that_fills_the_slots_loses_its_newest_hold_to_another()
    {
        let mut holds = Holds::new(STALL);
        let pages = |at: u64| PAGE + at * 0x1000;
        for at in 0..SLOTS as u64
        {
            let slot = slot_of(holds.admit(at, fault(1, pages(at), 7), SHORT));
            holds.arrived(slot);
            assert_eq!(holds.crowded(), None);
        }
        // Each other process's fault is held, and each costs process 1 its
        // newest hold.
        for other in 0..SLOTS as u64 - 1
        {
            assert!(holds.nearly_full());
            let slot = slot_of(holds.admit(100, level(10 + other), SHORT));
            holds.arrived(slot);
            let victim = holds.crowded().expect("no hold to end");
            let Some(Ended::Forward(held)) = holds.end(victim, Why::Crowded, Found::Fault)
            else
            {
                panic!("not forwarded");
            };
            assert_eq!(held.fault, fault(1, pages(SLOTS as u64 - 1 - other), 7));
            assert_eq!(holds.crowded(), None);
        }
        // Sixteen processes with one hold each: none takes another's.
        assert_eq!(holds.admit(200, level(99), SHORT), Admit::Full);
        // One of them that faults again takes the last slot and loses its own
        // other hold for it, the one that has arrived.
        let again = slot_of(holds.admit(201, fault(10, pages(1), 7), SHORT));
        let victim = holds.crowded().expect("no hold to end");
        assert_ne!(victim, again);
        assert_eq!(holds.held(victim).map(|h| h.fault), Some(level(10)));
    }

    #[test]
    fn the_most_holds_are_ended_first_and_an_arrived_one_before_one_that_has_not()
    {
        let mut holds = Holds::new(STALL);
        // Process 1 holds three, process 2 two, eleven others one each.
        let ones: Vec<usize> = (0..3)
            .map(|at| slot_of(holds.admit(at, fault(1, PAGE + at * 0x1000, 7), SHORT)))
            .collect();
        for at in 0..2
        {
            let slot = slot_of(holds.admit(50, fault(2, PAGE + at * 0x1000, 7), SHORT));
            holds.arrived(slot);
        }
        for process in 10..21
        {
            slot_of(holds.admit(60, level(process), SHORT));
        }
        slot_of(holds.admit(70, level(30), SHORT));
        // None of process 1's has arrived: its newest. With the first arrived,
        // that one.
        assert_eq!(holds.crowded(), ones.last().copied());
        holds.arrived(ones[0]);
        assert_eq!(holds.crowded(), Some(ones[0]));
        // One not arrived ends undelivered.
        assert!(matches!(
            holds.end(ones[2], Why::Crowded, Found::Nothing),
            Some(Ended::Undelivered(_))
        ));
    }

    #[test]
    fn a_full_memory_of_resumes_forgets_the_largest_shares_soonest()
    {
        let mut holds = Holds::new(STALL);
        assert_eq!(holds.admit(0, level(2), OPEN), Admit::Resume);
        for at in 1..SLOTS as u64
        {
            let one = fault(1, PAGE + at * 0x1000, 8);
            assert_eq!(holds.admit(at, one, OPEN), Admit::Resume);
        }
        // Process 2's entry expires first, and process 1's soonest goes, for a
        // fault that waited out the pause.
        let slot = slot_of(holds.admit(60, level(3), OPEN));
        holds.arrived(slot);
        assert_eq!(holds.next_end(OPEN), Some(60 + RETRY_MS));
        assert_eq!(resume(&mut holds, slot).turn, Turn::Retry);
        let is_repeat = |holds: &mut Holds, fault: Fault| {
            let slot = slot_of(holds.admit(101, fault, SHORT));
            let turn = holds.held(slot).map(|h| h.turn);
            let _ = holds.cancel(slot);
            turn == Some(Turn::Repeat)
        };
        assert!(is_repeat(&mut holds, level(2)));
        assert!(is_repeat(&mut holds, level(3)));
        assert!(is_repeat(&mut holds, fault(1, PAGE + 0x2000, 8)));
        assert!(!is_repeat(&mut holds, fault(1, PAGE + 0x1000, 8)));
    }

    // The defect caught: with more pages faulting in turn than crashd
    // remembers, each resume forgot the page whose repeat came next, so every
    // fault was a first one, resumed at once with a fresh deadline, for as long
    // as memmgr declined it.
    #[test]
    fn faults_declined_for_ever_are_resumed_at_a_bounded_rate()
    {
        let of_one = |count: u64| -> Vec<Fault> {
            (0..count)
                .map(|at| fault(1, PAGE + at * 0x1000, 7))
                .collect()
        };
        let of_many =
            |count: u64| -> Vec<Fault> { (0..count).map(|p| fault(p, PAGE, 7)).collect() };
        // The room each waits for reads as there, by the draw room or the
        // level, and memmgr backs none of them.
        for (faults, rooms) in [
            (of_one(SLOTS as u64 + 1), DRAW_ONLY),
            (of_one(SLOTS as u64 + 1), OPEN),
            (of_one(40), OPEN),
            (of_many(SLOTS as u64 + 1), DRAW_ONLY),
            (of_many(40), OPEN),
        ]
        {
            let mut holds = Holds::new(STALL);
            let mut arriving: std::collections::VecDeque<Fault> = faults.into();
            let mut last: Vec<(Key, u64)> = Vec::new();
            let mut at_once = 0;
            for now in 0..STALL - 1
            {
                let mut resumed = Vec::new();
                for slot in holds.opened(now, rooms)
                {
                    resumed.push(resume(&mut holds, slot).fault);
                }
                if let Some(next) = arriving.pop_front()
                {
                    match holds.admit(now, next, rooms)
                    {
                        Admit::Resume =>
                        {
                            at_once += 1;
                            resumed.push(next);
                        }
                        Admit::Hold { slot, .. } => holds.arrived(slot),
                        Admit::Full =>
                        {}
                    }
                    if let Some(slot) = holds.crowded()
                    {
                        let _ = holds.end(slot, Why::Crowded, Found::Fault);
                    }
                }
                for fault in resumed
                {
                    let before = last.iter().rfind(|(key, _)| *key == fault.key);
                    assert!(
                        before.is_none_or(|(_, at)| now - at >= RETRY_MS),
                        "{fault:?} resumed twice within the pause"
                    );
                    last.push((fault.key, now));
                    arriving.push_back(fault);
                }
            }
            assert_eq!(at_once, SLOTS, "a page not remembered was resumed at once");
        }
    }

    #[test]
    fn a_first_fault_crashd_cannot_remember_waits_out_the_pause()
    {
        let mut holds = Holds::new(STALL);
        for at in 0..SLOTS as u64
        {
            assert_eq!(holds.admit(at, level(at), OPEN), Admit::Resume);
        }
        // Its memory there: held for the pause, with no line.
        let slot = slot_of(holds.admit(100, level(50), OPEN));
        let held = holds.held(slot).expect("no hold");
        assert_eq!((held.turn, held.logged), (Turn::Retry, false));
        assert_eq!(
            (held.resume_at, held.deadline),
            (100 + RETRY_MS, 100 + STALL)
        );
        let _ = holds.cancel(slot);
        // Short, a first hold for the whole stall, whose memory coming back at
        // once does not resume it at once.
        let slot = slot_of(holds.admit(100, level(50), SHORT));
        let held = holds.held(slot).expect("no hold");
        assert_eq!((held.turn, held.logged), (Turn::First, true));
        assert_eq!(holds.opened(100, OPEN).count(), 0);
        assert_eq!(holds.opened(100 + RETRY_MS, OPEN).count(), 1);
        let _ = holds.cancel(slot);
        // The first entry's deadline passes and leaves room for one.
        assert_eq!(holds.admit(STALL, level(50), OPEN), Admit::Resume);
    }

    // The defect caught: a restore that lost the draw room to another draw
    // waited on the level alone from its repeat on, and was forwarded at its
    // deadline though the room opened again.
    #[test]
    fn a_repeat_that_finds_the_draw_room_closed_goes_on_waiting_for_it()
    {
        let mut holds = Holds::new(STALL);
        let restore = fault(1, PAGE, 7);
        let slot = slot_of(holds.admit(0, restore, SHORT));
        holds.arrived(slot);
        assert_eq!(holds.opened(10, DRAW_ONLY).count(), 1);
        resume(&mut holds, slot);
        let slot = slot_of(holds.admit(20, restore, SHORT));
        holds.arrived(slot);
        let held = holds.held(slot).expect("no hold");
        assert_eq!(
            (held.turn, held.waits),
            (Turn::Repeat, Waits::LevelOrDrawRoom)
        );
        assert_eq!(held.deadline, STALL);
        assert_eq!(holds.opened(20, DRAW_ONLY).count(), 0);
        assert_eq!(
            holds.opened(20 + RETRY_MS, DRAW_ONLY).collect::<Vec<_>>(),
            [slot]
        );
        resume(&mut holds, slot);
        // The next finds the room open, which did not back it.
        let slot = slot_of(holds.admit(50, restore, DRAW_ONLY));
        assert_eq!(holds.held(slot).map(|h| h.waits), Some(Waits::Level));
    }

    #[test]
    fn a_withdrawn_fault_frees_its_slot_and_is_not_remembered()
    {
        // The held thread's process is destroyed, or its page-fault class
        // rebound: the slot's endpoint holds nothing when crashd ends the
        // hold, whichever way it ends.
        let mut holds = Holds::new(STALL);
        for why in [Why::RoomOpened, Why::Due, Why::Reask, Why::Crowded]
        {
            let slot = slot_of(holds.admit(0, level(1), SHORT));
            holds.arrived(slot);
            assert_eq!(holds.arrived_slots().collect::<Vec<_>>(), [slot]);
            let Some(Ended::Withdrawn(held)) = holds.end(slot, why, Found::Nothing)
            else
            {
                panic!("not withdrawn");
            };
            assert_eq!(held.fault, level(1));
            assert!(!holds.any());
        }
        // The page faulting afresh is a first fault, held for a whole stall.
        assert_eq!(
            holds.admit(100, level(1), SHORT),
            Admit::Hold {
                slot: 0,
                deadline: 100 + STALL
            }
        );
    }

    #[test]
    fn memory_back_before_the_fault_arrives_keeps_the_hold()
    {
        // crashd's redirect reply returned, but the faulting thread has not
        // run since: its fault is not queued on the slot's endpoint yet.
        let mut holds = Holds::new(STALL);
        let slot = slot_of(holds.admit(0, level(1), SHORT));
        assert_eq!(holds.end(slot, Why::RoomOpened, Found::Nothing), None);
        assert!(holds.any());
        // Nothing to wake for but its deadline and its arrival.
        assert_eq!(holds.next_end(OPEN), Some(STALL));
        holds.arrived(slot);
        assert_eq!(holds.next_end(OPEN), Some(0));
        resume(&mut holds, slot);
        // A receive that finds the fault before its arrival was seen resumes
        // it too.
        let slot = slot_of(holds.admit(10, level(2), SHORT));
        resume(&mut holds, slot);
    }

    #[test]
    fn a_fault_not_arrived_at_its_deadline_is_undelivered_and_not_remembered()
    {
        let mut holds = Holds::new(STALL);
        let slot = slot_of(holds.admit(0, level(1), SHORT));
        assert_eq!(holds.due(STALL).collect::<Vec<_>>(), [slot]);
        let Some(Ended::Undelivered(held)) = holds.end(slot, Why::Due, Found::Nothing)
        else
        {
            panic!("not undelivered");
        };
        assert_eq!(held.fault, level(1));
        // The slot is free again, its endpoint replaced by crashd; the same
        // page faulting afresh is a first fault.
        assert_eq!(
            holds.admit(STALL + 1, level(1), SHORT),
            Admit::Hold {
                slot,
                deadline: 2 * STALL + 1
            }
        );
    }

    #[test]
    fn a_retired_slot_holds_no_fault_and_a_cancelled_one_is_reused()
    {
        let mut holds = Holds::new(STALL);
        holds.retire(0);
        let slot = slot_of(holds.admit(0, level(1), SHORT));
        assert_eq!(slot, 1);
        assert_eq!(holds.cancel(slot).map(|h| h.fault), Some(level(1)));
        assert!(!holds.any());
        for process in 0..SLOTS as u64 - 1
        {
            slot_of(holds.admit(2, level(process), SHORT));
        }
        assert_eq!(holds.admit(3, level(99), SHORT), Admit::Full);
    }

    // The defect caught: memmgr's latch, which keeps it evicting for a commit
    // overrun, clears when the draw room opens; a draw that closes the room
    // before crashd reads it left the held fault waiting on a room nothing
    // would open, until its stall passed. Each arrived commit overrun is
    // re-asked then, and no other fault.
    #[test]
    fn a_short_room_memmgr_does_not_evict_for_reasks_each_arrived_commit_overrun()
    {
        let mut holds = Holds::new(STALL);
        let a = slot_of(holds.admit(0, fault(1, PAGE, 11), SHORT));
        let b = slot_of(holds.admit(0, fault(2, PAGE, 11), SHORT));
        let record = slot_of(holds.admit(0, fault(3, PAGE, 8), SHORT));
        let demand = slot_of(holds.admit(0, fault(4, PAGE, 7), SHORT));
        let late = slot_of(holds.admit(0, fault(5, PAGE, 11), SHORT));
        for slot in [a, b, record, demand]
        {
            holds.arrived(slot);
        }
        // memmgr evicting, or the room open: nothing to re-ask.
        assert_eq!(holds.reasks(0, SHORT).count(), 0);
        let open_idle = Rooms {
            draw: Room::Open,
            ..IDLE
        };
        assert_eq!(holds.reasks(0, open_idle).count(), 0);
        // Short and idle: both arrived commit overruns, not the fault still on
        // its way, nor those of codes 8 and 7.
        assert_eq!(holds.reasks(0, IDLE).collect::<Vec<_>>(), [a, b]);
        for slot in [a, b]
        {
            assert!(matches!(
                holds.end(slot, Why::Reask, Found::Fault),
                Some(Ended::Resume(_))
            ));
        }
        assert_eq!(holds.end(late, Why::Reask, Found::Nothing), None);
        // memmgr backs A's retry: nothing comes back for it. It declines B's,
        // which comes back as a repeat: held to its first hold's deadline, and
        // re-asked again only after the pause.
        assert!(matches!(
            holds.admit(10, fault(2, PAGE, 11), SHORT),
            Admit::Hold {
                deadline: STALL,
                ..
            }
        ));
        holds.arrived(a);
        assert_eq!(holds.held(a).map(|h| h.turn), Some(Turn::Repeat));
        assert_eq!(holds.reasks(10, IDLE).count(), 0);
        assert_eq!(holds.next_end(IDLE), Some(10 + RETRY_MS));
        assert_eq!(holds.reasks(10 + RETRY_MS, IDLE).count(), 1);
    }
}
