// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/table/src/lib.rs

//! sessiond's bookkeeping, as pure host-tested logic
//! (services/sessiond/README.md).
//!
//! [`Slots`] is a table that grows on demand, whose entries are named by a key
//! of their slot and a generation and whose slots are pinned while a thread
//! uses what an entry holds; [`Tables`] holds sessiond's sessions and
//! interfaces in two of them, with each badge's share, the console's room and
//! the closing an open meets, and the places of the requests in flight.
//! sessiond keeps its `Tables` behind one lock, and no operation of this crate
//! allocates under it. [`Key`] tells the two kinds of
//! candidate key sessiond lists apart: a session's carries
//! [`SESSION_KEY_BIT`], and a job's is the key procmgr's `LIST_JOBS` gave
//! the job, drawn below bit 47, which never carries it. [`Page`] places the
//! entries of a `LIST_CANDIDATES` walk on the page a cursor asks for.
//! [`session_name`] is the name a session is listed under. [`waits`] holds the
//! waits that go on over the device phase of a system sleep. Nothing here makes
//! a syscall.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod held;
pub mod identity;
pub mod slots;
pub mod tables;
pub mod waits;

pub use slots::{Slots, Storage};
pub use tables::{
    Flight, HangUp, Hung, IN_FLIGHT, Interface, Limits, OwnerStorage, OwnersChange, OwnersMount,
    Refused, Reserve, Restarts, Session, Settled, Tables, Unregistered, ViewCaps, Watched,
    watch_end_queue,
};

/// The bit every session key carries. procmgr draws a job's listing key
/// below bit 47 (`procmgr_labels::LIST_JOBS`), so no job key carries it.
pub const SESSION_KEY_BIT: u64 = 1u64 << 63;

/// What a candidate key names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key
{
    /// A job: the key a `LIST_JOBS` listing of a session's leader gave it.
    Job(u64),
    /// A session: a key of the session table.
    Session(u64),
}

impl Key
{
    /// Read a key `STOP_CANDIDATE` names.
    #[must_use]
    pub const fn of(key: u64) -> Self
    {
        if key & SESSION_KEY_BIT == 0
        {
            Self::Job(key)
        }
        else
        {
            Self::Session(key)
        }
    }
}

/// The bit every bootstrap identity carries, the top bit of a badge's
/// 48-bit identity field (`ipc::badge::IDENTITY_MASK`), so no identity is 0
/// and no badge minted with one is the 0 an un-badged cap delivers, which
/// the kernel refuses to derive.
pub const BOOTSTRAP_IDENTITY_BIT: u64 = 1u64 << 47;

/// The bits of the key's generation a bootstrap identity keeps, below
/// [`BOOTSTRAP_IDENTITY_BIT`].
const BOOTSTRAP_GENERATION_MASK: u64 = 0x7FFF;

/// The identity of the badges sessiond mints for a session's view service
/// and its leader's resolvers: [`BOOTSTRAP_IDENTITY_BIT`], the low 15 bits of
/// the key's generation, and its slot in the low 32 bits, so
/// [`Tables::session_of_identity`] finds the session from its slot, and a
/// SEND of the slot's earlier session names it only when the two
/// generations agree in those bits.
#[must_use]
pub const fn bootstrap_identity(key: u64) -> u64
{
    BOOTSTRAP_IDENTITY_BIT | (((key >> 32) & BOOTSTRAP_GENERATION_MASK) << 32) | (key & 0xFFFF_FFFF)
}

/// The key `LIST_CANDIDATES` lists run `run` of the statement reader under,
/// for an instance whose random draw is `seed`: of a session's kind
/// ([`SESSION_KEY_BIT`]) of the slot [`READER_SLOT`], which no table reaches,
/// with the generation drawn from `seed` and moved on by each run. So a key
/// names one run, and a stop decided on an earlier run, of this instance or,
/// but for a chance of about 2^-31, of an earlier one, stops no later one.
#[must_use]
pub const fn reader_key(seed: u64, run: u64) -> u64
{
    let generation = seed.wrapping_add(run) & slots::GENERATION_MASK as u64;
    SESSION_KEY_BIT | (generation << slots::GENERATION_SHIFT) | READER_SLOT
}

/// The slot of a statement reader's key ([`reader_key`]).
const READER_SLOT: u64 = u32::MAX as u64;

/// Whether `key` names a run of the statement reader ([`reader_key`]).
#[must_use]
pub const fn is_reader_key(key: u64) -> bool
{
    key & SESSION_KEY_BIT != 0 && key & 0xFFFF_FFFF == READER_SLOT
}

/// The slot of a key: the low 32 bits.
#[must_use]
pub fn slot_of_key(key: u64) -> usize
{
    usize::try_from(key & u64::from(u32::MAX)).unwrap_or(usize::MAX)
}

/// Where one entry of a `LIST_CANDIDATES` walk goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place
{
    /// At or before the cursor: on an earlier page.
    Skip,
    /// At this index of the page.
    Take(usize),
    /// After the page, or past what a cursor can name: the walk stops.
    Full,
}

/// An entry of a `LIST_CANDIDATES` walk, in the walk's order: the
/// configuration reader, then each session in slot order, its jobs after it in
/// key order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry
{
    /// The configuration reader.
    Reader,
    /// The session in this slot.
    Session(usize),
    /// A job of the session in this slot, by its `LIST_JOBS` key.
    Job(usize, u64),
}

/// The bits of a cursor that hold a job's key, which procmgr draws below bit
/// 47 (`procmgr_labels::LIST_JOBS`); the 17 above hold the slot, one up.
const CURSOR_JOB_BITS: u32 = 47;

/// The cursor bits of a job's key.
const CURSOR_JOB_MASK: u64 = (1u64 << CURSOR_JOB_BITS) - 1;

/// The session slots a cursor can name. A session in a later one is not
/// listed.
pub const LISTED_SLOTS: usize = (1 << (u64::BITS - CURSOR_JOB_BITS)) - 1;

impl Entry
{
    /// The cursor that resumes the walk after this entry, greater than that
    /// of every entry before it and never 0, the walk's start; `None` for a
    /// slot past [`LISTED_SLOTS`].
    fn cursor(self) -> Option<u64>
    {
        let (slot, job) = match self
        {
            Self::Reader => return Some(1),
            Self::Session(slot) => (slot, 0),
            Self::Job(slot, key) => (slot, key & CURSOR_JOB_MASK),
        };
        if slot >= LISTED_SLOTS
        {
            return None;
        }
        let above = u64::try_from(slot).ok()?.checked_add(1)?;
        Some((above << CURSOR_JOB_BITS) | job)
    }
}

/// One page of a `LIST_CANDIDATES` walk: the cursor names the last entry the
/// walk placed (0 for none), as the session's slot and the job's key, and the
/// page holds at most `room` of the entries after it. So a later page starts
/// at the session the last one ended in and resumes that session's
/// `LIST_JOBS` listing after the last job placed ([`Self::first_slot`],
/// [`Self::jobs_after`]), and a whole listing asks for each job once. A
/// session that takes a slot the walk has passed is on the next listing.
pub struct Page
{
    cursor: u64,
    last: u64,
    room: usize,
    taken: usize,
}

impl Page
{
    /// The page that starts after `cursor` and holds at most `room` entries.
    #[must_use]
    pub const fn new(cursor: u64, room: usize) -> Self
    {
        Self {
            cursor,
            last: cursor,
            room,
            taken: 0,
        }
    }

    /// The first slot whose session the page walks: the one the cursor names,
    /// or 0.
    #[must_use]
    pub fn first_slot(&self) -> usize
    {
        usize::try_from((self.cursor >> CURSOR_JOB_BITS).saturating_sub(1)).unwrap_or(usize::MAX)
    }

    /// Where the `LIST_JOBS` listing of the session in `slot` starts:
    /// `None`, its first page, which draws the keys, on the walk's first page;
    /// otherwise after the last job placed when the cursor names the session,
    /// and before its first job (`Some(0)`) when it does not.
    #[must_use]
    pub fn jobs_after(&self, slot: usize) -> Option<u64>
    {
        if self.cursor == 0
        {
            return None;
        }
        let named = self.cursor >> CURSOR_JOB_BITS != 0 && self.first_slot() == slot;
        Some(
            if named
            {
                self.cursor & CURSOR_JOB_MASK
            }
            else
            {
                0
            },
        )
    }

    /// Place `entry`, the walk's next.
    pub fn place(&mut self, entry: Entry) -> Place
    {
        let Some(cursor) = entry.cursor()
        else
        {
            return Place::Full;
        };
        if cursor <= self.cursor
        {
            return Place::Skip;
        }
        if self.taken >= self.room
        {
            return Place::Full;
        }
        let index = self.taken;
        self.taken = self.taken.saturating_add(1);
        self.last = cursor;
        Place::Take(index)
    }

    /// The entries the page holds.
    #[must_use]
    pub const fn count(&self) -> usize
    {
        self.taken
    }

    /// The cursor that resumes the walk after this page's last entry: greater
    /// than its own, also when the page is empty.
    #[must_use]
    pub fn next_cursor(&self) -> u64
    {
        self.last.max(self.cursor.saturating_add(1))
    }
}

/// The longest name [`session_name`] writes: `session ` and the ten digits of
/// a `u32`.
pub const SESSION_NAME_MAX: usize = 18;

/// Write the name the session in `slot` is listed under, `session <slot>`, to
/// the front of `buf` and return it.
pub fn session_name(slot: u32, buf: &mut [u8; SESSION_NAME_MAX]) -> &[u8]
{
    const PREFIX: &[u8] = b"session ";
    let mut digits = [0u8; 10];
    let mut start = digits.len();
    let mut rest = slot;
    loop
    {
        start = start.saturating_sub(1);
        if let Some(digit) = digits.get_mut(start)
        {
            // The remainder of a division by 10 is below 10.
            *digit = b'0'.saturating_add(u8::try_from(rest % 10).unwrap_or(0));
        }
        rest /= 10;
        if rest == 0 || start == 0
        {
            break;
        }
    }
    let number = digits.get(start..).unwrap_or_default();
    let len = PREFIX.len().saturating_add(number.len());
    if let Some((head, tail)) = buf.get_mut(..len).map(|b| b.split_at_mut(PREFIX.len()))
    {
        head.copy_from_slice(PREFIX);
        tail.copy_from_slice(number);
    }
    buf.get(..len).unwrap_or_default()
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn a_key_without_the_session_bit_is_a_jobs_badge()
    {
        assert_eq!(Key::of(0x1234), Key::Job(0x1234));
        assert_eq!(Key::of(u64::MAX), Key::Session(u64::MAX));
    }

    /// One page of the walk stop.rs makes, over `sessions` (each the slot and
    /// its jobs' keys, ascending) and the entry of the `reader`, when one runs:
    /// the entries taken, the next cursor, and the jobs the page read of the
    /// sessions' listings.
    fn walk(
        cursor: u64,
        reader: Option<Entry>,
        sessions: &[(usize, Vec<u64>)],
    ) -> (Vec<Entry>, u64, usize)
    {
        let mut page = Page::new(cursor, 3);
        let mut taken = Vec::new();
        let mut read = 0;
        if let Some(entry) = reader
            && matches!(page.place(entry), Place::Take(_))
        {
            taken.push(entry);
        }
        'walk: for (slot, jobs) in sessions
        {
            if *slot < page.first_slot()
            {
                continue;
            }
            let after = page.jobs_after(*slot).unwrap_or(0);
            let session = core::iter::once(Entry::Session(*slot));
            let resumed = jobs.iter().filter(|&&key| key > after);
            let listed = resumed.map(|&key| Entry::Job(*slot, key));
            for entry in session.chain(listed)
            {
                read += usize::from(matches!(entry, Entry::Job(..)));
                match page.place(entry)
                {
                    Place::Skip =>
                    {}
                    Place::Take(index) =>
                    {
                        assert_eq!(index + 1, page.count());
                        taken.push(entry);
                    }
                    Place::Full => break 'walk,
                }
            }
        }
        (taken, page.next_cursor(), read)
    }

    // Defect caught: a listing that repeats or misses an entry at a page's
    // edge, or whose later pages read again each job the earlier ones placed,
    // so its cost is quadratic in the jobs.
    #[test]
    fn pages_cover_the_walk_once_and_read_each_job_about_once()
    {
        let most = CURSOR_JOB_MASK;
        let many: Vec<u64> = (1..=100).map(|n| n * 5).collect();
        let sessions = [
            (0, vec![1, 2, most]),
            (1, vec![]),
            (3, many),
            (9, vec![most]),
        ];
        for reader in [None, Some(Entry::Reader)]
        {
            let mut expected = Vec::new();
            expected.extend(reader);
            for (slot, jobs) in &sessions
            {
                expected.push(Entry::Session(*slot));
                expected.extend(jobs.iter().map(|&key| Entry::Job(*slot, key)));
            }
            let (mut seen, mut cursor, mut read, mut pages) = (Vec::new(), 0, 0, 0);
            loop
            {
                let (taken, next, jobs) = walk(cursor, reader, &sessions);
                assert!(next > cursor);
                read += jobs;
                pages += 1;
                cursor = next;
                let last = taken.len() < 3;
                seen.extend(taken);
                if last
                {
                    break;
                }
            }
            assert_eq!(seen, expected);
            // A page reads one job past its room at most.
            assert!(read <= 104 + pages, "{read} jobs read in {pages} pages");
        }
    }

    // Defect caught: a later page that reads a session's listing from a key
    // of another session's, or draws its keys anew.
    #[test]
    fn a_page_resumes_the_listing_of_the_session_its_cursor_names()
    {
        let first = Page::new(0, 3);
        assert_eq!((first.first_slot(), first.jobs_after(0)), (0, None));
        let after = |entry: Entry| Page::new(entry.cursor().unwrap(), 3);
        let reader = after(Entry::Reader);
        assert_eq!((reader.first_slot(), reader.jobs_after(0)), (0, Some(0)));
        let session = after(Entry::Session(4));
        assert_eq!((session.first_slot(), session.jobs_after(4)), (4, Some(0)));
        let job = after(Entry::Job(4, 77));
        assert_eq!((job.first_slot(), job.jobs_after(4)), (4, Some(77)));
        assert_eq!(job.jobs_after(5), Some(0));
        // No cursor names a slot past the last, and no cursor a caller can
        // send makes a page's next one equal it, but the last of all.
        let last = LISTED_SLOTS - 1;
        assert_eq!(Entry::Job(last, CURSOR_JOB_MASK).cursor(), Some(u64::MAX));
        assert_eq!(Entry::Session(LISTED_SLOTS).cursor(), None);
        let mut page = Page::new(0, 3);
        assert_eq!(page.place(Entry::Session(LISTED_SLOTS)), Place::Full);
        assert_eq!((page.count(), page.next_cursor()), (0, 1));
    }

    // Defect caught: a session in slot 0 whose generation has zero low bits
    // getting identity 0, so the per-session SEND would carry badge 0 (the
    // client kind is 0 and it has no right), which the kernel refuses to
    // derive, and its open would fail.
    #[test]
    fn a_bootstrap_identity_is_never_zero_and_keeps_slot_and_generation()
    {
        for generation in [0u64, 0x8000, 0x1_0000, 0x7FFF_0000]
        {
            let key = SESSION_KEY_BIT | (generation << 32);
            let identity = bootstrap_identity(key);
            assert_ne!(identity, 0);
            assert_eq!(
                identity & !((1u64 << 48) - 1),
                0,
                "within the identity field"
            );
            assert_eq!(slot_of_key(identity), 0);
        }
        let key = SESSION_KEY_BIT | (0x1234u64 << 32) | 9;
        let identity = bootstrap_identity(key);
        assert_eq!(slot_of_key(identity), 9);
        assert_ne!(identity, bootstrap_identity(key + (1u64 << 32)));
    }

    // Defect caught: two runs of the statement reader listed under one key,
    // so a stop oomd decided on one destroys the next; or a reader's key
    // read as a job's, or as the key of a session a table holds.
    #[test]
    fn a_reader_key_names_one_run_and_no_session()
    {
        let keys = [
            reader_key(7, 1),
            reader_key(7, 2),
            reader_key(8, 2),
            reader_key(u64::MAX, 1),
            reader_key(u64::from(slots::GENERATION_MASK), 2),
        ];
        assert_ne!(keys[0], keys[1], "the next run");
        assert_ne!(keys[1], keys[2], "another instance's");
        for key in keys
        {
            assert_eq!(Key::of(key), Key::Session(key));
            assert!(is_reader_key(key));
        }
        let mut sessions = Slots::seeded(7);
        let _ = sessions.adopt(Storage::with_capacity(1).unwrap());
        assert!(!is_reader_key(sessions.insert(()).unwrap()));
        assert!(sessions.get(keys[0]).is_none());
        assert!(!is_reader_key(u64::from(u32::MAX)), "a job's key");
    }

    #[test]
    fn session_names_spell_the_slot_in_decimal()
    {
        let mut buf = [0u8; SESSION_NAME_MAX];
        assert_eq!(session_name(0, &mut buf), b"session 0");
        assert_eq!(session_name(15, &mut buf), b"session 15");
        assert_eq!(session_name(u32::MAX, &mut buf), b"session 4294967295");
    }
}
