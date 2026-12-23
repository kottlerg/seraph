// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/table/src/lib.rs

//! sessiond's bookkeeping, as pure host-tested logic
//! (services/sessiond/README.md).
//!
//! [`Slots`] is a table that grows on demand, whose entries are named by a key
//! of their slot and a generation and whose slots are pinned while a thread
//! uses what an entry holds; [`Tables`] holds sessiond's sessions and
//! interfaces in two of them, with the quota, the console reserve and the
//! closing an open meets. sessiond keeps its `Tables` behind one lock, and no
//! operation of this crate allocates under it. [`Key`] tells the two kinds of
//! candidate key sessiond lists apart: a session's carries
//! [`SESSION_KEY_BIT`], and a job's is the key procmgr's `LIST_JOBS` gave
//! the job, drawn below bit 47, which never carries it. [`Page`] places the
//! entries of a `LIST_CANDIDATES` walk on the page a cursor asks for.
//! [`session_name`] is the name a session is listed under. Nothing here makes a
//! syscall.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod held;
pub mod identity;
pub mod slots;
pub mod tables;

pub use slots::{Slots, Storage};
pub use tables::{
    HangUp, Interface, Limits, OwnerStorage, OwnersChange, OwnersMount, Refused, Reserve, Restarts,
    Session, Tables, ViewCaps,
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
    /// Before the cursor: on an earlier page.
    Skip,
    /// At this index of the page.
    Take(usize),
    /// After the page: the walk stops.
    Full,
}

/// One page of a `LIST_CANDIDATES` walk: the cursor is the ordinal of the
/// first entry the page holds, counted over the walk's entries in their
/// order, and the page holds at most `room` of them. The walk is made again
/// for every page, so an entry that appears or goes between two pages moves
/// the later entries by one place: a later page may then repeat an entry or
/// miss one, which oomd's next act lists again.
pub struct Page
{
    cursor: u64,
    skip: u64,
    room: usize,
    taken: usize,
}

impl Page
{
    /// The page that starts at `cursor` and holds at most `room` entries.
    #[must_use]
    pub const fn new(cursor: u64, room: usize) -> Self
    {
        Self {
            cursor,
            skip: cursor,
            room,
            taken: 0,
        }
    }

    /// Place the walk's next entry.
    pub fn place(&mut self) -> Place
    {
        if self.skip > 0
        {
            self.skip = self.skip.saturating_sub(1);
            return Place::Skip;
        }
        if self.taken >= self.room
        {
            return Place::Full;
        }
        let index = self.taken;
        self.taken = self.taken.saturating_add(1);
        Place::Take(index)
    }

    /// Whether the page holds `room` entries, so a further entry would not fit.
    #[must_use]
    pub const fn is_full(&self) -> bool
    {
        self.taken >= self.room
    }

    /// The entries the page holds.
    #[must_use]
    pub const fn count(&self) -> usize
    {
        self.taken
    }

    /// The cursor that resumes the walk after this page: past every entry it
    /// holds, so greater than its own whenever the page is not empty.
    #[must_use]
    pub fn next_cursor(&self) -> u64
    {
        self.cursor
            .saturating_add(u64::try_from(self.taken).unwrap_or(u64::MAX))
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

    #[test]
    fn pages_cover_the_walk_once_and_their_cursor_advances()
    {
        // A walk of seven entries, in pages of three.
        let mut seen = Vec::new();
        let mut cursor = 0;
        loop
        {
            let mut page = Page::new(cursor, 3);
            for entry in 0..7
            {
                match page.place()
                {
                    Place::Skip => assert!(entry < cursor),
                    Place::Take(index) => seen.push((cursor, index, entry)),
                    Place::Full => break,
                }
            }
            let count = page.count();
            if count < 3
            {
                assert!(!page.is_full());
                break;
            }
            assert!(page.next_cursor() > cursor);
            cursor = page.next_cursor();
        }
        let entries: Vec<u64> = seen.iter().map(|&(_, _, e)| e).collect();
        assert_eq!(entries, [0, 1, 2, 3, 4, 5, 6]);
        assert_eq!(seen.get(3), Some(&(3, 0, 3)));
    }

    #[test]
    fn a_cursor_past_the_walk_gives_an_empty_page()
    {
        let mut page = Page::new(4, 3);
        for _ in 0..2
        {
            assert_eq!(page.place(), Place::Skip);
        }
        assert_eq!(page.count(), 0);
        assert_eq!(page.next_cursor(), 4);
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
