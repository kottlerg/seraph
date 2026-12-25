// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/stop_labels.rs

//! The stop protocol every stop source serves, one module for every source
//! (docs/session-supervision.md § Stop Sources): a paged list of the
//! candidates the source would stop, and the stop of one, named by its key.
//! svcmgr serves it on its own endpoint for the service class; every other
//! source is a service whose recipe sets `stop_source`, which serves it on
//! the endpoint its recipe provides or, when the recipe sets `stop_endpoint =
//! yes`, on the stop endpoint svcmgr creates for it, whose RECV it receives in
//! its last bootstrap slot. svcmgr hands the holder of its stop authority a
//! SEND on that endpoint badged [`STOP_BADGE`], of the stop kind
//! [`STOP_AUTHORITY`] (`svcmgr_labels::LIST_STOP_SOURCES`).
//!
//! A source serves both labels only on a badge of the stop kind
//! ([`is_stop_badge`]), and its own labels avoid [`STOP_CANDIDATE`] and
//! [`LIST_CANDIDATES`]. A key names one candidate and no other across the
//! source's instances: the endpoint persists across the source's restarts, and
//! a stopper can hold a key it listed past one, so a source draws its keys
//! from a value of each instance's own (svcmgr's carry the service's instance;
//! sessiond seeds its slot generations, and a job's key is a random value
//! procmgr draws), and a key an earlier instance handed out names a candidate
//! of a later one with a probability of at most about 2^-31. A key need not
//! outlive its listing: sessiond's key of a job, which procmgr's `LIST_JOBS`
//! draws afresh at each listing's first page, names no job once another
//! listing starts, so a stopper stops by the keys of its latest walk.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use super::svcmgr_labels::{NAME_MAX, NAME_WORDS, pack_name, unpack_name};
use crate::badge::{Badge, Kind, Rights};
use crate::gate::{Count, Need, Row, WHOLE_LABEL};

/// The stop kind, kind 1 with no rights, on svcmgr's service endpoint and on
/// every stop source's (docs/capability-model.md § Kind and rights pattern):
/// the authority to call [`STOP_CANDIDATE`] and [`LIST_CANDIDATES`] on a
/// source's endpoint, and on svcmgr's also `svcmgr_labels::LIST_STOP_SOURCES`.
/// svcmgr alone mints it, as [`STOP_BADGE`]: on a SEND on its own service
/// endpoint it delivers to a service whose recipe sets
/// `stop_authority = yes`, in the bootstrap slot after the seeds and the
/// debug-authority cap, fresh on every launch and restart; and on each SEND a
/// `LIST_STOP_SOURCES` reply carries, derived from the source's endpoint. A
/// source's recipe provides only badged names, and no `provides` entry may
/// name this kind, so no holder of a name can mint it.
pub const STOP_AUTHORITY: Kind = Kind::new::<1>();

/// The badge svcmgr mints the stop kind with: [`STOP_AUTHORITY`] with no
/// rights over identity 0, which names nothing.
pub const STOP_BADGE: u64 = Badge::with_identity_bits(STOP_AUTHORITY, Rights::NONE, 0).raw();

/// Whether `badge` is of the stop kind ([`STOP_AUTHORITY`]): the test each
/// source makes before it serves [`STOP_CANDIDATE`] or [`LIST_CANDIDATES`].
#[must_use]
pub const fn is_stop_badge(badge: u64) -> bool
{
    Badge::from_raw(badge).grants(STOP_AUTHORITY, Rights::NONE)
}

/// Stop the candidate whose key is `data[0]`, through the authority the
/// source holds over it. The reply is [`SUCCESS`] once it is stopped,
/// [`NO_CANDIDATE`] when the key names no current candidate (it is gone,
/// never was one, or still runs under the key of a later listing),
/// [`UNAVAILABLE`] when the source cannot stop it now, and [`UNAUTHORIZED`] on
/// a badge of another kind than [`STOP_AUTHORITY`], or the request gate's
/// `REQUEST_REFUSED` from a source that serves through it ([`rows`]). A
/// refusal changes nothing.
pub const STOP_CANDIDATE: u64 = 5;

/// List the candidates the source would stop, one page per call.
/// `data[0]` is the cursor: 0 starts the walk, and each reply's `data[1]`
/// is the cursor that resumes it, greater than the one asked. The reply
/// carries the page's count in `data[0]`, the next cursor in `data[1]`,
/// then per entry [`CANDIDATE_WORDS`] words: the key, the rank, the pages
/// its memory budget subtree holds, its name's length, and the name's
/// bytes ([`pack_candidate`]); at most [`LIST_CANDIDATES_PAGE`] entries,
/// and a page shorter than that ends the walk. [`UNAVAILABLE`] when the
/// source cannot read its candidates now, [`UNAUTHORIZED`] on a badge
/// of another kind than [`STOP_AUTHORITY`], or the gate's refusal as for
/// [`STOP_CANDIDATE`].
pub const LIST_CANDIDATES: u64 = 6;

/// The stop protocol's labels.
pub const LABELS: [u64; 2] = [STOP_CANDIDATE, LIST_CANDIDATES];

/// The request gate's rows of the stop protocol (`crate::gate`), which a
/// source that serves through the gate puts in its table, with its own
/// operations `stop` for [`STOP_CANDIDATE`] and `list` for
/// [`LIST_CANDIDATES`]: each label on the stop kind with no right, one data
/// word and no capability.
#[must_use]
pub const fn rows<Op: Copy>(stop: Op, list: Op) -> [Row<Op>; 2]
{
    [
        stop_row(stop, STOP_CANDIDATE),
        stop_row(list, LIST_CANDIDATES),
    ]
}

/// The row of the stop label `opcode` as [`rows`] gives it.
const fn stop_row<Op>(op: Op, opcode: u64) -> Row<Op>
{
    Row {
        op,
        opcode,
        mask: WHOLE_LABEL,
        kind: STOP_AUTHORITY,
        rights: Need::Nothing,
        words: Count::exactly(1),
        caps: Count::exactly(0),
    }
}

/// Data words one [`LIST_CANDIDATES`] entry takes: the key, the rank, the
/// pages, the name's length, and the name in [`NAME_MAX`] bytes.
pub const CANDIDATE_WORDS: usize = 4 + NAME_WORDS;

/// Data words of a [`LIST_CANDIDATES`] reply before its first entry: the
/// count and the next cursor.
pub const HEADER_WORDS: usize = 2;

/// Entries one [`LIST_CANDIDATES`] reply carries at most: as many as fit
/// the data words after the header.
pub const LIST_CANDIDATES_PAGE: usize =
    (super::MSG_DATA_WORDS_MAX - HEADER_WORDS) / CANDIDATE_WORDS;

const _: () = core::assert!(LIST_CANDIDATES_PAGE >= 1);

/// The class code `svcmgr_labels::LIST_STOP_SOURCES` gives a source whose
/// recipe sets `stop_source = program`: the programs of sessions. svcmgr
/// is the service class's one source and is never listed.
pub const CLASS_PROGRAM: u64 = 1;

/// The rank of every candidate of the service class.
pub const RANK_SERVICE: u64 = 0;
/// The program class's rank of a job of rank `r` (a child of a session's
/// leader with every process below it): `r` itself, below `2^32` by its
/// type, so every job ranks below every session ([`rank_session`])
/// (docs/session-supervision.md § Stop Sources).
#[must_use]
pub const fn rank_job(r: u32) -> u64
{
    r as u64
}

/// The program class's rank of a whole session of rank `r`: `2^32 + r`,
/// so a session is stopped after every job, whatever either's `r`.
#[must_use]
pub const fn rank_session(r: u32) -> u64
{
    SESSION_RANK_BASE + r as u64
}

/// The rank every program-class rank of a session is offset by: `2^32`,
/// past every job's.
pub const SESSION_RANK_BASE: u64 = 1 << 32;

/// The program class's rank of a job of rank 0, every job's until a profile
/// gives its sessions a rank of their own.
pub const RANK_JOB: u64 = rank_job(0);
/// The program class's rank of a whole session of rank 0, every session's
/// until a profile gives it a rank of its own.
pub const RANK_SESSION: u64 = rank_session(0);

/// The least rank above every session's: `2^33`.
pub const RANK_ABOVE_SESSIONS: u64 = SESSION_RANK_BASE << 1;

const _: () = core::assert!(rank_session(u32::MAX) < RANK_ABOVE_SESSIONS);

/// The reply label of a handled request.
pub const SUCCESS: u64 = 0;
/// The caller's badge is not of the stop kind ([`STOP_AUTHORITY`]).
pub const UNAUTHORIZED: u64 = 1;
/// [`STOP_CANDIDATE`]: the key names no current candidate; nothing
/// changed.
pub const NO_CANDIDATE: u64 = 2;
/// The source cannot list or stop now (a service it calls is down, or
/// the stop failed); nothing changed.
pub const UNAVAILABLE: u64 = 3;

/// One entry of a [`LIST_CANDIDATES`] reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate
{
    /// The key [`STOP_CANDIDATE`] names it by.
    pub key: u64,
    /// Its rank within its source's class, the lower stopped first.
    pub rank: u64,
    /// The pages its memory budget subtree holds.
    pub pages: u64,
    /// Its name, zero-padded to [`NAME_MAX`].
    pub name: [u8; NAME_MAX],
    /// The name's length in bytes.
    pub len: usize,
}

/// Write entry `index` of a [`LIST_CANDIDATES`] reply into `words` (the
/// reply's data words, whose header the caller sets). Returns `false`,
/// writing nothing, when `name` is empty or longer than [`NAME_MAX`], or
/// the entry does not fit `words`.
pub fn pack_candidate(
    words: &mut [u64],
    index: usize,
    key: u64,
    rank: u64,
    pages: u64,
    name: &[u8],
) -> bool
{
    let mut packed = [0; NAME_WORDS];
    if name.is_empty() || pack_name(name, &mut packed).is_none()
    {
        return false;
    }
    let Some([key_word, rank_word, pages_word, len_word, name_words @ ..]) =
        entry_base(index).and_then(|base| words.get_mut(base..)?.get_mut(..CANDIDATE_WORDS))
    else
    {
        return false;
    };
    *key_word = key;
    *rank_word = rank;
    *pages_word = pages;
    *len_word = name.len() as u64;
    name_words.copy_from_slice(&packed);
    true
}

/// Read entry `index` of a [`LIST_CANDIDATES`] reply's data words
/// `words`. `None` when `index` is past the reply's count or its words,
/// or the entry's name length is 0 or past [`NAME_MAX`]; the reply is wire
/// input, so nothing is read past either bound.
#[must_use]
pub fn unpack_candidate(words: &[u64], index: usize) -> Option<Candidate>
{
    let count = usize::try_from(*words.first()?).ok()?;
    if index >= count
    {
        return None;
    }
    let [key, rank, pages, len_word, name_words @ ..] =
        words.get(entry_base(index)?..)?.get(..CANDIDATE_WORDS)?
    else
    {
        return None;
    };
    let len = usize::try_from(*len_word).ok()?;
    let name = unpack_name(name_words, len)?;
    Some(Candidate {
        key: *key,
        rank: *rank,
        pages: *pages,
        name,
        len,
    })
}

/// The first data word of entry `index` of a [`LIST_CANDIDATES`] reply,
/// past the header; `None` when it does not fit a `usize`.
fn entry_base(index: usize) -> Option<usize>
{
    index
        .checked_mul(CANDIDATE_WORDS)?
        .checked_add(HEADER_WORDS)
}

#[cfg(kani)]
mod proofs
{
    //! The contract of a `LIST_CANDIDATES` reply's entries (`crate::property`)
    //! on every reply of up to the header, one entry and a word of a second, at
    //! every index. The decoder reads an entry by its index, the count `words[0]`
    //! and the reply's word count only, so a longer reply moves the same bounds.

    use super::{CANDIDATE_WORDS, HEADER_WORDS};
    use crate::property;

    /// The longest reply the harnesses read: the header, one entry and a word
    /// of a second.
    const BASE: usize = HEADER_WORDS + CANDIDATE_WORDS + 1;

    /// An entry of any index of any reply up to `BASE` words is read exactly.
    /// The longest loop is the walk of a name's words or of a word's 8 bytes,
    /// so an unwind bound of `NAME_WORDS + 2` covers it.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_candidate_is_read_exactly()
    {
        let words: [u64; BASE] = kani::any();
        let count: usize = kani::any();
        kani::assume(count <= words.len());
        property::svcmgr::candidate_holds(&words[..count], kani::any());
    }

    /// A candidate read from any reply up to `BASE` words round-trips. Unwind
    /// bound as for the read.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_candidate_round_trips()
    {
        let words: [u64; BASE] = kani::any();
        let count: usize = kani::any();
        kani::assume(count <= words.len());
        property::svcmgr::candidate_round_trip_holds(&words[..count], kani::any());
    }
}

#[cfg(test)]
mod tests
{
    use crate::badge::{Badge, Kind, Rights};
    use crate::{MSG_DATA_WORDS_MAX, stop_labels, svcmgr_labels};

    // Defect caught: a stop source that serves its stop labels on a badge of
    // another kind (a client badge carrying a right), or
    // refuses svcmgr's stop badge.
    #[test]
    fn only_a_badge_of_the_stop_kind_is_a_stop_badge()
    {
        use stop_labels::{STOP_AUTHORITY, STOP_BADGE, is_stop_badge};
        assert!(is_stop_badge(STOP_BADGE));
        assert!(is_stop_badge(
            Badge::new(STOP_AUTHORITY, Rights::NONE, 9).unwrap().raw()
        ));
        assert!(!is_stop_badge(0));
        assert!(!is_stop_badge(1u64 << 61));
        assert!(!is_stop_badge(
            Badge::new(Kind::CLIENT, Rights::first::<12>(), 9)
                .unwrap()
                .raw()
        ));
        assert!(!is_stop_badge(
            Badge::new(Kind::new::<2>(), Rights::NONE, 0).unwrap().raw()
        ));
    }

    #[test]
    fn a_candidate_list_page_round_trips_every_field_and_name_length()
    {
        use stop_labels::{LIST_CANDIDATES_PAGE, pack_candidate, unpack_candidate};
        use svcmgr_labels::NAME_MAX;
        let long = [b'x'; NAME_MAX];
        let names: [&[u8]; 3] = [b"memhog", &long, b"a"];
        let mut words = [0u64; MSG_DATA_WORDS_MAX];
        for (i, name) in names.iter().enumerate()
        {
            let i64 = i as u64;
            assert!(pack_candidate(
                &mut words,
                i,
                u64::MAX - i64,
                i64,
                0x100 + i64,
                name
            ));
        }
        words[0] = names.len() as u64;
        for (i, name) in names.iter().enumerate()
        {
            let entry = unpack_candidate(&words, i).unwrap();
            let i64 = i as u64;
            assert_eq!(
                (entry.key, entry.rank, entry.pages, &entry.name[..entry.len]),
                (u64::MAX - i64, i64, 0x100 + i64, *name)
            );
            assert!(entry.name[entry.len..].iter().all(|&b| b == 0));
        }
        assert!(unpack_candidate(&words, names.len()).is_none());
        // A full page fits the message, and the entry past it does not.
        assert!(pack_candidate(
            &mut words,
            LIST_CANDIDATES_PAGE - 1,
            1,
            0,
            1,
            b"a"
        ));
        assert!(!pack_candidate(
            &mut words,
            LIST_CANDIDATES_PAGE,
            1,
            0,
            1,
            b"a"
        ));
    }

    #[test]
    fn a_candidate_entry_refuses_names_outside_one_to_name_max()
    {
        use stop_labels::{HEADER_WORDS, pack_candidate, unpack_candidate};
        use svcmgr_labels::NAME_MAX;
        let mut words = [0u64; MSG_DATA_WORDS_MAX];
        assert!(!pack_candidate(&mut words, 0, 1, 0, 7, b""));
        assert!(!pack_candidate(
            &mut words,
            0,
            1,
            0,
            7,
            &[b'n'; NAME_MAX + 1]
        ));
        assert_eq!(words, [0; MSG_DATA_WORDS_MAX]);
        assert!(pack_candidate(&mut words, 0, 1, 0, 7, b"job"));
        words[0] = 1;
        // A length the reply claims past NAME_MAX, or zero, is wire input
        // refused, not read.
        words[HEADER_WORDS + 3] = NAME_MAX as u64 + 1;
        assert!(unpack_candidate(&words, 0).is_none());
        words[HEADER_WORDS + 3] = 0;
        assert!(unpack_candidate(&words, 0).is_none());
    }

    #[test]
    fn a_candidate_index_whose_offset_overflows_is_refused()
    {
        use stop_labels::{CANDIDATE_WORDS, pack_candidate, unpack_candidate};
        let index = usize::MAX / CANDIDATE_WORDS + 1;
        let mut words = [0u64; MSG_DATA_WORDS_MAX];
        assert!(!pack_candidate(&mut words, index, 1, 0, 7, b"a"));
        assert_eq!(words, [0; MSG_DATA_WORDS_MAX]);
        words[0] = u64::MAX;
        assert!(unpack_candidate(&words, index).is_none());
    }
}
