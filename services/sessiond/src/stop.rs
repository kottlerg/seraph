// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/stop.rs

//! The stop endpoint's handlers: the work of the stop thread, which takes no
//! lock but the tables', the configuration reader's (`statement::Reader`) and
//! the reaper's (`crate::ends`), held across no syscall and no heap allocation,
//! and allocates nothing. A candidate's caps are used under a pin on its
//! session's slot, so a session another thread ends meanwhile keeps its caps
//! until the walk lets it go; the reader's are used under its lock, which its
//! run takes to clear them before it deletes them.

use ipc::{IpcMessage, procmgr_errors, procmgr_labels, stop_labels as stop};
use sessiond_table::{Entry, Key, Page, Place, SESSION_NAME_MAX, is_reader_key, session_name};

use crate::statement::Running;
use crate::{Sessiond, calls};

/// What a walk of the started sessions reads of one, under a pin on its slot.
#[derive(Clone, Copy)]
struct Started
{
    slot: usize,
    key: u64,
    jobs: u64,
    node: u64,
    /// Its profile's rank `r` in image policy.
    rank: u32,
}

impl Sessiond
{
    /// Pin the first started session at or after slot `from`, and read it.
    fn next_started(&self, from: usize) -> Option<Started>
    {
        let mut tables = self.tables();
        let (slot, key) = tables.sessions.pin_next(from, |s| s.started)?;
        let session = tables.sessions.at(slot).copied().unwrap_or_default();
        drop(tables);
        Some(Started {
            slot,
            key,
            jobs: session.jobs,
            node: session.node,
            rank: session.rank,
        })
    }

    /// `LIST_CANDIDATES` from `cursor`: the configuration reader while one
    /// runs, at a job's rank of 0, so it is stopped before every session;
    /// then for each started session, in slot order, the session, then each
    /// job its leader started, in the key order of the leader's `LIST_JOBS`
    /// listing, each at its profile's rank.
    ///
    /// A listing's first page (`cursor` 0) starts a `LIST_JOBS` listing of
    /// every started session's jobs, which draws each job's key afresh, also
    /// of the sessions after a full page, so every job a later page reaches
    /// carries a key of this listing; a later page starts at the session the
    /// last one ended in and resumes its listing after the last job placed
    /// (`sessiond_table::Page`), drawing nothing, so the keys of its earlier
    /// pages still name their jobs and a page costs a bounded number of calls.
    /// A job started after the listing's first page carries no key of it and
    /// is listed from the next listing on.
    #[inline(never)]
    pub(crate) fn list(&self, cursor: u64) -> IpcMessage
    {
        let mut words = [0u64; syscall_abi::MSG_DATA_WORDS_MAX];
        let mut page = Page::new(cursor, stop::LIST_CANDIDATES_PAGE);
        // The first page draws each session's keys, also past its last entry.
        let draws = cursor == 0;
        let mut from = page.first_slot();
        let mut full = match self.list_reader(&mut page, &mut words)
        {
            Walk::More => false,
            Walk::Full => true,
            Walk::Unavailable => return IpcMessage::new(stop::UNAVAILABLE),
        };
        while let Some(session) = self.next_started(from)
        {
            from = session.slot.saturating_add(1);
            let walked = if full
            {
                // Only the draw is wanted; a call that fails leaves the
                // session's jobs on the keys they had.
                let _ = calls::jobs(session.jobs, None);
                Walk::Full
            }
            else
            {
                list_session(&session, &mut page, &mut words)
            };
            self.release_session(session.slot);
            match walked
            {
                Walk::More =>
                {}
                Walk::Full if draws => full = true,
                Walk::Full => break,
                Walk::Unavailable => return IpcMessage::new(stop::UNAVAILABLE),
            }
        }
        let count = page.count();
        let next = page.next_cursor();
        let [count_word, next_word, ..] = &mut words;
        *count_word = u64::try_from(count).unwrap_or(0);
        *next_word = next;
        let used = stop::HEADER_WORDS.saturating_add(count.saturating_mul(stop::CANDIDATE_WORDS));
        IpcMessage::builder(stop::SUCCESS)
            .words(0, words.get(..used).unwrap_or_default())
            .build()
    }

    /// `STOP_CANDIDATE` of `key`: a session's key ends the session, a job's
    /// destroys every process of the job, through the job root of the
    /// session whose listing gave the key (`DESTROY_JOB`); procmgr's keys
    /// are unique among its live jobs, so the job roots of the other
    /// sessions refuse it. The configuration reader's key destroys the run it
    /// was listed for.
    #[inline(never)]
    pub(crate) fn stop(&self, key: u64) -> IpcMessage
    {
        if is_reader_key(key)
        {
            return self.stop_reader(key);
        }
        match Key::of(key)
        {
            Key::Session(key) =>
            {
                let retired = {
                    let mut tables = self.tables();
                    if tables.sessions.get(key).is_some_and(|s| s.started)
                    {
                        tables.retire_session(key)
                    }
                    else
                    {
                        None
                    }
                };
                let Some(slot) = retired
                else
                {
                    return IpcMessage::new(stop::NO_CANDIDATE);
                };
                self.end_retired(slot, "stopped for a stop-authority holder");
                IpcMessage::new(stop::SUCCESS)
            }
            Key::Job(job) =>
            {
                if job == 0
                {
                    return IpcMessage::new(stop::NO_CANDIDATE);
                }
                let mut from = 0;
                while let Some(session) = self.next_started(from)
                {
                    from = session.slot.saturating_add(1);
                    let label = calls::destroy_job(session.jobs, job);
                    self.release_session(session.slot);
                    match label
                    {
                        Some(procmgr_errors::SUCCESS) =>
                        {
                            std::os::seraph::log!(
                                notice: "a job of session {} stopped for a stop-authority holder",
                                session.slot
                            );
                            return IpcMessage::new(stop::SUCCESS);
                        }
                        Some(procmgr_errors::INVALID_ARGUMENT | procmgr_errors::INVALID_BADGE) =>
                        {}
                        Some(_) | None => return IpcMessage::new(stop::UNAVAILABLE),
                    }
                }
                IpcMessage::new(stop::NO_CANDIDATE)
            }
        }
    }
}

impl Sessiond
{
    /// Place the configuration reader on `page` while one runs, packing it
    /// into `words` when taken.
    fn list_reader(&self, page: &mut Page, words: &mut [u64]) -> Walk
    {
        // Held across the node's read, so the run releases no node read.
        let running = self.reader.running();
        if running.handle == 0
        {
            return Walk::More;
        }
        let walk = match page.place(Entry::Reader)
        {
            Place::Skip => Walk::More,
            Place::Take(index) => match calls::node_pages(running.node)
            {
                Some(pages) =>
                {
                    let name = b"sessiond-reader";
                    let _ = stop::pack_candidate(
                        words,
                        index,
                        running.key,
                        stop::RANK_JOB,
                        pages,
                        name,
                    );
                    Walk::More
                }
                None => Walk::Unavailable,
            },
            Place::Full => Walk::Full,
        };
        drop(running);
        walk
    }

    /// `STOP_CANDIDATE` of the configuration reader's run listed under `key`:
    /// destroyed under its lock, so its run, which ends on its observed end,
    /// refuses the statement; `NO_CANDIDATE` once it was stopped or has ended,
    /// also while a later run is under way, and `UNAVAILABLE` when procmgr did
    /// not take the destroy, after which it stays a candidate.
    fn stop_reader(&self, key: u64) -> IpcMessage
    {
        let mut running = self.reader.running();
        if running.handle == 0 || running.key != key
        {
            return IpcMessage::new(stop::NO_CANDIDATE);
        }
        if !calls::destroy_process(running.handle)
        {
            return IpcMessage::new(stop::UNAVAILABLE);
        }
        // Its run lets its node go once it sees the end; until then the reader
        // is a dead process, and listing it would offer oomd nothing to free.
        *running = Running::default();
        drop(running);
        std::os::seraph::log!(notice: "the configuration reader stopped for a stop-authority holder");
        IpcMessage::new(stop::SUCCESS)
    }
}

/// How the walk of one session's entries ended.
enum Walk
{
    /// Every entry was placed or skipped: walk the next session.
    More,
    /// The page is full.
    Full,
    /// memmgr or procmgr did not answer.
    Unavailable,
}

/// Place the session and each job its leader started on `page`, packing each
/// entry taken into `words`; the leader's `LIST_JOBS` listing starts where
/// the page's cursor left it (`Page::jobs_after`).
fn list_session(session: &Started, page: &mut Page, words: &mut [u64]) -> Walk
{
    let mut after = page.jobs_after(session.slot);
    match page.place(Entry::Session(session.slot))
    {
        Place::Skip =>
        {}
        Place::Take(index) =>
        {
            let Some(pages) = calls::node_pages(session.node)
            else
            {
                return Walk::Unavailable;
            };
            let mut name = [0u8; SESSION_NAME_MAX];
            let slot = u32::try_from(session.slot).unwrap_or(u32::MAX);
            let name = session_name(slot, &mut name);
            let rank = stop::rank_session(session.rank);
            let _ = stop::pack_candidate(words, index, session.key, rank, pages, name);
        }
        Place::Full =>
        {
            // A first page draws the keys of this session too, as of every
            // session after a full page.
            if after.is_none()
            {
                let _ = calls::jobs(session.jobs, None);
            }
            return Walk::Full;
        }
    }
    loop
    {
        let Some(reply) = calls::jobs(session.jobs, after)
        else
        {
            return Walk::Unavailable;
        };
        let count = usize::try_from(reply.word(0)).unwrap_or(0);
        for entry in 0..count
        {
            let mut name = [0u8; ipc::svcmgr_labels::NAME_MAX];
            let Some((key, len, pages)) =
                procmgr_labels::unpack_job_entry(reply.words(), entry, &mut name)
            else
            {
                break;
            };
            after = Some(key);
            match page.place(Entry::Job(session.slot, key))
            {
                Place::Skip =>
                {}
                Place::Take(index) =>
                {
                    let name = name.get(..len).filter(|n| !n.is_empty()).unwrap_or(b"job");
                    let rank = stop::rank_job(session.rank);
                    let _ = stop::pack_candidate(words, index, key, rank, pages, name);
                }
                Place::Full => return Walk::Full,
            }
        }
        if count < procmgr_labels::LIST_JOBS_PAGE
        {
            return Walk::More;
        }
    }
}
