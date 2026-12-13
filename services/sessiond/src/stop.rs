// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/stop.rs

//! The stop endpoint's handlers: the work of the stop thread, which takes no
//! lock but the tables' and allocates nothing. A candidate's caps are used
//! under a pin on its session's slot, so a session another thread ends
//! meanwhile keeps its caps until the walk lets it go.

use ipc::{IpcMessage, procmgr_errors, procmgr_labels, stop_labels as stop};
use sessiond_table::{Key, Page, Place, SESSION_NAME_MAX, session_name};

use crate::{Sessiond, calls};

/// What a walk of the started sessions reads of one, under a pin on its slot.
#[derive(Clone, Copy)]
struct Started
{
    slot: usize,
    key: u64,
    handle: u64,
    node: u64,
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
            handle: session.handle,
            node: session.node,
        })
    }

    /// `LIST_CANDIDATES` from `cursor`: for each started session, in slot
    /// order, the session, then each child of its leader, a job.
    #[inline(never)]
    pub(crate) fn list(&self, cursor: u64) -> IpcMessage
    {
        let mut words = [0u64; syscall_abi::MSG_DATA_WORDS_MAX];
        let mut page = Page::new(cursor, stop::LIST_CANDIDATES_PAGE);
        let mut from = 0;
        while let Some(session) = self.next_started(from)
        {
            from = session.slot.saturating_add(1);
            let walked = list_session(&session, &mut page, &mut words);
            self.release_session(session.slot);
            match walked
            {
                Walk::More =>
                {}
                Walk::Full => break,
                Walk::Unavailable => return IpcMessage::new(stop::UNAVAILABLE),
            }
        }
        let count = page.count();
        let next = page.next_cursor().max(cursor.saturating_add(1));
        let [count_word, next_word, ..] = &mut words;
        *count_word = u64::try_from(count).unwrap_or(0);
        *next_word = next;
        let used = stop::HEADER_WORDS.saturating_add(count.saturating_mul(stop::CANDIDATE_WORDS));
        IpcMessage::builder(stop::SUCCESS)
            .words(0, words.get(..used).unwrap_or_default())
            .build()
    }

    /// `STOP_CANDIDATE` of `key`: a session's key ends the session, a job's
    /// destroys that child of the leader whose child it is.
    #[inline(never)]
    pub(crate) fn stop(&self, key: u64) -> IpcMessage
    {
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
            Key::Job(badge) =>
            {
                if badge == 0
                {
                    return IpcMessage::new(stop::NO_CANDIDATE);
                }
                let mut from = 0;
                while let Some(session) = self.next_started(from)
                {
                    from = session.slot.saturating_add(1);
                    let label = calls::destroy_child(session.handle, badge);
                    self.release_session(session.slot);
                    match label
                    {
                        Some(procmgr_errors::SUCCESS) =>
                        {
                            std::os::seraph::log!(
                                notice: "job {badge} of session {} stopped for a stop-authority holder",
                                session.slot
                            );
                            return IpcMessage::new(stop::SUCCESS);
                        }
                        Some(procmgr_errors::INVALID_BADGE) =>
                        {}
                        Some(_) | None => return IpcMessage::new(stop::UNAVAILABLE),
                    }
                }
                IpcMessage::new(stop::NO_CANDIDATE)
            }
        }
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

/// Place the session and each child of its leader on `page`, packing each
/// entry taken into `words`.
fn list_session(session: &Started, page: &mut Page, words: &mut [u64]) -> Walk
{
    match page.place()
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
            let _ =
                stop::pack_candidate(words, index, session.key, stop::RANK_SESSION, pages, name);
        }
        Place::Full => return Walk::Full,
    }
    let mut after = None;
    loop
    {
        let Some(reply) = calls::children(session.handle, after)
        else
        {
            return Walk::Unavailable;
        };
        let count = usize::try_from(reply.word(0)).unwrap_or(0);
        for entry in 0..count
        {
            let mut name = [0u8; ipc::svcmgr_labels::NAME_MAX];
            let Some((badge, len, pages)) =
                procmgr_labels::unpack_child_entry(reply.words(), entry, &mut name)
            else
            {
                break;
            };
            after = Some(badge);
            match page.place()
            {
                Place::Skip =>
                {}
                Place::Take(index) =>
                {
                    let name = name.get(..len).filter(|n| !n.is_empty()).unwrap_or(b"job");
                    let _ = stop::pack_candidate(words, index, badge, stop::RANK_JOB, pages, name);
                }
                Place::Full => return Walk::Full,
            }
        }
        if count < procmgr_labels::LIST_CHILDREN_PAGE
        {
            return Walk::More;
        }
    }
}
