// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/src/handed.rs

//! The pages an `FS_READ_MEMORY` of viewd's file backends hands over
//! ([`crate::tmpfs`], [`crate::apps`]): each a page of its own, filled with
//! a copy of the file's bytes, charged through the charge-only handle of the
//! open's session, so the reader's node pays for what the reader holds and a
//! read takes nothing from the file's own store. The page is held here, unmapped,
//! from the reply until the open's release of it.

use std::sync::{Mutex, MutexGuard, PoisonError};

use fs_session::charged::{Grant, PageWindow, release_page, request_page};
use fs_session::page::{Page, PageStore};
use fs_session::pool::HeldPage;
use fs_session::request::fund_held_page;
use fs_session::sessions::Sessions;
use ipc::IpcMessage;
use namespace_protocol::OpenRef;
use syscall_abi::{PAGE_SIZE, RIGHTS_MEM_MAP};

use crate::tmpfs::pages::{Pages, hold_headroom};

/// Pages one open holds at once: a reader's window of pages mapped at once.
const HOLDS_PER_OPEN: usize = 16;

/// The pages of one backend that `FS_READ_MEMORY` replies have handed over,
/// by the backing word of their held-page records: the slot's index.
pub(crate) struct Handed
{
    grants: Mutex<Vec<Option<Grant>>>,
}

impl Handed
{
    /// A table that holds no page.
    pub(crate) const fn new() -> Self
    {
        Self {
            grants: Mutex::new(Vec::new()),
        }
    }

    fn grants(&self) -> MutexGuard<'_, Vec<Option<Grant>>>
    {
        self.grants.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Hold `grant`: its backing word, or `None` when the table cannot grow.
    fn hold(&self, grant: Grant) -> Option<u64>
    {
        let mut grants = self.grants();
        let slot = if let Some(slot) = grants.iter().position(Option::is_none)
        {
            slot
        }
        else
        {
            grants.try_reserve(1).ok()?;
            grants.push(None);
            grants.len().checked_sub(1)?
        };
        *grants.get_mut(slot)? = Some(grant);
        drop(grants);
        u64::try_from(slot).ok()
    }

    /// Give back the page `backing` names
    /// (`fs_session::Driver::release_backing`).
    pub(crate) fn release(&self, backing: u64)
    {
        let grant = usize::try_from(backing)
            .ok()
            .and_then(|slot| self.grants().get_mut(slot)?.take());
        if let Some(grant) = grant
        {
            release_page(grant);
        }
    }

    /// Hand `grant`, filled and mapped nowhere, over on `open` under
    /// `cookie`, a page of the backend whose opens `sessions` holds: the
    /// client's map-only cap on it. `TOO_MANY_OPEN` otherwise, the page given
    /// back: when viewd's `CSpace` or the table is full, or the open is not
    /// live or holds its most pages.
    pub(crate) fn hand_over(
        &self,
        grant: Grant,
        open: OpenRef,
        cookie: u64,
        sessions: &Mutex<Sessions<Pages>>,
    ) -> Result<u64, u64>
    {
        let caps = syscall::cap_derive(grant.cap, RIGHTS_MEM_MAP).and_then(|ancestor| {
            syscall::cap_derive(ancestor, RIGHTS_MEM_MAP)
                .map(|child| (ancestor, child))
                .inspect_err(|_| {
                    let _ = syscall::cap_delete(ancestor);
                })
        });
        let Ok((ancestor, child)) = caps
        else
        {
            release_page(grant);
            return Err(ipc::fs_errors::TOO_MANY_OPEN);
        };
        let backing = self.hold(grant);
        let tracked = backing.is_some_and(|backing| {
            let entry = HeldPage {
                cookie,
                backing,
                ancestor_cap: ancestor,
                eviction_queued: false,
            };
            let mut sessions = sessions.lock().unwrap_or_else(PoisonError::into_inner);
            let state = sessions.state(open).unwrap_or_default();
            sessions.track(open, entry, HOLDS_PER_OPEN, state)
        });
        if tracked
        {
            return Ok(child);
        }
        let _ = syscall::cap_delete(child);
        let _ = syscall::cap_delete(ancestor);
        match backing
        {
            Some(backing) => self.release(backing),
            None => release_page(grant),
        }
        Err(ipc::fs_errors::TOO_MANY_OPEN)
    }
}

/// Make room for the record of a page `open` will hold, before the page is
/// taken: the charge-only handle of the open's session, which the page is
/// charged through. The code to answer otherwise.
pub(crate) fn fund(open: OpenRef, sessions: &Mutex<Sessions<Pages>>) -> Result<u64, u64>
{
    if !hold_headroom()
    {
        return Err(ipc::fs_errors::TOO_MANY_OPEN);
    }
    fund_held_page(open, sessions)?;
    let sessions = sessions.lock().unwrap_or_else(PoisonError::into_inner);
    sessions
        .session_of(open)
        .and_then(|id| sessions.charge_handle(id))
        .ok_or(ipc::fs_errors::INVALID_BADGE)
}

/// A page charged through `handle`, mapped in `window`: its grant and its
/// number; the code of the refusal otherwise, nothing kept.
pub(crate) fn take_page(window: &mut PageWindow, handle: u64) -> Result<(Grant, u32), u64>
{
    if !hold_headroom()
    {
        return Err(ipc::fs_errors::TOO_MANY_OPEN);
    }
    // SAFETY: the IPC buffer is the calling thread's registered one, and the
    // request it serves was read out of it before this call and is answered
    // after it.
    let grant = unsafe { request_page(handle, std::os::seraph::current_ipc_buf()) }?;
    match window.map(grant.cap)
    {
        Ok(no) => Ok((grant, no)),
        Err(code) =>
        {
            release_page(grant);
            Err(code)
        }
    }
}

/// A page charged through `handle` that `fill` wrote, mapped in `window` for
/// it alone and no longer mapped: its grant and `fill`'s value; the code of
/// the refusal otherwise, nothing kept but a page that will not unmap, which
/// stays charged until viewd ends.
pub(crate) fn filled_page<T>(
    window: &mut PageWindow,
    handle: u64,
    fill: impl FnOnce(&mut Page) -> Result<T, u64>,
) -> Result<(Grant, T), u64>
{
    let (grant, no) = take_page(window, handle)?;
    let filled = window
        .page_mut(no)
        .ok_or(ipc::fs_errors::IO_ERROR)
        .and_then(fill);
    if !window.unmap(no)
    {
        std::os::seraph::log!(warn: "a read's page could not be unmapped; it stays held");
        return Err(ipc::fs_errors::IO_ERROR);
    }
    match filled
    {
        Ok(value) => Ok((grant, value)),
        Err(code) =>
        {
            release_page(grant);
            Err(code)
        }
    }
}

/// The answer to a read of the file at `offset` under `cookie`: `page`, the
/// bytes of the file the page handed over holds from its start and the
/// client's cap on it; no byte and no cap at or past the file's end.
pub(crate) fn answer(offset: u64, cookie: u64, page: Option<(usize, u64)>) -> IpcMessage
{
    let success = IpcMessage::builder(ipc::fs_errors::SUCCESS);
    match page
    {
        Some((held, child)) =>
        {
            let in_page = offset % PAGE_SIZE;
            success
                .word(0, (held as u64).saturating_sub(in_page))
                .word(1, cookie)
                .word(2, in_page)
                .cap(child)
                .build()
        }
        None => success.word(0, 0).word(1, cookie).build(),
    }
}
