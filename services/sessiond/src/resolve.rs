// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/resolve.rs

//! The resolve thread: `RESOLVE_ENDPOINT` on sessiond's resolve endpoint,
//! by which a client session takes a SEND on an endpoint whose server's
//! profile renews its endpoints at each restart (`endpoint_restart =
//! revoke`; services/sessiond/README.md § Server endpoints).
//!
//! A resolver's badge names its session by the session's bootstrap identity
//! and the session's `uses` entry by its one right's bit. A resolve pins the
//! session, so its entry outlives the call, and hands out a copy of the
//! entry's resolved parent; when there is none, or the server's renewal has
//! revoked it, so the copy's derive fails, it makes another
//! (`crate::endpoints::Endpoints::resolved_parent`) and keeps it in the entry,
//! unless a resolve of the same entry kept one meanwhile, whose parent it
//! takes instead. The parent is revoked at the session's end with the
//! entry's other parents (`crate::endpoints::release_held`), and at the
//! server's next renewal with its original; a copy dies with its parent. No
//! syscall is made under the tables' lock.

use ipc::gate::gate;
use ipc::serve::{Reply, next_request};
use ipc::{IpcMessage, sessiond_labels as sl};
use syscall_abi::SyscallError;

use crate::Sessiond;

/// The wait after a failed receive before the next.
const RECV_RETRY_MS: u64 = 10;

impl Sessiond
{
    /// The resolve thread: serve the resolve endpoint, whose one receiver it
    /// is, so it sends each reply with its next receive (`Reply::new`).
    pub(crate) fn serve_resolves(&self, endpoint: u64) -> !
    {
        let ipc_buf = std::os::seraph::current_ipc_buf();
        let mut reply = Reply::new();
        loop
        {
            // SAFETY: ipc_buf is this thread's registered IPC buffer page.
            match unsafe { next_request(endpoint, &mut reply, ipc_buf) }
            {
                Ok(msg) => reply.set_or_delete_caps(self.answer_resolve(&msg)),
                Err(e) if e == SyscallError::Interrupted as i64 =>
                {}
                Err(e) =>
                {
                    std::os::seraph::log!(warn: "resolve receive failed, err={e}");
                    let _ = syscall::thread_sleep(RECV_RETRY_MS);
                }
            }
        }
    }

    /// Answer one request on the resolve endpoint: the gate refuses what
    /// `RESOLVE_TABLE` does not admit, its caps deleted; an admitted
    /// request is resolved ([`Self::resolve`]).
    fn answer_resolve(&self, msg: &IpcMessage) -> IpcMessage
    {
        let request = match gate(&sl::RESOLVE_TABLE, msg)
        {
            Ok(request) => request,
            Err(refused) => return refused.reply(),
        };
        let rights = request.rights().raw();
        match usize::try_from(rights.trailing_zeros())
        {
            Ok(index) if rights.is_power_of_two() => match self.resolve(request.identity(), index)
            {
                Ok(send) => IpcMessage::builder(sl::SUCCESS).cap(send).build(),
                Err(code) => IpcMessage::new(code),
            },
            _ => IpcMessage::new(sl::INVALID_ARGUMENT),
        }
    }

    /// A copy of the resolved parent of the `uses` entry of index `index`
    /// of the session whose bootstrap identity is `identity`, made first
    /// when the entry holds none that lives.
    ///
    /// # Errors
    /// `NO_SESSION` when no live session has the identity or the entry is no
    /// resolver's, `CREATE_FAILED` when sessiond's `CSpace` is short and
    /// cannot be topped up, and the errors of `Endpoints::resolved_parent`.
    fn resolve(&self, identity: u64, index: usize) -> Result<u64, u64>
    {
        let pinned = {
            let mut tables = self.tables();
            tables.session_of_identity(identity).and_then(|key| {
                let slot = tables.sessions.pin(key)?;
                let session = tables.sessions.at(slot).copied()?;
                Some((key, slot, session))
            })
        };
        let Some((key, slot, session)) = pinned
        else
        {
            return Err(sl::NO_SESSION);
        };
        let resolved = self.resolve_pinned(key, &session, index);
        self.release_session(slot);
        resolved
    }

    /// [`Self::resolve`] for the session `key` names, pinned by the caller,
    /// whose entry read `session` at the pin.
    fn resolve_pinned(
        &self,
        key: u64,
        session: &sessiond_table::Session,
        index: usize,
    ) -> Result<u64, u64>
    {
        let used = self
            .loaded
            .record(session.profile)
            .and_then(|record| record.uses.get(index))
            .filter(|_| session.held.used.get(index).is_some_and(|&r| r != 0))
            .ok_or(sl::NO_SESSION)?;
        let mut parent = session.held.resolved.get(index).copied().unwrap_or(0);
        for _ in 0..2
        {
            if parent != 0
                && let Ok(send) = syscall::cap_derive(parent, syscall::RIGHTS_EP_SEND_GRANT)
            {
                return Ok(send);
            }
            // The entry keeps the new parent, so sessiond's slots grow with it.
            if !crate::headroom::hold()
            {
                return Err(sl::CREATE_FAILED);
            }
            let made = self.endpoints.resolved_parent(used)?;
            parent = self.keep_resolved(key, index, parent, made);
        }
        Err(sl::CREATE_FAILED)
    }

    /// Keep `made`, a new resolved parent of the `uses` entry `index` of the
    /// session `key` names, in its entry in place of `dead`, the parent the
    /// resolve found dead or 0; the parent the entry holds after. A parent a
    /// resolve of the same entry kept meanwhile stays, and `made` is
    /// released; one the entry of a session retired meanwhile no longer
    /// holds is released too, and `made` with it, as the last pin's holder
    /// releases the entry's.
    fn keep_resolved(&self, key: u64, index: usize, dead: u64, made: u64) -> u64
    {
        let (kept, stale) = {
            let mut tables = self.tables();
            match tables
                .sessions
                .get_mut(key)
                .and_then(|session| session.held.resolved.get_mut(index))
            {
                Some(slot) if *slot == dead =>
                {
                    *slot = made;
                    (made, dead)
                }
                Some(slot) => (*slot, made),
                None => (0, made),
            }
        };
        if stale != 0
        {
            crate::endpoints::release_parent(stale);
        }
        kept
    }
}
