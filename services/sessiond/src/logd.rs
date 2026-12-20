// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/logd.rs

//! sessiond's calls to logd's session minter, `logd.sessions`
//! (services/logd/docs/ipc-interface.md § Session minter): each session's
//! log endpoint, opened before its view service and leader are created, the
//! source procmgr mints their log capabilities from, and the endpoint's end
//! (services/sessiond/README.md § Session log endpoints).
//!
//! A session's end on any thread revokes the parent of every SEND on its log
//! endpoint, which ends each process's capability on it, and posts the
//! endpoint to the end queue ([`Logd::close`]); the log end thread alone
//! sends `END_SESSION`, which logd answers after every line queued before
//! it ([`Logd::serve_ends`]). The restart thread waits on logd's end queue
//! and, on logd's end, opens every session sessiond holds open, those whose
//! end is queued included, on the logd that follows
//! ([`Logd::serve_restarts`]), apart from the one whose `END_SESSION` is in
//! flight, which it answers itself ([`answer_end`]). Only these two threads
//! and a session's open call logd, which never calls sessiond.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use ipc::IpcMessage;
use ipc::log_labels::{
    self as ll, Class, MinterRequest, Open, OwnerId, ProfileName, Scope, SessionId, minter_message,
};
use ipc::procmgr_labels::LogSource;
use syscall::EventEntry;
use syscall_abi::SyscallError;

use crate::calls::call;

/// Entries of the end queue: one for each session logd holds open at most
/// (`log_labels::LOG_SESSIONS_MAX`). An entry is a session sessiond ended
/// whose `END_SESSION` has not been answered, which [`Logd`] still holds, so
/// the queue is never full.
const END_ENTRIES: u32 = 1024;
const _: () = assert!(END_ENTRIES as usize == ll::LOG_SESSIONS_MAX);

/// What a session's open with logd made, which its session entry holds.
#[derive(Clone, Copy)]
pub struct Opened
{
    /// The endpoint's original, which [`Logd`] holds until logd answers the
    /// session's `END_SESSION`.
    pub endpoint: u64,
    /// The `SEND|GRANT` parent of every source procmgr is given
    /// ([`source`]).
    pub parent: u64,
}

/// A session logd serves, as an open sends it again on a logd that follows.
struct Session
{
    /// The endpoint's original.
    endpoint: u64,
    /// A charge-only handle to the session's services node, from which each
    /// open's copy is derived; memmgr refuses it once the node is released,
    /// which the session's end does before `END_SESSION` is answered.
    charge: u64,
    class: Class,
    owner: OwnerId,
    profile: ProfileName,
    /// The entries a reader on the session's endpoint is shown, resolved
    /// from its profile's `log_scope` at its open and sent again unchanged
    /// on each logd that follows.
    scope: Scope,
    /// Whether the current logd took the session's last open; `false` once
    /// a next logd refused it, until a later one takes it, and once a restart
    /// found its `END_SESSION` in flight.
    served: bool,
}

/// sessiond's side of the session minter.
pub struct Logd
{
    /// The session-minter SEND, seeded as `logd.sessions`.
    minter: u64,
    /// The end queue, an `EventQueue` sessiond made, with every right: an
    /// ended session's endpoint original, posted by [`Self::close`] and
    /// received by [`Self::serve_ends`].
    ends: u64,
    /// The receive copy of logd's end queue its last `RESET_SESSIONS`
    /// replied, which procmgr posts to once when that logd ends; 0 when logd
    /// gave none. Written only by the restart thread after [`Self::start`].
    restart_queue: AtomicU64,
    /// Every session logd serves, until logd answers its `END_SESSION`.
    /// Held across each `OPEN_SESSION` and `RESET_SESSIONS`, so a session
    /// opened while logd restarts is opened on the next logd too; taken with
    /// no other lock held.
    sessions: Mutex<Vec<Session>>,
    /// The original of the endpoint whose `END_SESSION` the log end thread
    /// sends and waits on; 0 while it sends none. Stored under the sessions'
    /// lock before the call and cleared under it after the call returns, with
    /// the session forgotten in that hold, so the restart thread, holding the
    /// lock, sees which session's `END_SESSION` is in flight: whether the
    /// logd that ended took it is not known, so that session is opened on no
    /// next logd, and the restart thread answers its `END_SESSION`
    /// ([`answer_end`]).
    ending: AtomicU64,
    /// Whether the `END_SESSION` on `ending` has returned, answered or
    /// failed: cleared when `ending` is stored, and set when the call returns,
    /// before the end thread takes the lock again, which ends
    /// [`answer_end`]'s wait.
    end_returned: AtomicBool,
}

impl Logd
{
    /// Start sessiond's side on the session minter `minter`: drop every
    /// session an earlier instance left (`RESET_SESSIONS`), whose reply
    /// carries logd's end queue, asked again while init-logd answers it
    /// before logd's handover (`SESSION_NOT_SERVED`), and make the end
    /// queue. `None`, logged, when a step fails: sessiond does not start
    /// without them.
    pub fn start(minter: u64) -> Option<Self>
    {
        let mut waited = false;
        let restart_queue = loop
        {
            match reset(minter)
            {
                Ok(queue) => break queue,
                Err(ll::SESSION_NOT_SERVED) =>
                {
                    if !waited
                    {
                        std::os::seraph::log!("waiting for logd's handover to open log sessions");
                        waited = true;
                    }
                    let _ = syscall::thread_sleep(crate::WAIT_RETRY_MS);
                }
                Err(_) => return None,
            }
        };
        let ends = std::os::seraph::object_slab_retype(
            std::os::seraph::event_queue_retype_bytes(u64::from(END_ENTRIES), 0),
            |slab| syscall::event_queue_create(slab, END_ENTRIES).ok(),
        );
        let Some(ends) = ends
        else
        {
            std::os::seraph::log!(error: "the logd end queue was not made");
            delete(restart_queue);
            return None;
        };
        Some(Self {
            minter,
            ends,
            restart_queue: AtomicU64::new(restart_queue),
            sessions: Mutex::new(Vec::new()),
            ending: AtomicU64::new(0),
            end_returned: AtomicBool::new(false),
        })
    }

    /// The sessions logd serves, locked. Each section leaves the list whole,
    /// so a poisoned lock is taken as it is.
    fn sessions(&self) -> MutexGuard<'_, Vec<Session>>
    {
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Slots sessiond keeps for each session on its side of logd, beyond its
    /// entry's: the charge handle each open's copy is derived from.
    pub const KEPT_SLOTS: u64 = 1;

    /// Slots [`Self::open`] takes beyond what it keeps: the receive copy, the
    /// `SEND|GRANT` and the charge handle's copy `OPEN_SESSION` moves.
    pub const OPEN_SLOTS: u64 = 3;

    /// Open a session's log endpoint with logd, of origin class `class`, the
    /// owner `owner`, the profile `profile` and the read scope `scope`,
    /// logd's memory for it charged to the node `node`: make the endpoint and keep the original, derive the
    /// `SEND|GRANT` parent and a charge-only handle to the node, and hand logd
    /// the receive copy, a `SEND|GRANT` on the original and a copy of the
    /// handle (`OPEN_SESSION`). logd's code on a failure (0 for a step of
    /// sessiond's own, or a call that failed), nothing left made.
    pub fn open(
        &self,
        class: Class,
        owner: [u8; 16],
        profile: &str,
        node: u64,
        scope: Scope,
    ) -> Result<Opened, u64>
    {
        let profile = ProfileName::new(profile.as_bytes()).ok_or(0u64)?;
        let endpoint = std::os::seraph::create_endpoint().ok_or(0u64)?;
        let Ok(parent) = syscall::cap_derive(endpoint, syscall::RIGHTS_EP_SEND_GRANT)
        else
        {
            delete(endpoint);
            return Err(0);
        };
        let charge = crate::vfsd::charge_handle(node).inspect_err(|_| {
            delete(parent);
            delete(endpoint);
        })?;
        let session = Session {
            endpoint,
            charge,
            class,
            owner: OwnerId(owner),
            profile,
            scope,
            served: true,
        };
        let mut sessions = self.sessions();
        match send_open(self.minter, &session)
        {
            Ok(_) =>
            {
                sessions.push(session);
                Ok(Opened { endpoint, parent })
            }
            Err(code) =>
            {
                drop(sessions);
                for cap in [charge, parent, endpoint]
                {
                    delete(cap);
                }
                Err(code)
            }
        }
    }

    /// Close the session `opened` names: revoke the parent, which ends every
    /// source procmgr holds and every capability minted from one, delete the
    /// parent, and post the endpoint's original to the end queue, on which
    /// the log end thread sends `END_SESSION`. No call and no lock: any
    /// thread, the stop thread's included, closes a session without waiting
    /// on logd.
    pub fn close(&self, opened: &Opened)
    {
        if opened.parent != 0
        {
            let _ = syscall::cap_revoke_all(opened.parent);
            delete(opened.parent);
        }
        if opened.endpoint == 0
        {
            return;
        }
        let entry = EventEntry {
            payload: opened.endpoint,
            tag: 0,
        };
        if let Err(e) = syscall::event_post_entry(self.ends, entry)
        {
            // Never full (`END_ENTRIES`): logd keeps the session until
            // sessiond's next instance resets its sessions; the revoke above
            // has ended every process's capability on it.
            std::os::seraph::log!(warn: "a log session's end was not queued, err={e}");
        }
    }

    /// The log end thread: for each session the end queue holds, send
    /// `END_SESSION` on its endpoint, on a SEND of `log_labels::END_BADGE`
    /// minted from the original, which logd answers once it has served every
    /// line queued before it; then forget the session and delete its
    /// original and its charge handle. A session no logd serves, since a
    /// next logd refused it, is forgotten with no call. The restart thread
    /// answers the `END_SESSION` in flight when logd ends ([`answer_end`]).
    /// Never returns.
    pub fn serve_ends(&self) -> !
    {
        loop
        {
            let entry = match syscall::event_recv_entry(self.ends, 0)
            {
                Ok(entry) => entry,
                Err(e) if e == SyscallError::Interrupted as i64 => continue,
                Err(e) =>
                {
                    std::os::seraph::log!(warn: "log end queue receive failed, err={e}");
                    let _ = syscall::thread_sleep(crate::WAIT_RETRY_MS);
                    continue;
                }
            };
            let endpoint = entry.payload;
            // A session no logd serves is forgotten with no call: its
            // `END_SESSION` would wait unanswered.
            let charge = self
                .take_end(endpoint)
                .unwrap_or_else(|| self.end_served(endpoint));
            delete(charge);
            delete(endpoint);
        }
    }

    /// Take the end of the session whose endpoint's original is `endpoint`,
    /// under the sessions' lock. A session no logd serves leaves the list in
    /// that hold, so no restart opens it again, and its charge handle is
    /// returned for the caller to delete with no `END_SESSION`. `None` for a
    /// session the current logd serves, whose `END_SESSION` the caller sends:
    /// its endpoint is stored in `ending` in that hold, so a restart of logd
    /// before the session is forgotten answers that `END_SESSION`
    /// ([`answer_end`]) rather than open the session again.
    fn take_end(&self, endpoint: u64) -> Option<u64>
    {
        let mut sessions = self.sessions();
        match sessions.iter().position(|s| s.endpoint == endpoint)
        {
            Some(at) if !sessions.get(at).is_some_and(|s| s.served) =>
            {
                Some(sessions.swap_remove(at).charge)
            }
            _ =>
            {
                self.end_returned.store(false, Ordering::SeqCst);
                self.ending.store(endpoint, Ordering::SeqCst);
                None
            }
        }
    }

    /// End the session whose endpoint's original is `endpoint`, which the
    /// current logd serves and whose end [`Self::take_end`] stored in
    /// `ending`: send its `END_SESSION`, then forget it and clear `ending` in
    /// one hold of the sessions' lock. Its charge handle, for the caller to
    /// delete.
    fn end_served(&self, endpoint: u64) -> u64
    {
        Self::send_end(endpoint);
        self.end_returned.store(true, Ordering::SeqCst);
        let mut sessions = self.sessions();
        let charge = sessions
            .iter()
            .position(|s| s.endpoint == endpoint)
            .map_or(0, |at| sessions.swap_remove(at).charge);
        self.ending.store(0, Ordering::SeqCst);
        drop(sessions);
        charge
    }

    /// Send `END_SESSION` on the endpoint whose original is `endpoint`, on a
    /// SEND of `log_labels::END_BADGE` minted from it, and wait for its
    /// answer.
    fn send_end(endpoint: u64)
    {
        match syscall::cap_derive_badge(endpoint, syscall::RIGHTS_EP_SEND, ll::END_BADGE)
        {
            Ok(end) =>
            {
                match call(end, &IpcMessage::new(ll::END_SESSION))
                {
                    Ok(reply) => delete_caps(&reply),
                    Err(e) =>
                    {
                        std::os::seraph::log!(warn: "END_SESSION to logd failed, err={e}");
                    }
                }
                delete(end);
            }
            Err(e) =>
            {
                std::os::seraph::log!(warn: "a log session's end badge was not minted, err={e}");
            }
        }
    }

    /// The restart thread: wait on logd's end queue and, on logd's end, drop
    /// what an earlier logd left on the next (`RESET_SESSIONS`, retried until
    /// it is answered), keep the receive copy of the next logd's end queue
    /// it replies, and open every session sessiond holds again on it, with a
    /// new receive copy, SEND and charge handle each, apart from the one
    /// whose `END_SESSION` is in flight, which it answers ([`answer_end`]):
    /// the logd that ended may have taken that `END_SESSION`, and a next logd
    /// would then keep the session with none to end it. Ends the thread when
    /// logd gave no end queue: no session then outlives logd.
    pub fn serve_restarts(&self) -> !
    {
        loop
        {
            let queue = self.restart_queue.load(Ordering::Relaxed);
            if queue == 0
            {
                std::os::seraph::log!(warn: "logd gave no end queue: no session's log endpoint outlives logd");
                syscall::thread_exit();
            }
            match syscall::event_recv_entry(queue, 0)
            {
                Ok(_) => (),
                Err(e) if e == SyscallError::Interrupted as i64 => continue,
                Err(e) =>
                {
                    std::os::seraph::log!(warn: "logd end queue receive failed, err={e}");
                    let _ = syscall::thread_sleep(crate::WAIT_RETRY_MS);
                    continue;
                }
            }
            let mut sessions = self.sessions();
            let next = loop
            {
                if let Ok(next) = reset(self.minter)
                {
                    break next;
                }
                let _ = syscall::thread_sleep(crate::WAIT_RETRY_MS);
            };
            delete(queue);
            self.restart_queue.store(next, Ordering::Relaxed);
            let mut opened = 0usize;
            let ending = self.ending.load(Ordering::SeqCst);
            let mut held = 0usize;
            for session in sessions.iter_mut()
            {
                if session.endpoint == ending
                {
                    session.served = false;
                    answer_end(session.endpoint, &self.end_returned);
                    continue;
                }
                held = held.saturating_add(1);
                session.served = match send_open(self.minter, session)
                {
                    Ok(_) => true,
                    Err(code) =>
                    {
                        std::os::seraph::log!(error: "a log session was not opened again on the next logd ({code:#x})");
                        false
                    }
                };
                if session.served
                {
                    opened = opened.saturating_add(1);
                }
            }
            drop(sessions);
            std::os::seraph::log!(
                "logd ended: {opened} of {held} sessions opened again on the next logd"
            );
        }
    }
}

/// The log source of the leader of the session whose parent is `parent`, as
/// a `CONFIGURE_TREE` round states it (`procmgr_labels::LOG_SOURCE_SESSION`):
/// an un-badged SEND derived from the parent. 0 when the copy cannot be made,
/// as `CREATE_FAILED` carries for a step of sessiond's own.
pub fn source(parent: u64) -> Result<LogSource, u64>
{
    derive_source(parent).map(|endpoint| LogSource::Session {
        endpoint,
        service: false,
    })
}

/// The log source of the view service of the session whose parent is
/// `parent`, as [`source`] is the leader's, of the service kind
/// (`procmgr_labels::LOG_SOURCE_SERVICE`).
pub fn service_source(parent: u64) -> Result<LogSource, u64>
{
    derive_source(parent).map(|endpoint| LogSource::Session {
        endpoint,
        service: true,
    })
}

/// An un-badged SEND derived from the parent `parent`; 0 when it cannot be
/// made.
fn derive_source(parent: u64) -> Result<u64, u64>
{
    syscall::cap_derive(parent, syscall::RIGHTS_EP_SEND).map_err(|_| 0)
}

/// Answer the `END_SESSION` the log end thread sends on the endpoint whose
/// original is `endpoint`, in flight when logd ended: receive on the
/// endpoint, answering and dropping each line the session's processes
/// queued before its end revoked their capabilities that the logd that
/// ended had not received, until that `END_SESSION`
/// (`log_labels::END_BADGE`) arrives and is answered too, or until
/// `end_returned` shows the call returned, as it does when the logd that
/// ended answered it, or ended holding it. The caller holds the sessions'
/// lock, so no other end starts meanwhile, and the end thread, past its
/// call, waits on that lock with `end_returned` set.
fn answer_end(endpoint: u64, end_returned: &AtomicBool)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    while !end_returned.load(Ordering::SeqCst)
    {
        // SAFETY: current_ipc_buf is the calling thread's registered IPC
        // buffer page.
        let msg = match unsafe { ipc::ipc_recv_timeout(endpoint, ipc_buf, crate::WAIT_RETRY_MS) }
        {
            Ok(msg) => msg,
            Err(e)
                if e == SyscallError::Interrupted as i64
                    || e == SyscallError::WouldBlock as i64 =>
            {
                continue;
            }
            Err(e) =>
            {
                std::os::seraph::log!(warn: "an unserved log session's end was not received, err={e}");
                return;
            }
        };
        delete_caps(&msg);
        // SAFETY: as above; a caller gone before the reply is no error here.
        let _ = unsafe { ipc::ipc_reply(&IpcMessage::new(ll::SESSION_OK), ipc_buf) };
        if msg.badge == ll::END_BADGE
        {
            return;
        }
    }
}

/// Send `OPEN_SESSION` for `session` on the minter `minter`, with copies of
/// what it holds: logd's id of the session, or logd's code (0 when a copy
/// was not made or the call failed).
fn send_open(minter: u64, session: &Session) -> Result<u64, u64>
{
    let copies = (
        syscall::cap_derive(session.endpoint, syscall::RIGHTS_EP_RECEIVE),
        syscall::cap_derive(session.endpoint, syscall::RIGHTS_EP_SEND_GRANT),
        syscall::cap_derive(session.charge, syscall::RIGHTS_EP_SEND),
    );
    let (Ok(receive), Ok(send), Ok(charge)) = copies
    else
    {
        for cap in [
            copies.0.unwrap_or(0),
            copies.1.unwrap_or(0),
            copies.2.unwrap_or(0),
        ]
        {
            delete(cap);
        }
        return Err(0);
    };
    let msg = minter_message(&MinterRequest::Open(Open {
        receive,
        send,
        charge,
        class: session.class,
        owner: session.owner,
        profile: session.profile,
        scope: session.scope,
    }));
    let reply = call(minter, &msg);
    // The caps logd received have stale handles, whose delete the kernel
    // refuses; a call that failed before delivery left them here.
    for cap in [receive, send, charge]
    {
        delete(cap);
    }
    let reply = reply.map_err(|_| 0u64)?;
    delete_caps(&reply);
    match (reply.label, SessionId::from_word(reply.word(0)))
    {
        (ll::SESSION_OK, Some(id)) => Ok(id.word()),
        (ll::SESSION_OK, None) => Err(0),
        (code, _) => Err(code),
    }
}

/// Drop every session of sessiond's minter an earlier instance of sessiond
/// or of logd left (`RESET_SESSIONS`): the receive copy of logd's end queue
/// the reply carries, 0 when it carries none. The code on a refusal, logged
/// unless it is `SESSION_NOT_SERVED`, init-logd's answer before logd's
/// handover; 0, logged, when the call failed.
fn reset(minter: u64) -> Result<u64, u64>
{
    let reply = match call(minter, &minter_message(&MinterRequest::Reset))
    {
        Ok(reply) => reply,
        Err(e) =>
        {
            std::os::seraph::log!(warn: "RESET_SESSIONS to logd failed, err={e}");
            return Err(0);
        }
    };
    match (reply.label, reply.caps())
    {
        (ll::SESSION_OK, caps) =>
        {
            if reply.word(0) != 0
            {
                std::os::seraph::log!(
                    "logd dropped {} log sessions of an earlier instance",
                    reply.word(0)
                );
            }
            let queue = caps.first().copied().unwrap_or(0);
            for &cap in caps.iter().skip(1)
            {
                delete(cap);
            }
            Ok(queue)
        }
        (code, _) =>
        {
            delete_caps(&reply);
            if code != ll::SESSION_NOT_SERVED
            {
                std::os::seraph::log!(warn: "logd refused RESET_SESSIONS ({code:#x})");
            }
            Err(code)
        }
    }
}

/// Delete every cap `reply` carries.
fn delete_caps(reply: &IpcMessage)
{
    for &cap in reply.caps()
    {
        delete(cap);
    }
}

/// Delete `cap` when it is not 0.
fn delete(cap: u64)
{
    if cap != 0
    {
        let _ = syscall::cap_delete(cap);
    }
}
