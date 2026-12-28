// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/logd/src/sessions.rs

//! The sessions' log endpoints (`services/logd/docs/ipc-interface.md`
//! § Session minter and § Session endpoints; `services/logd/docs/sinks.md`
//! § Session origin).
//!
//! A session minter's requests arrive on the master log endpoint, and once its
//! request gate has admitted them are read by `log_labels::decode_minter` and
//! served by the owner ([`serve_minter`]). An opened session's
//! receive side joins the session wait set ([`SET`]), whose one thread, the
//! session thread, serves every session endpoint ([`spawn`]): it
//! checks each message against `log_labels::SESSION_TABLE`, and hands it to
//! the owner through the lent buffer `internal::SESSION_MESSAGE` and an
//! `internal::SESSION_LINE` call, so the owner stays the one holder of
//! logd's state; a session reader's request goes the same way through an
//! `internal::SESSION_READ` call, whose answer the owner leaves in the lent
//! buffer, and the owner answers it through the scope the session's
//! `OPEN_SESSION` carried; an `END_SESSION` ends the session through an
//! `internal::SESSION_END` call. The thread calls nothing but the owner, and
//! the runtime's object slab to make a chunk of the session readers'
//! subscription pool when a reader's `LOG_SUBSCRIBE` finds it full
//! ([`read_through_owner`]) and the wait set, since the owner makes no
//! object.
//!
//! A minter can revoke the receive side it handed over, and the wait set then
//! still reports the endpoint while a call is queued on it, whose capability
//! neither the thread can receive on nor the owner take out of the set. logd
//! hears of the loss only then: a session whose receive side is gone stays
//! open until such a report, until the set is made again, or until its minter
//! ends it. A removal that fails ends the whole set, which takes every member
//! out of it; the session thread makes the next one, which the open sessions
//! join ([`renew`]).
//!
//! The session thread reads a session's receive side from [`RECEIVES`], by
//! the slot its wait-set token names, outside the owner's state. The owner
//! deletes a session's caps only where the thread cannot be using them: in
//! the thread's own `SESSION_LINE` and `SESSION_END` calls, or after a
//! `RESET_SESSIONS` once [`SERVING`] shows the thread out of its read and
//! receive on that slot ([`Sessions::reap`]). The thread announces the slot
//! in [`SERVING`] before it reads the receive side, and the owner clears the
//! receive side before it reads [`SERVING`], both sequentially consistent:
//! so either the owner sees the thread at the slot and leaves the caps for
//! later, or the thread reads 0 and receives nothing.

use core::sync::atomic::{AtomicU64, Ordering};

use ipc::IpcMessage;
use ipc::badge::Badge;
use ipc::gate::{Admitted, gate};
use ipc::log_labels::{
    LOG_SESSIONS_MAX, LogOp, Minter, MinterOp, MinterRequest, Open, SESSION_FULL, SESSION_INVALID,
    SESSION_NO_MEMORY, SESSION_OK, SESSION_SERVICE, SESSION_TABLE, Scope, SessionId, SessionOp,
    decode_minter,
};
use ipc::log_query::{OriginEntry, OriginSession, QUERY_DENIED, QUERY_FULL, refusal};
use ipc::recv_guard::RecvGuard;
use ipc::serve::Reply;
use logd_slot_table::{SlotOrigin, SlotTable};
use std::os::seraph::ObjectGrant;
use std::sync::mpsc::{SendError, Sender};
use syscall_abi::SyscallError;

use crate::{delete_caps, internal};

/// [`SERVING`] while the session thread is at no slot.
const NOT_SERVING: u64 = u64::MAX;

/// Each slot's receive side, which the session thread receives on; 0 for a
/// slot with no open session. The owner stores a session's at its open,
/// before its receive side joins the wait set, and clears it when the
/// session leaves the set.
static RECEIVES: [AtomicU64; LOG_SESSIONS_MAX] = [const { AtomicU64::new(0) }; LOG_SESSIONS_MAX];

/// The slot whose receive side the session thread reads and receives on, or
/// whose message it serves; [`NOT_SERVING`] while it waits.
static SERVING: AtomicU64 = AtomicU64::new(NOT_SERVING);

/// The session wait set; 0 while there is none. The owner stores and ends it,
/// the session thread makes it.
static SET: AtomicU64 = AtomicU64::new(0);

/// How long the session thread waits before it tries again to make the wait
/// set, in milliseconds. A tuning value: it only spaces retries and bounds no
/// capacity.
const RENEW_BACKOFF_MS: u64 = 100;

/// The session table at logd's start, on end queue `end_queue`: the session
/// wait set made and the session thread spawned. The thread calls the owner
/// only for a session the owner opened, after the gate. Without either the
/// table has no slot, and every `OPEN_SESSION` is refused
/// `SESSION_NO_MEMORY`, and the failure is logged, so no borrow of logd's
/// state is held across this call.
pub fn start(end_queue: u64) -> Sessions
{
    if let Some((set, grant)) = create_set()
    {
        SET.store(set, Ordering::SeqCst);
        let kept = match spawn()
        {
            Some(gate) => match gate.send(grant)
            {
                Ok(()) => return Sessions::new(LOG_SESSIONS_MAX, end_queue),
                Err(SendError(grant)) => grant,
            },
            None => grant,
        };
        SET.store(0, Ordering::SeqCst);
        delete_caps(&[set]);
        if let Some(kept) = kept
        {
            std::os::seraph::object_slab_release(kept);
        }
    }
    crate::self_log("sessions: wait set or session thread start failed; serving none");
    Sessions::new(0, end_queue)
}

/// Make a session wait set, of `LOG_SESSIONS_MAX` members, with the grant
/// that gives its memory back once it is deleted, when it has one of its own;
/// `None` when it cannot be made.
fn create_set() -> Option<(u64, Option<ObjectGrant>)>
{
    #[expect(
        clippy::cast_possible_truncation,
        reason = "`LOG_SESSIONS_MAX` is 1024, which a `u32` holds"
    )]
    const MEMBERS: u32 = LOG_SESSIONS_MAX as u32;
    const _: () = assert!(MEMBERS <= syscall_abi::WAIT_SET_MAX_MEMBERS);
    std::os::seraph::object_slab_retype_reclaimable(
        std::os::seraph::wait_set_retype_bytes(u64::from(MEMBERS)),
        |slab| syscall::wait_set_create(slab, MEMBERS).ok(),
    )
}

/// Spawn the session thread, which serves the set in [`SET`] once it is sent
/// that set's grant on the returned sender, so the grant stays the caller's when
/// the thread cannot be spawned (`None`) or does not take it.
fn spawn() -> Option<Sender<Option<ObjectGrant>>>
{
    let (gate, granted) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("logd-sessions".into())
        .spawn(move || {
            let ipc_buf = std::os::seraph::current_ipc_buf();
            if !ipc_buf.is_null()
                && let Ok(grant) = granted.recv()
            {
                serve(grant, ipc_buf);
            }
        })
        .ok()?;
    Some(gate)
}

/// The session thread's loop: wait for a session's receive side, receive its
/// message, serve it, and send the reply alone before the next wait, on the
/// set whose memory `grant` gives back.
///
/// The wait blocks, so its failures are a [`RecvGuard`]'s (docs/ipc-design.md
/// § Receive-Failure Policy), but for the one that ends with the set, which
/// the thread then makes again. The receive does not block: one that finds no
/// message is no failure, and one whose capability is gone ends the session.
fn serve(mut grant: Option<ObjectGrant>, ipc_buf: *mut u64) -> !
{
    let mut reply = Reply::in_wait_set();
    let mut guard = RecvGuard::new(crate::recv_diag);
    loop
    {
        // SAFETY: ipc_buf is this thread's registered IPC buffer page; the
        // slot sends alone, so the endpoint is not read.
        unsafe { reply.flush(0, ipc_buf) };
        SERVING.store(NOT_SERVING, Ordering::SeqCst);
        let set = SET.load(Ordering::SeqCst);
        if set == 0
        {
            renew(&mut grant);
            continue;
        }
        let token = match syscall::wait_set_wait(set)
        {
            Ok(token) => token,
            Err(e) =>
            {
                // The owner stores 0 before it deletes the set.
                if SET.load(Ordering::SeqCst) == set
                {
                    guard.on_failure(e);
                }
                continue;
            }
        };
        let Some((slot, receive)) = u16::try_from(token).ok().and_then(|slot| {
            SERVING.store(u64::from(slot), Ordering::SeqCst);
            let receive = RECEIVES.get(usize::from(slot))?.load(Ordering::SeqCst);
            (receive != 0).then_some((slot, receive))
        })
        else
        {
            continue;
        };
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        match unsafe { ipc::ipc_try_recv(receive, ipc_buf) }
        {
            Ok(msg) =>
            {
                guard.on_success();
                serve_message(slot, &msg, &mut reply);
            }
            Err(e) if e == SyscallError::WouldBlock as i64 =>
            {}
            Err(e) if e == SyscallError::InvalidCapability as i64 =>
            {
                crate::self_log("sessions: a session's receive side is gone; session ended");
                if internal::call_words(internal::SESSION_END, &[u64::from(slot)]).is_none()
                {
                    guard.on_failure(e);
                }
            }
            Err(e) => guard.on_failure(e),
        }
    }
}

/// Make the session wait set again after the owner ended it, and have the
/// owner add the open sessions to it ([`internal::SESSION_RENEW`]). `grant`,
/// the ended set's, gives its memory back first, and becomes the new one's. A
/// call queued on a session's endpoint meanwhile is reported by the set its
/// receive side joins. A set that cannot be made is left for the next turn,
/// after [`RENEW_BACKOFF_MS`].
fn renew(grant: &mut Option<ObjectGrant>)
{
    // The owner stores that there is no set before it deletes the set, so the
    // thread can be here before the delete. A call the owner answers comes
    // after the request that made both, and the memory is given back only
    // once the set is deleted.
    if internal::call_words(internal::SESSION_RENEW, &[0]).is_none()
    {
        let _ = syscall::thread_sleep(RENEW_BACKOFF_MS);
        return;
    }
    if let Some(ended) = grant.take()
    {
        std::os::seraph::object_slab_release(ended);
    }
    if let Some((set, made)) = create_set()
    {
        let _ = internal::call_words(internal::SESSION_RENEW, &[set]);
        if SET.load(Ordering::SeqCst) == set
        {
            *grant = made;
            return;
        }
        delete_caps(&[set]);
        if let Some(made) = made
        {
            std::os::seraph::object_slab_release(made);
        }
    }
    let _ = syscall::thread_sleep(RENEW_BACKOFF_MS);
}

/// Serve `msg`, received on slot `slot`'s endpoint, leaving its reply in
/// `reply`: a refusal of the session table's, the owner's answer to a stream
/// message or to a reader's request, or `SESSION_OK` once an `END_SESSION`
/// has ended the session.
fn serve_message(slot: u16, msg: &IpcMessage, reply: &mut Reply)
{
    // A refusal deletes the caps the message moved.
    let op = match gate(&SESSION_TABLE, msg)
    {
        Ok(admitted) => admitted.op(),
        Err(refused) =>
        {
            reply.set(refused.reply());
            return;
        }
    };
    if op == SessionOp::End
    {
        let _ = internal::call_words(internal::SESSION_END, &[u64::from(slot)]);
        reply.set_status(SESSION_OK);
        return;
    }
    *internal::SESSION_MESSAGE.lender() = (slot, op, *msg);
    // A crash report's CRASH_ORIGIN is answered by the owner as a reader's
    // request is: from the session's origin, in the lent buffer.
    if matches!(op, SessionOp::Read(_) | SessionOp::CrashOrigin)
    {
        // The owner keeps or deletes the request's caps, and leaves its
        // answer, which a subscription's carries the token's copy in, in the
        // lent buffer; a call that did not reach it, or a growth of the
        // readers' pool that failed, leaves the request there.
        match read_through_owner()
        {
            Ok(()) =>
            {
                let answer = internal::SESSION_MESSAGE.lender().2;
                reply.set_or_delete_caps(answer);
            }
            Err(code) =>
            {
                crate::delete_caps(msg.caps());
                reply.set(refusal(code));
            }
        }
        return;
    }
    let answer = internal::call(&IpcMessage::new(internal::SESSION_LINE));
    reply.set(answer.unwrap_or(IpcMessage::new(0)));
}

/// Make the owner's [`internal::SESSION_READ`] call on the lent request:
/// `Ok` when the owner left its answer in the buffer. A `LOG_SUBSCRIBE` that
/// finds the session readers' pool with no free index is answered
/// [`internal::READ_GROW`]: this thread, which every reader's
/// `LOG_SUBSCRIBE` arrives on and so the pool's one grower, makes the chunk
/// the owner names (`crate::grow_reader_pool`), lends it in
/// [`internal::GROWN`] and calls once more, so the owner makes no object.
///
/// # Errors
/// The code the request is refused with: `QUERY_FULL` when the chunk is not
/// made, or not installed, and `QUERY_DENIED` when a call did not reach the
/// owner.
fn read_through_owner() -> Result<(), u64>
{
    let call = || internal::call(&IpcMessage::new(internal::SESSION_READ));
    let status = call().ok_or(QUERY_DENIED)?;
    if status.label != internal::READ_GROW
    {
        return (status.label == internal::READ_ANSWERED)
            .then_some(())
            .ok_or(QUERY_DENIED);
    }
    let (Ok(number), Ok(len)) = (
        usize::try_from(status.word(0)),
        usize::try_from(status.word(1)),
    )
    else
    {
        return Err(QUERY_FULL);
    };
    let (chunk, grant) = crate::grow_reader_pool(number, len).ok_or(QUERY_FULL)?;
    *internal::GROWN.lender() = Some((number, chunk));
    let status = call();
    let refused = internal::GROWN.lender().take();
    if let Some((_, refused)) = refused
    {
        crate::delete_chunk(&refused, grant);
        return Err(QUERY_FULL);
    }
    match status
    {
        Some(status) if status.label == internal::READ_ANSWERED => Ok(()),
        Some(_) => Err(QUERY_FULL),
        None => Err(QUERY_DENIED),
    }
}

/// What a slot of the session table holds.
enum State
{
    Free,
    /// An open session: its minter, the endpoint's receive side its
    /// `OPEN_SESSION` moved, its origin's session reference in the slot
    /// table, and its readers' scope.
    Open
    {
        minter: Minter,
        receive: u64,
        origin: u32,
        scope: Scope,
    },
    /// A session a `RESET_SESSIONS` ended while the session thread was at
    /// its slot: its receive side, left for [`Sessions::reap`].
    Dropping(u64),
}

/// One slot of the session table, with the generation of its last session.
struct Slot
{
    generation: u32,
    state: State,
}

/// The owner's session table: a slot per session logd can serve, and logd's
/// end queue. The session wait set is [`SET`].
pub struct Sessions
{
    slots: Vec<Slot>,
    /// RECV on logd's end queue, which procmgr posts logd's end to
    /// (`procmgr_labels::REGISTER_END_QUEUE`); 0 when it is not registered.
    end_queue: u64,
    /// The slots in [`State::Dropping`].
    dropping: usize,
}

impl Sessions
{
    /// An empty table of `slots` slots on end queue `end_queue`; with none, no
    /// session opens.
    pub fn new(slots: usize, end_queue: u64) -> Self
    {
        Self {
            slots: (0..slots)
                .map(|_| Slot {
                    generation: 0,
                    state: State::Free,
                })
                .collect(),
            end_queue,
            dropping: 0,
        }
    }

    /// Open a session of `minter` from `open`, its origin kept in `table`:
    /// its id, or the refusal code, the receive side then left to the caller.
    /// A cap that is not an endpoint's receive side is refused
    /// `SESSION_INVALID`: the wait set would take another object's, and
    /// report what no receive takes. While there is no wait set, the receive
    /// side joins the next one ([`Self::renew`]).
    fn open(&mut self, table: &mut SlotTable, minter: Minter, open: &Open)
    -> Result<SessionId, u64>
    {
        if self.slots.is_empty()
        {
            return Err(SESSION_NO_MEMORY);
        }
        if !is_receive_side(open.receive)
        {
            return Err(SESSION_INVALID);
        }
        let (index, slot) = self
            .slots
            .iter_mut()
            .enumerate()
            .find(|(_, slot)| matches!(slot.state, State::Free))
            .ok_or(SESSION_FULL)?;
        let id = SessionId {
            slot: u16::try_from(index).map_err(|_| SESSION_FULL)?,
            generation: slot.generation.wrapping_add(1).max(1),
        };
        let origin = table
            .open_session(OriginEntry {
                class: open.class,
                ended: false,
                owner: open.owner,
                session: Some(OriginSession {
                    id,
                    profile: open.profile,
                }),
            })
            .ok_or(SESSION_FULL)?;
        let receive = RECEIVES.get(index).ok_or(SESSION_FULL)?;
        receive.store(open.receive, Ordering::SeqCst);
        let set = SET.load(Ordering::SeqCst);
        if set != 0 && syscall::wait_set_add(set, open.receive, u64::from(id.slot)).is_err()
        {
            receive.store(0, Ordering::SeqCst);
            table.end_session(origin);
            return Err(SESSION_NO_MEMORY);
        }
        slot.generation = id.generation;
        slot.state = State::Open {
            minter,
            receive: open.receive,
            origin,
            scope: open.scope,
        };
        Ok(id)
    }

    /// The generation and the readers' scope of slot `slot`'s open session;
    /// `None` for a slot with none, whose reader logd refuses.
    pub fn reader(&self, slot: u16) -> Option<(u32, &Scope)>
    {
        let held = self.slots.get(usize::from(slot))?;
        match &held.state
        {
            State::Open { scope, .. } => Some((held.generation, scope)),
            State::Free | State::Dropping(_) => None,
        }
    }

    /// The readers' scope of the session of slot `slot` in its generation
    /// `generation`; `None` once that session has ended.
    pub fn scope_of(&self, slot: u16, generation: u32) -> Option<&Scope>
    {
        self.reader(slot)
            .filter(|&(held, _)| held == generation)
            .map(|(_, scope)| scope)
    }

    /// The origin's session reference of slot `slot`'s open session; `None`
    /// for a slot with none, whose message logd drops.
    pub fn origin_of(&self, slot: u16) -> Option<u32>
    {
        match self.slots.get(usize::from(slot))?.state
        {
            State::Open { origin, .. } => Some(origin),
            State::Free | State::Dropping(_) => None,
        }
    }

    /// Take slot `index`'s session out of the wait set and clear its receive
    /// side, its origin ended in `table`; that receive side, or `None` for a
    /// slot with no open session. A receive side that is gone cannot be taken
    /// out, and would be reported for the set's life, so the set is ended,
    /// which takes every member out, and the session thread, woken by its
    /// end, makes the next one ([`Self::renew`]).
    fn leave(&mut self, table: &mut SlotTable, index: usize) -> Option<u64>
    {
        let slot = self.slots.get_mut(index)?;
        let State::Open {
            receive, origin, ..
        } = slot.state
        else
        {
            return None;
        };
        slot.state = State::Free;
        let set = SET.load(Ordering::SeqCst);
        if set != 0 && syscall::wait_set_remove(set, receive).is_err()
        {
            SET.store(0, Ordering::SeqCst);
            delete_caps(&[set]);
        }
        if let Some(held) = RECEIVES.get(index)
        {
            held.store(0, Ordering::SeqCst);
        }
        table.end_session(origin);
        Some(receive)
    }

    /// End slot `slot`'s session on its `END_SESSION`, inside the session
    /// thread's `SESSION_END` call: by the endpoint's order every message
    /// queued before it has been served. Its receive side is deleted, so a
    /// SEND to it is dead once its minter deletes its own.
    pub fn end(&mut self, table: &mut SlotTable, slot: u64)
    {
        if let Some(receive) = usize::try_from(slot)
            .ok()
            .and_then(|index| self.leave(table, index))
        {
            delete_caps(&[receive]);
        }
    }

    /// Take `set`, which the session thread made after the last was ended, as
    /// the wait set, inside its `SESSION_RENEW` call: every open session's
    /// receive side joins it, and a session whose receive side cannot is
    /// ended, its origin in `table`, and its receive side deleted. A `set` of
    /// 0 is none to take: its call only follows the last one's end.
    pub fn renew(&mut self, table: &mut SlotTable, set: u64)
    {
        if set == 0 || SET.load(Ordering::SeqCst) != 0
        {
            return;
        }
        for index in 0..self.slots.len()
        {
            if let Some(&Slot {
                state: State::Open { receive, .. },
                ..
            }) = self.slots.get(index)
                && syscall::wait_set_add(set, receive, index as u64).is_err()
                && let Some(receive) = self.leave(table, index)
            {
                delete_caps(&[receive]);
            }
        }
        SET.store(set, Ordering::SeqCst);
    }

    /// End every session of `minter` (its `RESET_SESSIONS`): each leaves the
    /// wait set, and its receive side is deleted, or left for
    /// [`Self::reap`] when the session thread is at its slot. The sessions ended.
    fn reset(&mut self, table: &mut SlotTable, minter: Minter) -> u64
    {
        let mut ended = 0u64;
        for index in 0..self.slots.len()
        {
            let ours = self.slots.get(index).is_some_and(
                |slot| matches!(slot.state, State::Open { minter: m, .. } if m == minter),
            );
            if !ours
            {
                continue;
            }
            let Some(receive) = self.leave(table, index)
            else
            {
                continue;
            };
            ended = ended.saturating_add(1);
            if SERVING.load(Ordering::SeqCst) == index as u64
                && let Some(slot) = self.slots.get_mut(index)
            {
                slot.state = State::Dropping(receive);
                self.dropping = self.dropping.saturating_add(1);
            }
            else
            {
                delete_caps(&[receive]);
            }
        }
        ended
    }

    /// Delete the receive sides a reset left, and free their slots, for each slot the
    /// session thread is no longer at.
    pub fn reap(&mut self)
    {
        let serving = SERVING.load(Ordering::SeqCst);
        self.reap_where(|index| serving != index as u64);
    }

    /// Delete every receive side a reset left, and free their slots, from inside a
    /// call of the session thread's, made past its receive.
    pub fn reap_in_call(&mut self)
    {
        self.reap_where(|_| true);
    }

    /// Delete the receive side a reset left of each slot `free` takes, and
    /// free it.
    fn reap_where(&mut self, free: impl Fn(usize) -> bool)
    {
        if self.dropping == 0
        {
            return;
        }
        for (index, slot) in self.slots.iter_mut().enumerate()
        {
            if let State::Dropping(receive) = slot.state
                && free(index)
            {
                delete_caps(&[receive]);
                slot.state = State::Free;
                self.dropping = self.dropping.saturating_sub(1);
            }
        }
    }
}

/// Whether `cap` is an endpoint's receive side.
fn is_receive_side(cap: u64) -> bool
{
    syscall::cap_info(cap, syscall::CAP_INFO_TAG_RIGHTS).is_ok_and(|info| {
        info >> 32 == u64::from(syscall::CAP_TAG_ENDPOINT)
            && info & syscall::RIGHTS_EP_RECEIVE == syscall::RIGHTS_EP_RECEIVE
    })
}

/// The origin of a message slot `slot`'s endpoint delivered under `badge`,
/// with the badge its slot is keyed by: the badge's identity, so procmgr's
/// death post, which names the process badge, evicts the slot of a session
/// service's badge too; a crash report's badge whole
/// (`ipc::log_labels::CRASH_REPORT`), so its slot is kept apart from its
/// process's, as on the master log endpoint. `None` for a slot with no open
/// session.
pub fn sender(sessions: &Sessions, slot: u16, badge: u64) -> Option<(u64, SlotOrigin)>
{
    let session = sessions.origin_of(slot)?;
    let raw = badge;
    let badge = Badge::from_raw(badge);
    Some((
        if ipc::log_labels::is_crash_report(raw)
        {
            raw
        }
        else
        {
            badge.identity()
        },
        SlotOrigin {
            session,
            service: badge.kind() == SESSION_SERVICE,
        },
    ))
}

/// Serve a session minter's request `admitted`, of `op`, on the master log
/// endpoint, leaving its reply in `reply`: `OPEN_SESSION` opens a session on
/// the receive side it moved, kept on success and deleted otherwise;
/// `RESET_SESSIONS` ends every session of its minter, its reply to sessiond's
/// minter carrying a RECV copy of logd's end queue.
pub fn serve_minter(
    sessions: &mut Sessions,
    table: &mut SlotTable,
    op: MinterOp,
    admitted: &Admitted<'_, LogOp>,
    reply: &mut Reply,
)
{
    match decode_minter(op, admitted)
    {
        Ok((minter, MinterRequest::Open(open))) => match sessions.open(table, minter, &open)
        {
            Ok(id) => reply.set(IpcMessage::builder(SESSION_OK).word(0, id.word()).build()),
            Err(code) =>
            {
                crate::delete_caps(admitted.caps());
                reply.set_status(code);
            }
        },
        Ok((minter, MinterRequest::Reset)) =>
        {
            let ended = sessions.reset(table, minter);
            let copy = (minter == Minter::Sessiond && sessions.end_queue != 0)
                .then(|| syscall::cap_derive(sessions.end_queue, syscall::RIGHTS_EQ_RECV).ok())
                .flatten();
            match copy
            {
                Some(copy) =>
                {
                    reply.set_or_delete_caps(
                        IpcMessage::builder(SESSION_OK)
                            .word(0, ended)
                            .cap(copy)
                            .build(),
                    );
                }
                None => reply.set(IpcMessage::builder(SESSION_OK).word(0, ended).build()),
            }
        }
        Err(code) =>
        {
            crate::delete_caps(admitted.caps());
            reply.set_status(code);
        }
    }
}

/// Create logd's end queue, of one entry, and register it on logd with
/// procmgr through `procmgr_ep`, logd's own procmgr cap
/// (`procmgr_labels::REGISTER_END_QUEUE`): procmgr posts logd's end to it,
/// and sessiond, holding a RECV copy from its `RESET_SESSIONS`, opens its
/// sessions again on the logd that follows. The queue's RECV; 0 when it
/// cannot be made or registered, and sessiond's reset carries no copy.
pub fn register_end_queue(procmgr_ep: u64, ipc_buf: *mut u64) -> u64
{
    let slab_bytes = std::os::seraph::event_queue_retype_bytes(1, 0);
    let Some(queue) = std::os::seraph::object_slab_retype(slab_bytes, |slab| {
        syscall::event_queue_create(slab, 1).ok()
    })
    else
    {
        return 0;
    };
    let Ok(post) = syscall::cap_derive(queue, syscall::RIGHTS_EQ_POST)
    else
    {
        let _ = syscall::cap_delete(queue);
        return 0;
    };
    let msg = IpcMessage::builder(ipc::procmgr_labels::REGISTER_END_QUEUE)
        .word(0, 0)
        .cap(post)
        .build();
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer page; the
    // call moves `post` into procmgr's capability space.
    let reply = crate::capless(unsafe { ipc::ipc_call(procmgr_ep, &msg, ipc_buf) });
    // The copy is gone whatever the outcome, as for REGISTER_DEATH_EQ's.
    let _ = syscall::cap_delete(post);
    if reply.is_ok_and(|reply| reply.label == ipc::procmgr_errors::SUCCESS)
    {
        queue
    }
    else
    {
        let _ = syscall::cap_delete(queue);
        0
    }
}
