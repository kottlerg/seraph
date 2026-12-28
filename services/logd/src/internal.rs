// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/logd/src/internal.rs

//! The calls logd's own threads make to its owner thread
//! (`services/logd/docs/ipc-interface.md` § Owner thread): their labels, the
//! SEND they ride, and the buffers a caller lends the owner for a call.
//!
//! Each call goes to logd's own endpoint on a copy of the SEND procmgr seeded
//! logd with, so it carries logd's own process badge, which no other sender's
//! SEND carries (`ipc::log_badges`): the owner serves a message under that
//! badge as one of these calls, checked by a request gate of their own
//! ([`TABLE`]), and any other as a client's request. The owner never makes
//! one, since it would wait on itself; [`call`] asserts that in a debug build.

use core::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError, TryLockError};

use ipc::IpcMessage;
use ipc::gate::{Admitted, BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};
use ipc::log_labels::SessionOp;
use logd_slot_table::cursor::{Outcome, Written};
use syscall_abi::MSG_DATA_WORDS_MAX;

/// Retain a line of logd's (word 0: its level, word 1: its length, then its
/// bytes from word 2): a thread that does not own the state logs this way.
pub const OWN_LINE: u64 = 1;
/// Drain the death queue: the main thread's, when the queue is ready.
pub const DRAIN_DEATHS: u64 = 2;
/// End the subscriptions whose tokens' bindings posted to the event queue of
/// the chunk word 0 names (`logd_slot_table::subscriptions`): 0 for the
/// `logd.query` and `logd.follow` pools' chunk, 1 to `READER_CHUNKS` for
/// a session readers' chunk. A chunk out of that range, or not made, ends
/// nothing. The main thread's, when that chunk's queue is ready.
pub const END_SUBSCRIPTIONS: u64 = 3;
/// Take the resync's snapshot of the child slots; answered 0, or 1 when there
/// is no memory for it.
pub const RESYNC_SNAPSHOT: u64 = 4;
/// Evict every slot of the snapshot that the live list in [`LIVE`] lacks.
pub const RESYNC_EVICT: u64 = 5;
/// A sink's driver came up (its words [`settle_words`]'s). It first settles
/// what the writer wrote last, when the words name it, as [`WRITER_DONE`]
/// does.
pub const WRITER_ATTACH: u64 = 6;
/// A writer's next step (word 0: the sink's index), answered
/// [`NEXT_IDLE`], [`NEXT_DROPS`] or [`NEXT_ENTRY`].
pub const WRITER_NEXT: u64 = 7;
/// Copy the entry of one `seq` of a walk into the writer's lent buffer
/// (word 0: the sink's index, word 1: the `seq`); answered 1 when the journal
/// still holds it, 0 otherwise.
pub const WRITER_ENTRY: u64 = 8;
/// The writer settles what it wrote (its words [`settle_words`]'s), and asks
/// for its next step, answered as [`WRITER_NEXT`].
pub const WRITER_DONE: u64 = 9;
/// The writer gives up the entry it took, or its line naming the sink's
/// drops, which a driver lost with its endpoint (word 0: the sink's index).
pub const WRITER_RELEASE: u64 = 10;
/// Read the kernel log and retain its records, answered with a
/// [`PULLED_EMPTY`], [`PULLED_STALE`], [`PULLED_KEPT`] or [`PULLED_FAILED`]
/// label.
pub const KERNEL_PULL: u64 = 11;
/// Whether every holding `hold` sink has passed entry `seq` (word 0);
/// answered 1 when it has, 0 otherwise.
pub const KERNEL_PASSED: u64 = 12;
/// Serve the stream message the session thread lends in [`SESSION_MESSAGE`],
/// with the slot of the session endpoint it arrived on, as a sender of that
/// session's origin; answered as the master endpoint answers the message.
pub const SESSION_LINE: u64 = 13;
/// End the session of slot word 0 on its `END_SESSION`
/// (`crate::sessions::Sessions::end`).
pub const SESSION_END: u64 = 14;
/// Take the session wait set word 0 names, which the session thread made
/// after the owner ended the last (`crate::sessions::Sessions::renew`); the
/// owner keeps it when it stores it as `crate::sessions`' set. Word 0 is 0
/// for a call that only waits until the owner has deleted the last.
pub const SESSION_RENEW: u64 = 18;
/// Answer the session reader's request the session thread lends in
/// [`SESSION_MESSAGE`], with the slot of the session endpoint it arrived on,
/// through that session's scope: the owner first installs a chunk of the
/// session readers' pool lent in [`GROWN`], then leaves the answer in the
/// buffer in place of the request, and answers [`READ_ANSWERED`], or
/// [`READ_GROW`] when the pool must grow first.
pub const SESSION_READ: u64 = 17;
/// Move the queued identity asks into the asker's lent [`ASKS`]
/// (`crate::Asks`).
pub const IDENTITY_TAKE: u64 = 15;
/// Store procmgr's answer to one identity ask, which the asker lends in
/// [`ANSWER`], on the slot it was asked for.
pub const IDENTITY_ANSWER: u64 = 16;
/// The asker thread ends, its wait failed: the owner queues it no further ask
/// and gives up those it has not answered (`crate::end_asks`).
pub const IDENTITY_END: u64 = 19;

/// A writer's call, whose word 0 is its sink's index.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WriterOp
{
    /// [`WRITER_ATTACH`].
    Attach,
    /// [`WRITER_NEXT`].
    Next,
    /// [`WRITER_ENTRY`].
    Entry,
    /// [`WRITER_DONE`].
    Done,
    /// [`WRITER_RELEASE`].
    Release,
}

/// A call of one of logd's own threads.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum InternalOp
{
    /// [`OWN_LINE`].
    OwnLine,
    /// [`DRAIN_DEATHS`].
    DrainDeaths,
    /// [`END_SUBSCRIPTIONS`].
    EndSubscriptions,
    /// [`RESYNC_SNAPSHOT`].
    ResyncSnapshot,
    /// [`RESYNC_EVICT`].
    ResyncEvict,
    /// A writer's.
    Writer(WriterOp),
    /// [`KERNEL_PULL`].
    KernelPull,
    /// [`KERNEL_PASSED`].
    KernelPassed,
    /// [`SESSION_LINE`].
    SessionLine,
    /// [`SESSION_END`].
    SessionEnd,
    /// [`SESSION_RENEW`].
    SessionRenew,
    /// [`SESSION_READ`].
    SessionRead,
    /// [`IDENTITY_TAKE`].
    IdentityTake,
    /// [`IDENTITY_ANSWER`].
    IdentityAnswer,
    /// [`IDENTITY_END`].
    IdentityEnd,
}

/// The row of `op`, whose label is `opcode` and whose calls carry `words`
/// data words and no cap: on logd's own process badge, which is of the
/// client kind and carries no right.
const fn row(op: InternalOp, opcode: u64, words: Count) -> Row<InternalOp>
{
    Row {
        op,
        opcode,
        mask: WHOLE_LABEL,
        kind: ipc::badge::Kind::CLIENT,
        rights: Need::Nothing,
        words,
        caps: Count::exactly(0),
    }
}

/// The rows of the calls.
const ROWS: [Row<InternalOp>; 19] = {
    use InternalOp as Op;
    const fn writer(op: WriterOp, opcode: u64, words: u8) -> Row<InternalOp>
    {
        row(Op::Writer(op), opcode, Count::exactly(words))
    }
    const NONE: Count = Count::exactly(0);
    const ONE: Count = Count::exactly(1);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "`MSG_DATA_WORDS_MAX` is asserted to fit a `u8`"
    )]
    const WORDS_MAX: u8 = MSG_DATA_WORDS_MAX as u8;
    const _: () = assert!(MSG_DATA_WORDS_MAX <= u8::MAX as usize);
    [
        row(Op::OwnLine, OWN_LINE, Count::between(2, WORDS_MAX)),
        row(Op::DrainDeaths, DRAIN_DEATHS, NONE),
        row(Op::EndSubscriptions, END_SUBSCRIPTIONS, ONE),
        row(Op::ResyncSnapshot, RESYNC_SNAPSHOT, NONE),
        row(Op::ResyncEvict, RESYNC_EVICT, NONE),
        writer(WriterOp::Attach, WRITER_ATTACH, 4),
        writer(WriterOp::Next, WRITER_NEXT, 1),
        writer(WriterOp::Entry, WRITER_ENTRY, 2),
        writer(WriterOp::Done, WRITER_DONE, 4),
        writer(WriterOp::Release, WRITER_RELEASE, 1),
        row(Op::KernelPull, KERNEL_PULL, NONE),
        row(Op::KernelPassed, KERNEL_PASSED, ONE),
        row(Op::SessionLine, SESSION_LINE, NONE),
        row(Op::SessionEnd, SESSION_END, ONE),
        row(Op::SessionRenew, SESSION_RENEW, ONE),
        row(Op::SessionRead, SESSION_READ, NONE),
        row(Op::IdentityTake, IDENTITY_TAKE, NONE),
        row(Op::IdentityAnswer, IDENTITY_ANSWER, NONE),
        row(Op::IdentityEnd, IDENTITY_END, NONE),
    ]
};

/// The request gate of the calls, on logd's own process badge.
pub const TABLE: Table<InternalOp, BadgeLayout> = Table::new(&ROWS);

// Every call's label has a row, and no other label does.
const _: () = assert!(TABLE.serves_labels(&[
    OWN_LINE,
    DRAIN_DEATHS,
    END_SUBSCRIPTIONS,
    RESYNC_SNAPSHOT,
    RESYNC_EVICT,
    WRITER_ATTACH,
    WRITER_NEXT,
    WRITER_ENTRY,
    WRITER_DONE,
    WRITER_RELEASE,
    KERNEL_PULL,
    KERNEL_PASSED,
    SESSION_LINE,
    SESSION_END,
    SESSION_RENEW,
    SESSION_READ,
    IDENTITY_TAKE,
    IDENTITY_ANSWER,
    IDENTITY_END,
]));

/// [`SESSION_READ`]: the lent buffer holds the answer.
pub const READ_ANSWERED: u64 = 1;
/// [`SESSION_READ`]: the request is a `LOG_SUBSCRIBE` that found the
/// session readers' pool with no free index, and stays in the lent buffer:
/// make the pool's chunk word 0 of word 1's indices, lend it in [`GROWN`],
/// and call again (`crate::grow_reader_pool`).
pub const READ_GROW: u64 = 2;

/// [`WRITER_NEXT`]: nothing is left above the cursor.
pub const NEXT_IDLE: u64 = 0;
/// [`WRITER_NEXT`]: write the line naming word 0's count of dropped entries,
/// under word 1's instance number, in the settings of the lent buffer's entry.
pub const NEXT_DROPS: u64 = 1;
/// [`WRITER_NEXT`]: write the walk and then the entry of `seq` word 0, both in
/// the lent buffer.
pub const NEXT_ENTRY: u64 = 2;

/// [`KERNEL_PULL`]: the kernel log held no record past the last read.
pub const PULLED_EMPTY: u64 = 0;
/// [`KERNEL_PULL`]: every record read was one already retained.
pub const PULLED_STALE: u64 = 1;
/// [`KERNEL_PULL`]: records were retained, the last as entry `seq` word 0.
pub const PULLED_KEPT: u64 = 2;
/// [`KERNEL_PULL`]: the read failed, or there is no kernel log to read; the
/// reader ends.
pub const PULLED_FAILED: u64 = 3;

/// The SEND the calls ride; 0 until [`publish`], and for good when logd has
/// none.
static OWNER: AtomicU64 = AtomicU64::new(0);

/// Copy `seeded`, the badged SEND procmgr seeded logd with, as the SEND of
/// the calls, and read its badge through `recv`, logd's RECV on the same
/// endpoint. `None` when there is none, the copy fails, or the badge is 0,
/// which would not tell the calls from an unbadged sender's.
pub fn derive(seeded: u64, recv: u64) -> Option<(u64, u64)>
{
    if seeded == 0
    {
        return None;
    }
    let send = syscall::cap_derive(seeded, syscall::RIGHTS_EP_SEND).ok()?;
    match syscall::endpoint_badge(recv, send)
    {
        Ok(badge) if badge != 0 => Some((send, badge)),
        _ =>
        {
            let _ = syscall::cap_delete(send);
            None
        }
    }
}

/// Let logd's threads call the owner on `send`: done just before the owner
/// gets logd's state. A call made before the owner receives waits for it.
pub fn publish(send: u64)
{
    OWNER.store(send, Ordering::Release);
}

/// Call the owner with `msg` from the calling thread's IPC buffer page, and
/// return its answer; `None` before [`publish`], or when the call fails.
pub fn call(msg: &IpcMessage) -> Option<IpcMessage>
{
    debug_assert!(!crate::owns_state(), "the owner thread never calls itself");
    let send = OWNER.load(Ordering::Acquire);
    let ipc_buf = std::os::seraph::current_ipc_buf();
    if send == 0 || ipc_buf.is_null()
    {
        return None;
    }
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer page.
    unsafe { ipc::ipc_call(send, msg, ipc_buf) }.ok()
}

/// Call the owner with a message of `label` carrying `words` from word 0,
/// built here so a caller's frame holds no message of its own.
pub fn call_words(label: u64, words: &[u64]) -> Option<IpcMessage>
{
    call(&IpcMessage::builder(label).words(0, words).build())
}

/// The words of a [`WRITER_ATTACH`] or [`WRITER_DONE`] call of sink `index`'s
/// writer, which settles `settle`, what it wrote and what became of it: the
/// index, what it is (0 nothing, 1 an entry, 2 the line naming the sink's
/// drops), an entry's `seq`, and 1 when the driver did not take it whole.
pub fn settle_words(index: u64, settle: Option<(Written, Outcome)>) -> [u64; 4]
{
    let Some((written, outcome)) = settle
    else
    {
        return [index, 0, 0, 0];
    };
    let lost = u64::from(outcome == Outcome::Lost);
    match written
    {
        Written::Entry(seq) => [index, 1, seq, lost],
        Written::Drops => [index, 2, 0, lost],
    }
}

/// What the call `admitted` settles, by the words [`settle_words`] made.
pub fn settled(admitted: &Admitted<'_, InternalOp>) -> Option<(Written, Outcome)>
{
    let written = match admitted.word(1)
    {
        1 => Written::Entry(admitted.word(2)),
        2 => Written::Drops,
        _ => return None,
    };
    let outcome = if admitted.word(3) == 0
    {
        Outcome::Whole
    }
    else
    {
        Outcome::Lost
    };
    Some((written, outcome))
}

/// The [`OWN_LINE`] call of `text` at `level`, cut at what one message holds.
pub fn own_line(level: u64, text: &[u8])
{
    const MAX: usize = (MSG_DATA_WORDS_MAX - 2) * 8;
    let text = text.get(..text.len().min(MAX)).unwrap_or_default();
    let msg = IpcMessage::builder(OWN_LINE)
        .word(0, level)
        .word(1, text.len() as u64)
        .bytes(2, text)
        .build();
    let _ = call(&msg);
}

/// The level and the text of an [`OWN_LINE`] call.
pub fn decode_own_line(msg: &IpcMessage) -> (u64, &[u8])
{
    let len = usize::try_from(msg.word(1)).unwrap_or(0);
    let text = msg
        .data_bytes()
        .get(16..)
        .and_then(|bytes| bytes.get(..len.min(bytes.len())))
        .unwrap_or_default();
    (msg.word(0), text)
}

/// A buffer one thread of logd's lends the owner for the length of each of
/// its calls: the owner fills it, or reads it, while that thread waits in the
/// call, and the thread reads it, or fills it, between its calls. So the two
/// never use it at once, and the lock is never waited on: the owner only tries
/// it ([`Self::owner`]).
pub struct Lent<T>(Mutex<T>);

impl<T> Lent<T>
{
    pub const fn new(value: T) -> Self
    {
        Self(Mutex::new(value))
    }

    /// The lending thread's side, between its calls.
    pub fn lender(&self) -> MutexGuard<'_, T>
    {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The owner's side, inside the lender's call: `None` when the lender
    /// holds it, which it does only outside its calls, so the owner never
    /// waits.
    pub fn owner(&self) -> Option<MutexGuard<'_, T>>
    {
        match self.0.try_lock()
        {
            Ok(guard) => Some(guard),
            Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        }
    }
}

/// The live badges a resync's walk listed, which the main thread lends the
/// owner for its [`RESYNC_EVICT`] call.
pub static LIVE: Lent<Vec<u64>> = Lent::new(Vec::new());

/// One ask of a sender slot's app identity: the slot, by its badge and
/// serial, and the moment asked for, the slot's creation, in microseconds
/// since boot.
#[derive(Clone, Copy)]
pub struct Ask
{
    pub badge: u64,
    pub serial: u64,
    pub at_us: u64,
}

/// The asks the owner moves out of its queue for the asker thread, which
/// lends it for its [`IDENTITY_TAKE`] call.
pub static ASKS: Lent<Vec<Ask>> = Lent::new(Vec::new());

/// procmgr's answer to one ask: the ask, and procmgr's `SUCCESS` reply, or
/// `None` when the call failed or procmgr answered otherwise. The asker
/// lends it for its [`IDENTITY_ANSWER`] call.
pub static ANSWER: Lent<(Ask, Option<IpcMessage>)> = Lent::new((
    Ask {
        badge: 0,
        serial: 0,
        at_us: 0,
    },
    None,
));

/// A chunk of the session readers' subscription pool, by its number, which
/// the session thread made and lends the owner for its next
/// [`SESSION_READ`] call; still there after the call when the owner did not
/// install it, for the thread to delete.
pub static GROWN: Lent<Option<(usize, logd_slot_table::subscriptions::Chunk)>> = Lent::new(None);

/// The message the session thread received, with the slot of the session
/// endpoint it arrived on and the operation the session table admitted it as,
/// which the thread lends the owner for its
/// [`SESSION_LINE`] and [`SESSION_READ`] calls; after a `SESSION_READ`
/// answered [`READ_ANSWERED`], the answer in place of the message.
pub static SESSION_MESSAGE: Lent<(u16, SessionOp, IpcMessage)> =
    Lent::new((0, SessionOp::End, IpcMessage::new(0)));
