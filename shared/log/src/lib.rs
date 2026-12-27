// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/log/src/lib.rs

//! System log primitives for Seraph userspace.
//!
//! Five parts:
//!
//! * **Wire-format helpers ([`write_bytes`], [`write_args`],
//!   [`write_record`], [`register_name`]):** thin no-allocation wrappers
//!   over the IPC labels defined in `ipc::stream_labels`. Callers supply
//!   their badged SEND cap, IPC buffer pointer, and line level explicitly.
//! * **Process-global cap cache ([`install_badged_cap`],
//!   [`ensure_badged_cap`]):** holds the pre-installed badged SEND
//!   cap. Std's `_start` installs the cap procmgr seeded in
//!   `ProcessInfo.log_send_cap`. No discovery roundtrip — the cap is
//!   live from the first user instruction. Beside it, the name the process
//!   registered on that cap ([`register_name`]), which a log call sends
//!   again when the receiver has lost it (`ipc::stream_labels::SENDER_NAMED`),
//!   and the count of lines logd refused past the process's window that the
//!   process dropped (`ipc::stream_labels::WINDOW_FULL`, [`set_no_wait`]).
//! * **Held lines ([`HoldState`], [`HeldQueue`], [`install_hold_source`],
//!   [`release_held`]):**
//!   the log messages a thread queues while it holds its lines, as a server
//!   does for as long as it holds a lock its request path needs, sent in order
//!   when the outermost hold ends; std's `std::os::seraph::log::hold` takes
//!   one.
//! * **Log sender ([`SenderQueue`], [`install_sender`], [`send_next`],
//!   [`flush_sender`]):** a process whose log sender thread sends its lines
//!   (std's `std::os::seraph::log::send_from_thread`) queues every log message
//!   of its threads, so none waits on the log receiver; a queued message, held
//!   or sent by the sender, carries its emit time, and is sent with its age so
//!   the receiver stamps it when it was emitted.
//! * **Process-global level filter ([`set_max_level`], [`enabled`],
//!   [`max_level`]):** the most verbose level [`emit`] sends, which std's
//!   `_start` sets from the process's `SERAPH_LOG` environment entry
//!   (`services/logd/docs/ipc-interface.md` § Levels); [`level_entry`]
//!   writes that entry for a spawner to hand a child.
//!
//! The user-facing macro lives in the std overlay (it needs thread-
//! local IPC-buffer access) and reaches [`emit`], or [`emit_record`] for a
//! line with fields; `shared/log/README.md` names the crate's consumers.

#![cfg_attr(feature = "rustc-dep-of-std", feature(no_core))]
#![cfg_attr(
    feature = "rustc-dep-of-std",
    expect(
        internal_features,
        reason = "`no_core` is an internal feature, needed to build as a dependency of std"
    )
)]
#![cfg_attr(all(not(feature = "rustc-dep-of-std"), not(test)), no_std)]
#![cfg_attr(feature = "rustc-dep-of-std", no_core)]

#[cfg(feature = "rustc-dep-of-std")]
extern crate rustc_std_workspace_core as core;

// Cargo records no source file of a `-Z build-std` unit, only the environment variables it
// reads: reading xtask's digest of the sources of every crate std depends on makes a change to
// any of them rebuild this unit (docs/build-system.md § Build Output: the Sysroot).
#[cfg(feature = "rustc-dep-of-std")]
const _: &str = core::env!("SERAPH_STD_DEPS_DIGEST");

#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering, fence};
use core::time::Duration;

use ipc::{
    CallTimeout, IpcMessage,
    log_query::SLOT_NAME_MAX,
    log_record::RecordWriter,
    stream_labels::{
        LEVEL_ALERT, LEVEL_CRITICAL, LEVEL_DEBUG, LEVEL_EMERGENCY, LEVEL_ERROR, LEVEL_INFO,
        LEVEL_NOTICE, LEVEL_WARN, SENDER_NAMED, STREAM_BYTES, STREAM_RECORD, STREAM_REGISTER_NAME,
        StreamAnswer, length_bits, length_of, level_bits, level_or_info, with_age, with_length,
    },
};
use syscall_abi::MSG_DATA_WORDS_MAX;

/// Maximum bytes per `STREAM_BYTES` chunk. Lines longer than this are
/// chunked across multiple `ipc_call`s; the receiver concatenates the bytes
/// of answered calls in order.
pub const CHUNK_SIZE: usize = MSG_DATA_WORDS_MAX * 8;

/// Stack-buffer size used by [`write_args`]: one `STREAM_BYTES` payload. A
/// formatted message longer than this is sent in several chunks as the
/// buffer fills, so the size bounds the stack cost, not the message.
const STACK_BUF_LEN: usize = CHUNK_SIZE;

/// The bound, in milliseconds, on what one log message waits for the log
/// receiver, from the call that logs it to its last answer: every call made
/// for it, the drop notice, the line end and the registration sent before it
/// among them, and every sleep before it is sent again share this one span
/// ([`Span`]). A call left unanswered when the span ends fails with
/// `WouldBlock`. Its line is dropped, unless the receiver had already
/// received it, in which case the receiver still serves it whole, before
/// the thread's next line (`services/logd/docs/ipc-interface.md` § Owner
/// thread). It is also the bound on the messages one thread's held queue
/// sends when its hold ends, together, and what the process waits in all for
/// a receiver that answers nothing, the calls a thread's call deadline cut
/// apart, before it drops to [`LOG_CALL_UNANSWERED_TIMEOUT_MS`] a call
/// ([`Patience`]). A receiver that is wedged, or stopped while holding the
/// endpoint, thus stalls a process for this long once, beside what its
/// callers' own deadlines allow, rather than for good (docs/limits.md
/// § Shared IPC and protocol crates).
/// Long enough that a receiver merely slowed by load still takes every line.
pub const LOG_CALL_TIMEOUT_MS: u32 = 5000;

/// The bound, in milliseconds, on each log call of the process once calls
/// without a valid answer have used up its [`Patience`], until a call is
/// answered again or the process is told that a new receiver has started
/// ([`receiver_restarted`]): what a sender pays per call while the log
/// receiver stays wedged. Also the least time a message sent again is left
/// for its call ([`may_wait`]).
pub const LOG_CALL_UNANSWERED_TIMEOUT_MS: u32 = 10;

/// The latest answer, in milliseconds after its call, that a process whose
/// progress goes before its log lines ([`set_no_wait`]) takes as prompt, and
/// what a prompt answer gives its [`Patience`] back. Every call takes the
/// time it waited off that patience, so a later answer costs what no answer
/// does.
pub const LOG_CALL_PROMPT_MS: u32 = 1000;

/// How long the process still waits for a log receiver that does not answer:
/// [`LOG_CALL_TIMEOUT_MS`] at first, less the time each call without a valid
/// answer waited, but at least [`LOG_CALL_UNANSWERED_TIMEOUT_MS`]. No call
/// waits longer. A valid answer restores it whole, however late it came, and
/// so does the start of a new receiver ([`receiver_restarted`]). A call that
/// its thread's call deadline was to end first takes nothing off
/// ([`bounded`]).
///
/// So a receiver that answers nothing costs a process
/// [`LOG_CALL_TIMEOUT_MS`] in all, however its waits are split among calls
/// and threads, and then the short bound a call, beside what its callers'
/// own deadlines allow; one that answers late loses no line.
///
/// In a process that does not wait on the log ([`set_no_wait`]) an answer
/// restores nothing whole: every call takes its wait off, one its thread's
/// call deadline cut included, and a prompt answer gives
/// [`LOG_CALL_PROMPT_MS`] back. Calls made one after another then wait
/// [`LOG_CALL_TIMEOUT_MS`] in all, [`LOG_CALL_PROMPT_MS`] more for each
/// prompt answer, and the short bound a call, in whatever order and to
/// whichever thread the receiver answers.
///
/// Process-wide because every thread of a process logs on the same
/// badged endpoint, so a receiver silent to one thread is answering none.
///
/// One word, so each change is one atomic step: the milliseconds left in bits
/// 0 to 31, and in bits 32 to 63 the count of restores, by which a call that
/// began before one is known to say nothing of the receiver since.
struct Patience(AtomicU64);

/// The milliseconds of a [`Patience`]'s word.
const PATIENCE_MS: u64 = 0xFFFF_FFFF;

/// One restore in a [`Patience`]'s word.
const PATIENCE_RESTORE: u64 = 1 << 32;

impl Patience
{
    const fn new() -> Self
    {
        Self(AtomicU64::new(LOG_CALL_TIMEOUT_MS as u64))
    }

    /// The word a call begins with, which [`Patience::settle`] takes back.
    fn begin(&self) -> u64
    {
        self.0.load(Ordering::Relaxed)
    }

    /// The milliseconds a call that began with `word` may wait.
    fn left_ms(word: u64) -> u32
    {
        u32::try_from(word & PATIENCE_MS).unwrap_or(LOG_CALL_TIMEOUT_MS)
    }

    /// The whole patience again, for the calls that begin from now on.
    fn restore(&self)
    {
        let _ = self
            .0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |word| {
                Some(
                    (word & !PATIENCE_MS).wrapping_add(PATIENCE_RESTORE)
                        | u64::from(LOG_CALL_TIMEOUT_MS),
                )
            });
    }

    /// Take the `waited_ms` of a call that began with the word `began` off
    /// what is left and give `back_ms` back, unless the patience was restored
    /// since the call began.
    fn settle(&self, began: u64, waited_ms: u64, back_ms: u32)
    {
        let _ = self
            .0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |word| {
                let left = (word & PATIENCE_MS)
                    .saturating_sub(waited_ms)
                    .saturating_add(u64::from(back_ms))
                    .clamp(
                        u64::from(LOG_CALL_UNANSWERED_TIMEOUT_MS),
                        u64::from(LOG_CALL_TIMEOUT_MS),
                    );
                (word & !PATIENCE_MS == began & !PATIENCE_MS)
                    .then_some((word & !PATIENCE_MS) | left)
            });
    }
}

/// The process's patience with its log receiver.
// restore: rebound
static PATIENCE: Patience = Patience::new();

/// Whether a drain of the log sender has waited its whole bound in vain
/// ([`drain_within`]): the sender still held a message the receiver had not
/// taken. Set by a drain that ran out at its own bound, cleared when a log
/// call of the process is answered, the sender's among them, and when the process
/// is told that a new receiver has started ([`receiver_restarted`]). While
/// set, a drain waits [`LOG_CALL_UNANSWERED_TIMEOUT_MS`] instead of
/// [`LOG_CALL_TIMEOUT_MS`], so a panic, whose message is several log
/// messages with a drain before each, waits out a silent receiver once.
// restore: rebound
static DRAIN_RAN_OUT: AtomicBool = AtomicBool::new(false);

/// The one span of [`LOG_CALL_TIMEOUT_MS`] that every call and sleep of a log
/// message shares, or of a queue sent at once ([`send_held`]), by the time it
/// began, in microseconds since boot.
#[derive(Clone, Copy, Debug)]
struct Span
{
    begun_us: u64,
}

impl Span
{
    /// A span that begins now.
    fn begin() -> Self
    {
        Self { begun_us: now_us() }
    }

    /// The whole milliseconds left of the span at `now_us`.
    fn left_ms(self, now_us: u64) -> u32
    {
        let spent = now_us.saturating_sub(self.begun_us).div_ceil(1000);
        u32::try_from(spent).map_or(0, |spent| LOG_CALL_TIMEOUT_MS.saturating_sub(spent))
    }

    /// The milliseconds left at `now_us` of the span, or of the calling
    /// thread's call deadline, of which `left` is to run (`None` for none),
    /// when that ends first; 0 once either has passed.
    fn rest_ms(self, now_us: u64, left: Option<Duration>) -> u32
    {
        let span = self.left_ms(now_us);
        match ipc::call_timeout(left)
        {
            CallTimeout::Expired => 0,
            CallTimeout::Ms(ms) => ms.min(span),
            CallTimeout::Unbounded => span,
        }
    }
}

/// The source of the time left of the calling thread's call deadline, as
/// std's `_start` installs it ([`install_time_left`]): null until then, else
/// a `fn() -> Option<Duration>` stored as a pointer.
// restore: none
static TIME_LEFT: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// Install `source`, which returns the time left of the calling thread's
/// call deadline, `None` for a thread with none, as every log call's limit:
/// a log call is then bounded by the earlier of its own bound and the
/// deadline, and is not made once the deadline has passed. std's `_start`
/// installs `std::os::seraph::call_time_left`; a process that installs none
/// makes its log calls under their own bound alone. Last writer wins.
pub fn install_time_left(source: fn() -> Option<Duration>)
{
    TIME_LEFT.store((source as *const ()).cast_mut(), Ordering::Release);
}

/// The time left of the calling thread's call deadline, through the source
/// [`install_time_left`] installed; `None` when none is installed.
fn time_left() -> Option<Duration>
{
    let raw = TIME_LEFT.load(Ordering::Acquire);
    if raw.is_null()
    {
        return None;
    }
    // SAFETY: `install_time_left` is the only writer of a non-null value, and
    // it stores a `fn() -> Option<Duration>`, never a dangling one; a data
    // pointer and a fn pointer are the same width on every target, so the
    // round-trip yields that live function.
    let source = unsafe { core::mem::transmute::<*mut (), fn() -> Option<Duration>>(raw) };
    source()
}

/// Forget what the process learned of a log receiver that did not answer
/// ([`Patience`]), so its next log call may wait [`LOG_CALL_TIMEOUT_MS`]
/// again. For a process that knows a new receiver
/// has started on the log endpoint in place of one that stopped receiving
/// (svcmgr, once it has restarted logd): a timeout the old receiver caused
/// says nothing of the new one, whose start takes longer than
/// [`LOG_CALL_UNANSWERED_TIMEOUT_MS`], so a line written while it starts
/// would otherwise be dropped.
pub fn receiver_restarted()
{
    PATIENCE.restore();
    DRAIN_RAN_OUT.store(false, Ordering::Relaxed);
}

/// What bounds one log call.
struct Limits<'a>
{
    /// The process's patience, which the call's outcome changes.
    patience: &'a Patience,
    /// Whether the process does not wait on the log ([`set_no_wait`]), so an
    /// answer does not restore its patience whole.
    no_wait: bool,
    /// The span of the message the call is made for.
    span: Span,
    /// When the call begins, in microseconds since boot, read before `left`,
    /// so the deadline the two give is never later than the thread's own.
    begun_us: u64,
    /// The time left of the calling thread's call deadline, `None` for none.
    left: Option<Duration>,
}

impl Limits<'_>
{
    /// Whether the thread's call deadline ends no later than the
    /// `patience_ms` left to the call and its message's span, in the whole
    /// milliseconds a call is bounded by, each rounded up. The bound itself
    /// rounds the span down, by which a deadline of [`LOG_CALL_TIMEOUT_MS`] set
    /// just before the message began would seem to end after the span.
    fn deadline_is_first(&self, patience_ms: u32) -> bool
    {
        let span_us = self
            .span
            .begun_us
            .saturating_add(u64::from(LOG_CALL_TIMEOUT_MS) * 1000)
            .saturating_sub(self.begun_us);
        let receiver_ms = span_us.div_ceil(1000).min(u64::from(patience_ms));
        match ipc::call_timeout(self.left)
        {
            CallTimeout::Expired => true,
            CallTimeout::Ms(ms) => u64::from(ms) <= receiver_ms,
            CallTimeout::Unbounded => false,
        }
    }
}

/// One call made by `call`, given its bound in milliseconds: the least of the
/// patience, the rest of the message's span and the thread's call deadline.
/// `None`, with no call made, once the span or the deadline has passed. The
/// valid answer `call` returns clears [`DRAIN_RAN_OUT`] and restores the
/// patience; a call without one, and every call of a process that does not
/// wait on the log, takes the time it waited off the patience, to which a
/// prompt answer there gives [`LOG_CALL_PROMPT_MS`] back. `now_us` is the
/// clock.
///
/// A call without a valid answer whose deadline was to end it first
/// ([`Limits::deadline_is_first`]) takes nothing off: the deadline is the
/// caller's own limit, so its end says nothing of the receiver, and the
/// caller's next step, under a deadline of its own, keeps the time that one
/// gives it. So a caller whose deadlines never exceed the patience waits each
/// of them out against a silent receiver, and never comes down to the short
/// bound. A process that does not wait on the log is charged all the same,
/// since its patience bounds what the log costs it, whoever set the limit.
fn bounded<T>(
    limits: &Limits<'_>,
    now_us: impl Fn() -> u64,
    call: impl FnOnce(u32) -> Option<T>,
) -> Option<T>
{
    let began = limits.patience.begin();
    let patience_ms = Patience::left_ms(began);
    let bound = patience_ms.min(limits.span.rest_ms(limits.begun_us, limits.left));
    if bound == 0
    {
        return None;
    }
    let answer = call(bound);
    let waited_ms = now_us().saturating_sub(limits.begun_us) / 1000;
    if answer.is_some()
    {
        DRAIN_RAN_OUT.store(false, Ordering::Relaxed);
    }
    if answer.is_some() && !limits.no_wait
    {
        limits.patience.restore();
    }
    else if limits.no_wait || !limits.deadline_is_first(patience_ms)
    {
        let prompt = answer.is_some() && waited_ms <= u64::from(LOG_CALL_PROMPT_MS);
        let back_ms = if prompt { LOG_CALL_PROMPT_MS } else { 0 };
        limits.patience.settle(began, waited_ms, back_ms);
    }
    answer
}

/// One call of the stream message `msg` on `cap`, bounded as `span`, the
/// process's patience and the calling thread's call deadline allow
/// ([`bounded`]). The receiver's answer; `None` when the call failed, was not
/// made, or was answered by a reply `msg` cannot have, whose capabilities are
/// deleted ([`StreamAnswer::take`]).
///
/// # Safety
/// `ipc_buf` must be this thread's registered IPC buffer page (the contract
/// of `ipc::ipc_call`).
unsafe fn bounded_call(
    cap: u64,
    msg: &IpcMessage,
    ipc_buf: *mut u64,
    span: Span,
) -> Option<StreamAnswer>
{
    let limits = Limits {
        patience: &PATIENCE,
        no_wait: NO_WAIT.load(Ordering::Relaxed),
        span,
        begun_us: now_us(),
        left: time_left(),
    };
    bounded(&limits, now_us, |bound| {
        // SAFETY: the caller's contract covers `ipc_buf`.
        let reply = unsafe { ipc::ipc_call_timeout(cap, msg, ipc_buf, bound) }.ok()?;
        StreamAnswer::take(msg.label, &reply).ok()
    })
}

/// Whether a message logd refused `WINDOW_FULL` is sent again
/// (`services/logd/docs/ipc-interface.md` § Hold window).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pace
{
    /// Sleep the receiver's retry hint and send it again, while the
    /// message's bound has room ([`may_wait`]).
    Resend,
    /// Drop it at once: a process that must not wait on the log
    /// ([`set_no_wait`]), and the panic path ([`write_bytes_once`]), whose
    /// messages are never queued, in a held queue or the log sender's, and go
    /// after both ([`log_call`]).
    Once,
}

/// Who answers for a message logd refused `WINDOW_FULL` and that was not
/// sent again ([`Outcome::Dropped`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Owner
{
    /// The library: it counts the message's lines ([`DROPPED`]), and the
    /// next log call reports them ([`drop_notice`]).
    Library,
    /// The caller, which is told the message was not taken and sends it
    /// again itself ([`emit_line`]): not counted, so no notice reports a
    /// line that still arrives.
    Caller,
}

/// What became of a log message ([`deliver`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome
{
    /// The receiver answered its last call.
    Answered,
    /// A call failed, or was answered by a reply it cannot have: the receiver
    /// may or may not have received it ([`LOG_CALL_TIMEOUT_MS`]). Or nothing
    /// was left of its span or the thread's call deadline to make one.
    Failed,
    /// The receiver refused it, `WINDOW_FULL` and it was not sent again,
    /// `CRASH_REPORT_ENDED`, or its request gate's refusal, which a resend
    /// would meet again: dropped, and counted ([`DROPPED`]).
    Dropped,
}

/// Whether a refused message is sent again after a retry hint of `hint_ms`,
/// with `rest_ms` left of its span and the thread's call deadline
/// ([`Span::rest_ms`]): when the sleep leaves its call at least
/// [`LOG_CALL_UNANSWERED_TIMEOUT_MS`].
const fn may_wait(hint_ms: u32, rest_ms: u32) -> bool
{
    hint_ms.saturating_add(LOG_CALL_UNANSWERED_TIMEOUT_MS) <= rest_ms
}

/// How one log message is sent ([`send_message`]).
#[derive(Clone, Copy)]
struct Sending
{
    /// Whether it is sent again after `WINDOW_FULL`.
    pace: Pace,
    /// Who answers for it when it is dropped.
    owner: Owner,
    /// When it was emitted, for a queued message.
    emitted_us: Option<u64>,
    /// The span its calls and sleeps share.
    span: Span,
}

/// Microseconds since boot, the clock of a message's span ([`Span`]), of a
/// queued message's emit time and of its age ([`MessageQueue`]).
fn now_us() -> u64
{
    syscall::system_info(syscall_abi::SystemInfoType::ElapsedUs as u64).unwrap_or(0)
}

/// Whether the process drops a message logd refuses `WINDOW_FULL` rather
/// than wait to send it again ([`set_no_wait`]).
// restore: none
static NO_WAIT: AtomicBool = AtomicBool::new(false);

/// Make every log call of the process send its message once: a message logd
/// refuses `WINDOW_FULL` is dropped and counted, never waited on, and every
/// call costs the process's patience the time it waited, of which an answer
/// within [`LOG_CALL_PROMPT_MS`] gives that much back ([`Patience`]). So
/// whatever logd answers, the process's calls, one after another, wait
/// [`LOG_CALL_TIMEOUT_MS`] in all, [`LOG_CALL_PROMPT_MS`] more for each
/// prompt answer, and [`LOG_CALL_UNANSWERED_TIMEOUT_MS`] a call. For a
/// service logd's own progress waits on (procmgr, which logd calls), whose
/// progress goes before its log lines, and for init, whose main thread must
/// exit for procmgr to reap it.
/// Called once, by procmgr at its start and by init just before it has svcmgr
/// start logd; there is no way back.
pub fn set_no_wait()
{
    NO_WAIT.store(true, Ordering::Relaxed);
}

/// Lines the process dropped on its installed log cap because logd refused
/// them `WINDOW_FULL`, not yet reported. The next log call on that cap sends
/// the count first, as a notice of the process's ([`drop_notice`]).
// restore: none
static DROPPED: AtomicU64 = AtomicU64::new(0);

/// The lines `msg` carries, for [`DROPPED`]: one per newline of a
/// `STREAM_BYTES` chunk, at least one, and one for a record.
fn lines_of(msg: &IpcMessage) -> u64
{
    if msg.label & 0xFFFF != STREAM_BYTES
    {
        return 1;
    }
    let len = length_of(msg.label);
    let bytes = msg.data_bytes();
    let newlines = bytes
        .get(..len)
        .unwrap_or(bytes)
        .iter()
        .fold(0u64, |n, &b| n.saturating_add(u64::from(b == b'\n')));
    newlines.max(1)
}

/// The notice naming `dropped` lines the process dropped, sent as a record
/// at [`LEVEL_NOTICE`], so it does not join a text line the process has
/// not finished; whatever the process's level, since it reports lines that
/// level let through. `named` is the message's [`SENDER_NAMED`] bit.
fn drop_notice(dropped: u64, named: u64) -> IpcMessage
{
    let record = RecordWriter::new(format_args!("log: {dropped} lines dropped"));
    let bytes = record.as_bytes();
    IpcMessage::builder(record_label(bytes.len(), LEVEL_NOTICE) | named)
        .bytes(0, bytes)
        .build()
}

/// One log message, `msg`, on `cap` at `pace`, when `cap` is the process's
/// installed log cap: a message the library answers for ([`Owner::Library`])
/// queued, with the time it is emitted, while the calling thread holds its
/// lines ([`HeldQueue`]), else in a process whose log sender sends its lines
/// ([`SenderQueue`]), a queued message reported answered and one that does
/// not fit dropped and counted ([`settle`]); else, a caller's message
/// ([`Owner::Caller`]) among them, and on any other cap, delivered at once
/// ([`send_message`]). A message sent once
/// ([`Pace::Once`]), the panic path's, is never queued: the thread's held
/// lines and the sender's queue are sent before it ([`flush_queues`]), so the
/// panic's lines follow the lines the thread logged before them.
///
/// # Safety
/// `ipc_buf` must be this thread's registered IPC buffer page (the contract
/// of `ipc::ipc_call`).
unsafe fn log_call(
    cap: u64,
    msg: &IpcMessage,
    ipc_buf: *mut u64,
    pace: Pace,
    owner: Owner,
) -> Outcome
{
    if cap == BADGEED_CAP.load(Ordering::Acquire)
    {
        match pace
        {
            // A caller that answers for its message ([`Owner::Caller`],
            // [`emit_line`]) is told whether the receiver took it, so its
            // message goes past both queues.
            Pace::Resend if queues(pace, owner) =>
            {
                let mut queued = false;
                if with_held(&mut |queue| queued = queue.push(msg, now_us()))
                    || with_sender(&mut |queue| queued = queue.push(msg, now_us()))
                {
                    let outcome = if queued
                    {
                        Outcome::Answered
                    }
                    else
                    {
                        Outcome::Dropped
                    };
                    settle(outcome, owner, msg, &DROPPED);
                    return outcome;
                }
            }
            Pace::Resend =>
            {}
            // The panic path: what the thread queued and the sender has not
            // sent go first, in order, then the panic's own lines, each sent
            // at once.
            Pace::Once =>
            {
                // SAFETY: the caller's contract covers `ipc_buf`.
                unsafe { flush_queues(ipc_buf, Pace::Once) };
            }
        }
    }
    let sending = Sending {
        pace,
        owner,
        emitted_us: None,
        span: Span::begin(),
    };
    // SAFETY: the caller's contract covers `ipc_buf`.
    unsafe { send_message(cap, msg, ipc_buf, sending, &mut 0) }
}

/// Whether a message sent at `pace` for `owner` may be queued, on the calling
/// thread's held queue or the process's log sender ([`log_call`]): a
/// message the library answers for, sent at the pace of any log call. A
/// caller that answers for its message is told whether the receiver took it,
/// which a queue cannot tell it, and the panic path's message goes after both
/// queues.
fn queues(pace: Pace, owner: Owner) -> bool
{
    pace == Pace::Resend && owner == Owner::Library
}

/// One log message, `msg`, delivered on `cap` ([`deliver`]) as `sending` says,
/// past the thread's held queue:
/// each call bounded, within the one span of the message ([`bounded_call`]), the process's registered name
/// ([`REGISTERED_NAME`]) sent again when the receiver answers that it has
/// lost it, and a message refused `WINDOW_FULL` sent again after the
/// receiver's hint, or dropped. On the process's installed log cap it goes
/// in the process's own stream ([`send_in_stream`]); on any other cap, another
/// sender's, it goes alone, a drop of it counted nowhere. A queued message
/// carries its age, set again at each of its calls
/// ([`log_call_once`]). `own_cut` is 0 for a message sent for the first time,
/// and what the last call left there for one sent again
/// ([`TextLine::deliver`]). Returns what became of the message.
///
/// # Safety
/// `ipc_buf` must be this thread's registered IPC buffer page (the contract
/// of `ipc::ipc_call`).
unsafe fn send_message(
    cap: u64,
    msg: &IpcMessage,
    ipc_buf: *mut u64,
    sending: Sending,
    own_cut: &mut u64,
) -> Outcome
{
    let stream = (cap == BADGEED_CAP.load(Ordering::Acquire)).then_some((&DROPPED, &TEXT_LINE));
    send_in_stream(stream, msg, sending, own_cut, |m, emitted_us| {
        let sending = Sending {
            emitted_us,
            ..sending
        };
        // SAFETY: the caller's contract covers `ipc_buf`.
        unsafe { log_call_once(cap, m, ipc_buf, sending) }
    })
}

/// Send `msg` through `call`, which delivers one message given its emit
/// time.
///
/// `stream` is the state of the process's own stream, the count of its drops
/// ([`DROPPED`]) and its open line ([`TEXT_LINE`]), for a message on the
/// installed log cap. The count of earlier drops then goes first
/// ([`drop_notice`]), and back to the count when it is not answered; a text
/// message goes after the end of the line a lost one cut, or not at all
/// ([`TextLine::deliver`], which `own_cut` is for); and a dropped message is
/// left to its owner
/// ([`settle`]). `None` is a message on another sender's cap, which the
/// receiver keeps apart from the process's: it is sent alone, since a notice
/// or a line's end sent there would go into that sender's stream.
fn send_in_stream(
    stream: Option<(&AtomicU64, &TextLine)>,
    msg: &IpcMessage,
    sending: Sending,
    own_cut: &mut u64,
    mut call: impl FnMut(&IpcMessage, Option<u64>) -> Outcome,
) -> Outcome
{
    let Sending {
        owner, emitted_us, ..
    } = sending;
    let Some((count, line)) = stream
    else
    {
        return call(msg, emitted_us);
    };
    let dropped = count.swap(0, Ordering::Relaxed);
    if dropped > 0
    {
        let notice = drop_notice(dropped, msg.label & SENDER_NAMED);
        if call(&notice, None) != Outcome::Answered
        {
            count.fetch_add(dropped, Ordering::Relaxed);
        }
    }
    let outcome = if msg.label & 0xFFFF == STREAM_BYTES
    {
        line.deliver(msg, own_cut, |m| call(m, emitted_us))
    }
    else
    {
        call(msg, emitted_us)
    };
    settle(outcome, owner, msg, count);
    outcome
}

/// The receiver's end of the process's text on its installed log cap, as far
/// as the library knows: logd holds one partial line per sender, which the next
/// `STREAM_BYTES` message of any thread of the process continues.
// restore: none
static TEXT_LINE: TextLine = TextLine::new();

/// Whether the receiver holds a text line of the process not yet ended, and
/// whether a lost message cut it.
struct TextLine
{
    /// The last text message the receiver took did not end with a newline.
    open: AtomicBool,
    /// The ticket of the text message that cut the line, 0 for none: one that
    /// was dropped, or whose call failed, while the line was open, so the line
    /// holds part of a message whose rest was not taken; or one without its
    /// newline whose call failed, which the receiver may hold. The line is
    /// ended before any other message's text is sent, or that would join it.
    cut: AtomicU64,
    /// The tickets given out ([`TextLine::cut_by`]).
    tickets: AtomicU64,
}

impl TextLine
{
    const fn new() -> Self
    {
        Self {
            open: AtomicBool::new(false),
            cut: AtomicU64::new(0),
            tickets: AtomicU64::new(0),
        }
    }

    /// Deliver the text message `msg` through `call`. A line another message
    /// cut is first
    /// ended through `call` too, with a lone newline ([`line_end`]); when
    /// that is not answered, the message is not sent, since it would join the
    /// cut line, and the result is the newline's: [`Outcome::Dropped`] for a window still full,
    /// [`Outcome::Failed`] for a failed call. A message lost while the line
    /// is open, or one without its newline whose call failed, cuts it.
    ///
    /// `own_cut` is 0 for a message's first delivery; a delivery that cuts the
    /// line leaves its ticket there, and given back when the same message is
    /// sent again (the log sender's, [`send_until_taken`]), the message
    /// continues the line it cut itself rather than end it, so a line of
    /// several messages comes through a receiver's restart whole.
    ///
    /// Each thread of a process sends into the one line, so
    /// the state is the process's; two threads that race leave at worst an
    /// empty line or a line not ended, as their text interleaved in it does.
    fn deliver(
        &self,
        msg: &IpcMessage,
        own_cut: &mut u64,
        mut call: impl FnMut(&IpcMessage) -> Outcome,
    ) -> Outcome
    {
        let cut = self.cut.load(Ordering::Relaxed);
        if cut != 0 && cut != *own_cut
        {
            match call(&line_end(msg))
            {
                Outcome::Answered =>
                {
                    self.open.store(false, Ordering::Relaxed);
                    self.mend(cut);
                }
                refused @ (Outcome::Dropped | Outcome::Failed) => return refused,
            }
        }
        let outcome = call(msg);
        let open = self.open.load(Ordering::Relaxed);
        match outcome
        {
            Outcome::Answered =>
            {
                self.open.store(!ends_line(msg), Ordering::Relaxed);
                if *own_cut != 0
                {
                    self.mend(*own_cut);
                }
            }
            Outcome::Dropped if open => self.cut_by(own_cut),
            Outcome::Failed if open || !ends_line(msg) => self.cut_by(own_cut),
            Outcome::Dropped | Outcome::Failed =>
            {}
        }
        outcome
    }

    /// Mark the line cut by a new ticket, left in `own_cut`, unless it is cut
    /// already.
    fn cut_by(&self, own_cut: &mut u64)
    {
        let ticket = self
            .tickets
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1)
            .max(1);
        if self
            .cut
            .compare_exchange(0, ticket, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            *own_cut = ticket;
        }
    }

    /// Clear the cut `ticket` marked; one another message has marked since
    /// stands.
    fn mend(&self, ticket: u64)
    {
        let _ = self
            .cut
            .compare_exchange(ticket, 0, Ordering::Relaxed, Ordering::Relaxed);
    }

    /// Cut the line when it is open: the messages that would have ended it
    /// are dropped unsent ([`send_held`]).
    fn abandon(&self)
    {
        if self.open.load(Ordering::Relaxed)
        {
            self.cut_by(&mut 0);
        }
    }
}

/// Whether the text message `msg`'s last byte is a newline.
fn ends_line(msg: &IpcMessage) -> bool
{
    let len = length_of(msg.label);
    len.checked_sub(1)
        .and_then(|last| msg.data_bytes().get(last))
        .is_some_and(|&b| b == b'\n')
}

/// The lone newline that ends a cut line, with the level and the
/// [`SENDER_NAMED`] bit of the text message `msg` it goes before.
fn line_end(msg: &IpcMessage) -> IpcMessage
{
    IpcMessage::builder(line_end_label(msg.label))
        .bytes(0, b"\n")
        .build()
}

/// The label of the lone newline that ends a cut line, for the text message
/// labelled `label`: its own label, its length field set to 1.
const fn line_end_label(label: u64) -> u64
{
    with_length(label, 1)
}

/// Whether `msg`, whose delivery ended in `outcome`, was answered; a message
/// dropped at the sender's window is counted in `dropped` ([`DROPPED`]) when
/// `owner` is the library, and left uncounted to the caller, which sends it
/// again, otherwise.
fn settle(outcome: Outcome, owner: Owner, msg: &IpcMessage, dropped: &AtomicU64) -> bool
{
    match outcome
    {
        Outcome::Answered => true,
        Outcome::Failed => false,
        Outcome::Dropped =>
        {
            if owner == Owner::Library
            {
                dropped.fetch_add(lines_of(msg), Ordering::Relaxed);
            }
            false
        }
    }
}

/// [`deliver`] of `msg` on `cap` as `sending` says, on this thread's page
/// `ipc_buf`, with the clock and the sleep of a running process; in a process
/// that does not wait on the log ([`set_no_wait`]) it is sent once. A queued
/// message is given its age at each call ([`attempt`]), so a
/// drop notice, a registration, or a sleep after `WINDOW_FULL` before it
/// adds nothing to the time its line is stamped with.
///
/// # Safety
/// `ipc_buf` must be this thread's registered IPC buffer page (the contract
/// of `ipc::ipc_call`).
unsafe fn log_call_once(cap: u64, msg: &IpcMessage, ipc_buf: *mut u64, sending: Sending)
-> Outcome
{
    let Sending {
        pace,
        emitted_us,
        span,
        ..
    } = sending;
    let registration = || {
        let mut name = [0u8; NAME_KEPT_MAX];
        let len = REGISTERED_NAME.load(&mut name)?;
        Some(name_message(name.get(..len)?))
    };
    let wait = |hint: u32| {
        pace == Pace::Resend
            && !NO_WAIT.load(Ordering::Relaxed)
            && may_wait(hint, span.rest_ms(now_us(), time_left()))
            && syscall::thread_sleep(u64::from(hint)).is_ok()
    };
    let kind = msg.label & 0xFFFF;
    deliver(
        msg,
        registration,
        |m| {
            let m = attempt(m, kind, emitted_us, now_us());
            // SAFETY: the caller's contract covers `ipc_buf`.
            unsafe { bounded_call(cap, &m, ipc_buf, span) }
        },
        wait,
        || {
            // An empty name is none: the cell's length is 0.
            let _ = REGISTERED_NAME.store(&[]);
        },
    )
}

/// The message `m` as one call sends it at `now_us`: a message of the kind
/// `kind`, the one being delivered, emitted at `emitted_us`, with its age set
/// ([`aged`]); any other, a registration sent before it, and a message sent
/// as it is logged (`None`), as it is. The time a call waits for a receiver
/// is not in the age, so a line is stamped at most that call's bound after its
/// emit.
fn attempt(m: &IpcMessage, kind: u64, emitted_us: Option<u64>, now_us: u64) -> IpcMessage
{
    match emitted_us
    {
        Some(emitted) if m.label & 0xFFFF == kind => aged(m, emitted, now_us),
        _ => *m,
    }
}

/// Deliver the log message `msg` through `call`, which makes one call and
/// returns the receiver's answer, `None` when the call has none.
///
/// A message that carries [`SENDER_NAMED`] and is answered `NAME_UNKNOWN`
/// was not consumed: the receiver holds no name for the sender (a restarted
/// logd's fresh table), so the name `registration` builds, when the process
/// keeps one, is sent, and the message is sent once more without the bit,
/// which no receiver refuses for it. A registration the receiver answers
/// `NAME_REFUSED` calls `refused`, so the process keeps the name no longer.
///
/// A message answered `WINDOW_FULL` was not consumed either: logd's
/// `hold` sink has not written enough of the sender's lines. `wait` is
/// given the retry hint the reply carries; when it has slept it, the same
/// message is sent again, and when it declines, the message is dropped.
///
/// A message answered `CRASH_REPORT_ENDED`, on a crash report's `SEND`
/// alone, was not consumed, and no later one is; one the receiver's request
/// gate refuses is refused again however often it is sent. Each is dropped at
/// once.
fn deliver(
    msg: &IpcMessage,
    registration: impl FnOnce() -> Option<IpcMessage>,
    mut call: impl FnMut(&IpcMessage) -> Option<StreamAnswer>,
    mut wait: impl FnMut(u32) -> bool,
    refused: impl FnOnce(),
) -> Outcome
{
    let mut msg = *msg;
    let mut registration = Some(registration);
    let mut refused = Some(refused);
    loop
    {
        match call(&msg)
        {
            None => return Outcome::Failed,
            Some(StreamAnswer::WindowFull { retry_ms }) =>
            {
                if !wait(retry_ms)
                {
                    return Outcome::Dropped;
                }
            }
            Some(StreamAnswer::CrashReportEnded | StreamAnswer::Refused) =>
            {
                return Outcome::Dropped;
            }
            Some(StreamAnswer::NameUnknown) =>
            {
                // No receiver's answer to a message without the bit
                // ([`StreamAnswer::take`]), so the name is sent once.
                if msg.label & SENDER_NAMED == 0
                {
                    return Outcome::Failed;
                }
                if let Some(name) = registration.take().and_then(|build| build())
                    && !keeps_name(call(&name))
                {
                    // The receiver refuses the name (`NAME_REFUSED`): the
                    // process keeps none, so its later messages go without
                    // the bit. A registration that fails leaves the resend
                    // below to render as unnamed; the next refused message
                    // tries again.
                    if let Some(forget) = refused.take()
                    {
                        forget();
                    }
                }
                msg.label &= !SENDER_NAMED;
            }
            Some(StreamAnswer::Taken | StreamAnswer::Rejected | StreamAnswer::NameRefused) =>
            {
                return Outcome::Answered;
            }
        }
    }
}

// ── Held lines ──────────────────────────────────────────────────────────────

/// Bytes of queued messages a [`HeldQueue`] keeps: seven messages of a full
/// [`CHUNK_SIZE`] payload, each with its header, and many more lines of a
/// usual length.
pub const HELD_BYTES: usize = 4096;

/// Bytes of queued messages a [`SenderQueue`] keeps: the lines a process whose
/// log sender sends them ([`install_sender`]) emits while the receiver does
/// not answer, four held queues' worth. A line the sender has not sent when the
/// process is killed, rather than ending by its exit or a panic, is lost with
/// it, so this is also the most a kill loses.
pub const SENDER_BYTES: usize = 4 * HELD_BYTES;

/// Bytes of a queued message's header in a [`MessageQueue`]: its label, whose
/// length field gives its payload's length (`ipc::stream_labels::length_of`),
/// and the time it was emitted, in microseconds since boot.
const QUEUE_HEADER: usize = 16;

/// Bytes of the label in a [`QUEUE_HEADER`].
const LABEL_BYTES: usize = 8;

/// Whether a thread holds its lines, and whether it has queued a message to
/// send when it stops: the holds it has begun and not ended, and a mark set
/// when a message reached its [`HeldQueue`]. Small and without a destructor,
/// so a thread keeps it where every log call can read it at no cost (std
/// keeps it in a `Cell` thread-local), and reads its queue only while it
/// holds, or has queued, lines.
///
/// Holds nest: only the end of the outermost releases the queue.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HoldState
{
    /// The holds begun and not yet ended.
    depth: u32,
    /// A message reached the queue since it was last sent.
    pending: bool,
}

impl HoldState
{
    /// No hold and nothing queued.
    #[must_use]
    #[inline]
    pub const fn new() -> Self
    {
        Self {
            depth: 0,
            pending: false,
        }
    }

    /// Begin a hold, nested inside any the thread already holds.
    #[inline]
    pub const fn begin(&mut self)
    {
        self.depth = self.depth.saturating_add(1);
    }

    /// End the innermost hold. `true` when it was the outermost and the
    /// queue holds messages, which are then to be sent (the mark is cleared);
    /// `false` while an outer hold remains, when nothing was queued, and for
    /// an end with no hold begun.
    #[inline]
    pub const fn end(&mut self) -> bool
    {
        if self.depth == 0
        {
            return false;
        }
        self.depth = self.depth.saturating_sub(1);
        self.depth == 0 && self.take_pending()
    }

    /// Whether a hold is begun and not ended.
    #[must_use]
    #[inline]
    pub const fn holding(&self) -> bool
    {
        self.depth != 0
    }

    /// Mark that the queue holds messages to send, after a use of it that
    /// left it so.
    #[inline]
    pub const fn mark_queued(&mut self)
    {
        self.pending = true;
    }

    /// Whether the queue holds messages to send, clearing the mark: the
    /// caller sends them.
    #[inline]
    pub const fn take_pending(&mut self) -> bool
    {
        let pending = self.pending;
        self.pending = false;
        pending
    }
}

/// Log messages queued to be sent later, in order, each with the time it was
/// emitted: a thread's held lines ([`HeldQueue`]) and a process's lines its log
/// sender sends ([`SenderQueue`]).
///
/// The queue keeps at most `BYTES` bytes of messages, each with its
/// [`QUEUE_HEADER`]; a message that does not fit is dropped and counted as a
/// message logd refused past the process's window is ([`DROPPED`]), so the
/// next log call reports it. A text message dropped while the queued text has
/// not ended its line cuts that line, which is ended, at the dropped message's
/// time, before any more text is queued, or once the queue is emptied. A
/// queue dropped with messages in it, by the end of the thread that holds it,
/// counts their lines as dropped. A message taken off the queue is sent with
/// its age ([`ipc::stream_labels::age_bits`]), so the receiver stamps its line
/// with the time it was emitted, not the time it was sent.
///
/// All-zero bytes are an empty queue holding nothing, every field being an
/// integer, a `bool` or a byte array; the queue is too large to build on a
/// stack, so its owner allocates it zeroed (std does).
pub struct MessageQueue<const BYTES: usize>
{
    /// Offset in `bytes` of the first queued message.
    head: usize,
    /// Bytes of `bytes` in use: the queued messages lie in `head..used`.
    used: usize,
    /// The last text message queued did not end with a newline.
    open: bool,
    /// The label of a text message dropped while the queued line was open,
    /// whose line is ended, at that message's level, before more text; 0 when
    /// no line is cut (a text message's label is never 0).
    cut: u64,
    /// When the message that cut the line was emitted, the time of its line
    /// end.
    cut_us: u64,
    /// The queued messages, each its label and its emit time (little-endian)
    /// and then its payload.
    bytes: [u8; BYTES],
}

/// The log messages a thread queued while it held its lines (`hold` in std's
/// `std::os::seraph::log`), to be sent once it ends the hold
/// ([`release_held`]): a server takes a hold for as long as it holds a lock
/// its request path needs, so that no log call, which may wait on the log
/// receiver for [`LOG_CALL_TIMEOUT_MS`], is made under the lock. Holds nest,
/// counted by the thread's [`HoldState`], and only the end of the outermost
/// sends the queue, or, in a process whose log sender sends its lines, moves
/// it to the sender's queue ([`SenderQueue`]).
pub type HeldQueue = MessageQueue<HELD_BYTES>;

/// The log messages of a process whose log sender sends them
/// ([`install_sender`]): every thread's, queued in the order its threads log
/// them, which the sender sends one at a time ([`send_next`]), so no thread
/// of the process waits on the log receiver.
pub type SenderQueue = MessageQueue<SENDER_BYTES>;

impl<const BYTES: usize> MessageQueue<BYTES>
{
    /// Whether the queue holds nothing to send: no message, and no line a
    /// dropped message cut.
    #[must_use]
    pub const fn is_empty(&self) -> bool
    {
        self.head == self.used && self.cut == 0
    }

    /// Whether `messages` more messages fit the queue now, each of the largest
    /// payload ([`CHUNK_SIZE`]), with the line end that goes before them when a
    /// dropped message cut the queued line. The messages already taken off the
    /// front count as room, since [`MessageQueue::append`] reuses theirs.
    const fn takes(&self, messages: usize) -> bool
    {
        let need = messages
            .saturating_mul(QUEUE_HEADER.saturating_add(CHUNK_SIZE))
            .saturating_add(
                if self.cut == 0
                {
                    0
                }
                else
                {
                    QUEUE_HEADER.saturating_add(1)
                },
            );
        self.used.saturating_sub(self.head).saturating_add(need) <= BYTES
    }

    /// Queue `msg`, emitted at `emitted_us`, after a line end when a dropped
    /// message cut the queued line. `false` when it does not fit, the queue
    /// left as it was but for that line end; a text message dropped so cuts the
    /// line when it is open.
    fn push(&mut self, msg: &IpcMessage, emitted_us: u64) -> bool
    {
        let text = msg.label & 0xFFFF == STREAM_BYTES;
        if text && self.cut != 0
        {
            let end = IpcMessage::builder(line_end_label(self.cut))
                .bytes(0, b"\n")
                .build();
            if !self.append(&end, self.cut_us)
            {
                return false;
            }
            self.cut = 0;
            self.open = false;
        }
        let queued = self.append(msg, emitted_us);
        if text
        {
            if queued
            {
                self.open = !ends_line(msg);
            }
            else if self.open
            {
                self.cut = msg.label;
                self.cut_us = emitted_us;
            }
        }
        queued
    }

    /// Append `msg`'s header and payload; `false`, appending nothing, when
    /// they do not fit. The messages already taken off the front make room
    /// first when the end has none.
    fn append(&mut self, msg: &IpcMessage, emitted_us: u64) -> bool
    {
        let payload = msg
            .data_bytes()
            .get(..payload_len(msg.label))
            .unwrap_or_default();
        let need = QUEUE_HEADER.saturating_add(payload.len());
        if self.used.saturating_add(need) > BYTES && self.head > 0
        {
            self.compact();
        }
        let Some(end) = self.used.checked_add(need).filter(|&end| end <= BYTES)
        else
        {
            return false;
        };
        let Some((head, body)) = self
            .bytes
            .get_mut(self.used..end)
            .map(|span| span.split_at_mut(QUEUE_HEADER))
        else
        {
            return false;
        };
        let (label, time) = head.split_at_mut(LABEL_BYTES);
        label.copy_from_slice(&msg.label.to_le_bytes());
        time.copy_from_slice(&emitted_us.to_le_bytes());
        body.copy_from_slice(payload);
        self.used = end;
        true
    }

    /// Move the queued messages to the front of `bytes`.
    fn compact(&mut self)
    {
        if self.head <= self.used && self.used <= BYTES
        {
            self.bytes.copy_within(self.head..self.used, 0);
            self.used = self.used.saturating_sub(self.head);
        }
        else
        {
            self.used = 0;
        }
        self.head = 0;
    }

    /// The label, the emit time and the payload's span of the queued message
    /// at offset `*at`, `*at` moved past it; `None` at the end of the queue.
    fn locate(&self, at: &mut usize) -> Option<(u64, u64, core::ops::Range<usize>)>
    {
        let live = self.bytes.get(..self.used)?;
        let time_at = at.checked_add(LABEL_BYTES)?;
        let body_at = at.checked_add(QUEUE_HEADER)?;
        let label = u64::from_le_bytes(live.get(*at..time_at)?.try_into().ok()?);
        let emitted_us = u64::from_le_bytes(live.get(time_at..body_at)?.try_into().ok()?);
        let end = body_at.checked_add(payload_len(label))?;
        if end > live.len()
        {
            return None;
        }
        *at = end;
        Some((label, emitted_us, body_at..end))
    }

    /// The queued message at offset `*at`, and the time it was emitted,
    /// `*at` moved past it; `None` at the end of the queue.
    fn read(&self, at: &mut usize) -> Option<(IpcMessage, u64)>
    {
        let (label, emitted_us, body) = self.locate(at)?;
        let payload = self.bytes.get(body)?;
        Some((
            IpcMessage::builder(label).bytes(0, payload).build(),
            emitted_us,
        ))
    }

    /// The first queued message and the time it was emitted, taken off the
    /// queue; once none is left, the line end a dropped message cut, at that
    /// message's time; `None` when the queue is empty. One message is built,
    /// whichever it is, to keep the frame within the stack bound.
    fn pop(&mut self) -> Option<(IpcMessage, u64)>
    {
        let mut at = self.head;
        let (label, emitted_us, body) = if let Some((label, emitted_us, body)) =
            self.locate(&mut at)
        {
            self.head = at;
            if self.head >= self.used
            {
                self.head = 0;
                self.used = 0;
            }
            (label, emitted_us, Some(body))
        }
        else
        {
            self.head = 0;
            self.used = 0;
            if self.cut == 0
            {
                return None;
            }
            let label = line_end_label(self.cut);
            self.cut = 0;
            self.open = false;
            (label, self.cut_us, None)
        };
        let payload: &[u8] = match body
        {
            Some(body) => self.bytes.get(body)?,
            None => b"\n",
        };
        Some((
            IpcMessage::builder(label).bytes(0, payload).build(),
            emitted_us,
        ))
    }

    /// The lines the queued messages carry, as [`DROPPED`] counts them.
    fn queued_lines(&self) -> u64
    {
        let mut at = self.head;
        let mut lines = 0u64;
        while let Some((msg, _)) = self.read(&mut at)
        {
            lines = lines.saturating_add(lines_of(&msg));
        }
        lines
    }

    /// Empty the queue; the holds are left as they are.
    const fn clear(&mut self)
    {
        self.head = 0;
        self.used = 0;
        self.open = false;
        self.cut = 0;
        self.cut_us = 0;
    }

    /// Move every message of this queue to the end of `to`, in order, each
    /// with its emit time, and empty this one; a message that does not fit
    /// `to` is dropped and counted ([`DROPPED`]), and cuts its line there.
    fn move_into<const TO: usize>(&mut self, to: &mut MessageQueue<TO>)
    {
        while let Some((msg, emitted_us)) = self.pop()
        {
            if !to.push(&msg, emitted_us)
            {
                DROPPED.fetch_add(lines_of(&msg), Ordering::Relaxed);
            }
        }
        self.clear();
    }
}

impl<const BYTES: usize> Drop for MessageQueue<BYTES>
{
    /// The queue of a thread that ended with messages still queued: their
    /// lines are counted as dropped ([`DROPPED`]).
    fn drop(&mut self)
    {
        let lines = self.queued_lines();
        if lines > 0
        {
            DROPPED.fetch_add(lines, Ordering::Relaxed);
        }
    }
}

/// The length of the payload a message labelled `label` carries: a stream
/// message's length field ([`length_of`]), at most [`CHUNK_SIZE`].
fn payload_len(label: u64) -> usize
{
    length_of(label).min(CHUNK_SIZE)
}

/// `msg`, emitted at `emitted_us`, as it is sent at `now_us`: its label's age
/// field set to the time between ([`ipc::stream_labels::with_age`]), so the
/// receiver stamps its line with its emit time.
fn aged(msg: &IpcMessage, emitted_us: u64, now_us: u64) -> IpcMessage
{
    let mut aged = *msg;
    aged.label = with_age(aged.label, now_us.saturating_sub(emitted_us));
    aged
}

/// The source of the calling thread's held queue: runs the function it is
/// given on the queue while the thread holds its lines, and returns whether
/// it did. std's `_start` installs `std::os::seraph::log`'s
/// ([`install_hold_source`]).
pub type HoldSource = fn(&mut dyn FnMut(&mut HeldQueue)) -> bool;

/// The installed [`HoldSource`]: null until one is installed, else the
/// function, stored as a pointer.
// restore: none
static HOLD_SOURCE: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// Install `source` as the source of the calling thread's held queue: a
/// message a thread logs on the process's installed log cap while it holds its
/// lines is queued there ([`HeldQueue`]) and sent when its outermost hold
/// ends ([`release_held`]). A process that installs none queues nothing.
/// Last writer wins.
pub fn install_hold_source(source: HoldSource)
{
    HOLD_SOURCE.store((source as *const ()).cast_mut(), Ordering::Release);
}

/// Run `f` on the calling thread's held queue through the installed
/// [`HoldSource`]; `false`, `f` not run, when none is installed or the
/// thread holds no lines.
fn with_held(f: &mut dyn FnMut(&mut HeldQueue)) -> bool
{
    let raw = HOLD_SOURCE.load(Ordering::Acquire);
    if raw.is_null()
    {
        return false;
    }
    // SAFETY: `install_hold_source` is the only writer of a non-null value,
    // and it stores a `HoldSource`, never a dangling one; a data pointer and a
    // fn pointer are the same width on every target, so the round-trip yields
    // that live function.
    let source = unsafe { core::mem::transmute::<*mut (), HoldSource>(raw) };
    source(f)
}

/// The source of the process's [`SenderQueue`]: runs the function it is given
/// on the queue, under the lock that guards it, wakes the log sender when the
/// function left messages queued, and returns whether it ran the function.
/// std installs `std::os::seraph::log`'s once its sender runs
/// ([`install_sender`]).
pub type SenderSource = fn(&mut dyn FnMut(&mut SenderQueue)) -> bool;

/// Wait, for at most the given milliseconds, until the log sender has sent
/// every message queued before the call and is not sending one, and return
/// whether the time ran out first; return `false` at once on a thread that
/// cannot wait for it, the sender's own among them. std installs
/// `std::os::seraph::log`'s ([`install_sender`]).
pub type SenderDrain = fn(u32) -> bool;

/// The installed [`SenderSource`]: null while the process has no log sender,
/// else the function, stored as a pointer.
// restore: rebound
static SENDER_SOURCE: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// The installed [`SenderDrain`], stored as [`SENDER_SOURCE`] is.
// restore: rebound
static SENDER_DRAIN: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());

/// Make the process's log sender send its log messages: from the call on, a
/// message any thread logs on the process's installed log cap is queued on
/// the [`SenderQueue`] `source` gives, after the thread's held lines when it
/// holds them, and a thread's held lines go there when its hold ends; the
/// sender sends them ([`send_next`]), so no log call of the process waits on
/// the log receiver. `drain` waits for the sender, for the messages that must
/// go before one sent past the queue: a panic's ([`write_bytes_once`]) and
/// an exit's ([`flush_sender`]). std installs both once its sender thread
/// runs (`std::os::seraph::log::send_from_thread`). There is no way back.
pub fn install_sender(source: SenderSource, drain: SenderDrain)
{
    SENDER_DRAIN.store((drain as *const ()).cast_mut(), Ordering::Release);
    SENDER_SOURCE.store((source as *const ()).cast_mut(), Ordering::Release);
}

/// Run `f` on the process's [`SenderQueue`] through the installed
/// [`SenderSource`]; `false`, `f` not run, when the process has no log
/// sender.
fn with_sender(f: &mut dyn FnMut(&mut SenderQueue)) -> bool
{
    let raw = SENDER_SOURCE.load(Ordering::Acquire);
    if raw.is_null()
    {
        return false;
    }
    // SAFETY: `install_sender` is the only writer of a non-null value, and it
    // stores a `SenderSource`, never a dangling one; a data pointer and a fn
    // pointer are the same width on every target, so the round-trip yields
    // that live function.
    let source = unsafe { core::mem::transmute::<*mut (), SenderSource>(raw) };
    source(f)
}

/// Whether the process's log sender sends its log messages
/// ([`install_sender`]).
fn sender_installed() -> bool
{
    !SENDER_SOURCE.load(Ordering::Acquire).is_null()
}

/// Whether the process's log sender has room for `messages` more messages, each
/// of at most [`CHUNK_SIZE`] bytes, so none of them would be dropped if they
/// were logged now; `true` in a process with no log sender, which queues
/// nothing. The room is still there when the caller logs them only if no other
/// thread of the process logs meanwhile. For a process that keeps lines of its
/// own until the queue takes them all (svcmgr's lines about logd's death).
#[must_use]
pub fn queue_takes(messages: usize) -> bool
{
    let mut takes = true;
    let _ = with_sender(&mut |sender| takes = sender.takes(messages));
    takes
}

/// Wait for the log sender through the installed [`SenderDrain`], as
/// [`drain_within`] bounds it; nothing when the process has no log sender.
fn drain_sender()
{
    let raw = SENDER_DRAIN.load(Ordering::Acquire);
    if raw.is_null()
    {
        return;
    }
    // SAFETY: as for `with_sender`: `install_sender` stores a `SenderDrain`.
    let drain = unsafe { core::mem::transmute::<*mut (), SenderDrain>(raw) };
    drain_within(&DRAIN_RAN_OUT, time_left(), drain);
}

/// Wait for the log sender through `drain`: [`LOG_CALL_TIMEOUT_MS`] at most,
/// [`LOG_CALL_UNANSWERED_TIMEOUT_MS`] while an earlier drain has `ran_out`
/// ([`DRAIN_RAN_OUT`]), and no longer than the `left` of the calling thread's
/// call deadline, past which it does not wait. A drain that runs out at its
/// own bound sets `ran_out`; one the deadline cut says nothing of the
/// receiver and leaves it as it was.
fn drain_within(ran_out: &AtomicBool, left: Option<Duration>, drain: impl FnOnce(u32) -> bool)
{
    let own = if ran_out.load(Ordering::Relaxed)
    {
        LOG_CALL_UNANSWERED_TIMEOUT_MS
    }
    else
    {
        LOG_CALL_TIMEOUT_MS
    };
    let bound = match ipc::call_timeout(left)
    {
        CallTimeout::Expired => return,
        CallTimeout::Ms(ms) => ms.min(own),
        CallTimeout::Unbounded => own,
    };
    if drain(bound) && bound == own
    {
        ran_out.store(true, Ordering::Relaxed);
    }
}

/// Send the messages `queue`, the calling thread's held queue, holds, in
/// order, and empty it: when the thread's outermost hold ends, or when it is
/// about to end inside one ([`HoldState`]). In a process whose log sender
/// sends its lines ([`install_sender`]) they are moved to the sender's queue,
/// each with its emit time, and no call is made; else they are sent on the
/// process's installed log cap, at the pace of any log call, all within one
/// [`LOG_CALL_TIMEOUT_MS`] ([`send_held`]). A queue that
/// cannot be sent (no cap installed, a null `ipc_buf`) is emptied, its lines
/// counted as dropped.
///
/// # Safety
/// `ipc_buf` must be null or point to the calling thread's 4 KiB-aligned IPC
/// buffer page as given to `syscall::cap_create_thread` (the contract of
/// `ipc::ipc_call`).
pub unsafe fn release_held(queue: &mut HeldQueue, ipc_buf: *mut u64)
{
    if with_sender(&mut |sender| queue.move_into(sender))
    {
        return;
    }
    // SAFETY: the caller's contract covers `ipc_buf`.
    unsafe { send_held(queue, ipc_buf, Pace::Resend, Span::begin()) };
}

/// Send the messages `queue` holds, in order, each with its age, on the
/// process's installed log cap at `pace`, then a line end when a dropped
/// message cut the queued line, and empty the queue. Every call and sleep
/// shares `span`; the messages left when it ends, and all of them on a zero
/// cap or a null `ipc_buf`, are dropped and their lines counted; so are those
/// left when the calling thread's call deadline ends first.
///
/// # Safety
/// As for [`release_held`].
unsafe fn send_held<const BYTES: usize>(
    queue: &mut MessageQueue<BYTES>,
    ipc_buf: *mut u64,
    pace: Pace,
    span: Span,
)
{
    let cap = BADGEED_CAP.load(Ordering::Acquire);
    if cap == 0 || ipc_buf.is_null()
    {
        DROPPED.fetch_add(queue.queued_lines(), Ordering::Relaxed);
        queue.clear();
        return;
    }
    let send = |msg: &IpcMessage, emitted_us| {
        let sending = Sending {
            pace,
            owner: Owner::Library,
            emitted_us: Some(emitted_us),
            span,
        };
        // SAFETY: ipc_buf is non-null (checked above), so the caller's
        // contract makes it this thread's registered IPC buffer page.
        let _ = unsafe { send_message(cap, msg, ipc_buf, sending, &mut 0) };
    };
    let clock = (now_us, time_left);
    send_within(queue, span, clock, &DROPPED, &TEXT_LINE, send);
}

/// Send each message of `queue` through `send`, given its emit time, while
/// `span` and the calling thread's call deadline leave any time
/// ([`Span::rest_ms`], by `clock`: the time in microseconds since boot, and
/// the time left of the deadline), and empty the queue: the lines of the
/// messages left are counted in `count`, and a line of `line` they would have
/// ended is cut.
fn send_within<const BYTES: usize>(
    queue: &mut MessageQueue<BYTES>,
    span: Span,
    (now_us, time_left): (impl Fn() -> u64, impl Fn() -> Option<Duration>),
    count: &AtomicU64,
    line: &TextLine,
    mut send: impl FnMut(&IpcMessage, u64),
)
{
    while !queue.is_empty()
    {
        if span.rest_ms(now_us(), time_left()) == 0
        {
            count.fetch_add(queue.queued_lines(), Ordering::Relaxed);
            line.abandon();
            break;
        }
        let Some((msg, emitted_us)) = queue.pop()
        else
        {
            break;
        };
        send(&msg, emitted_us);
    }
    queue.clear();
}

/// Send the next message on the process's [`SenderQueue`], with its age: the
/// log sender's loop, taking each message off the queue under its lock and
/// sending it after the lock is released, at the pace of any log call. A
/// message whose call failed, unanswered within its bound while logd is not
/// receiving, is sent again every [`SENDER_RETRY_MS`] until a call is answered
/// or the message is dropped at the window ([`send_until_taken`]), so the lines
/// logged while logd is down wait in the queue. A call that failed after the
/// receiver took its message, one answered later than its bound, sends that
/// line twice. `false` when the queue held none, or the process has no log
/// sender.
///
/// # Safety
/// `ipc_buf` must be null or point to the calling thread's 4 KiB-aligned IPC
/// buffer page as given to `syscall::cap_create_thread` (the contract of
/// `ipc::ipc_call`).
pub unsafe fn send_next(ipc_buf: *mut u64) -> bool
{
    let mut next = None;
    if !with_sender(&mut |sender| next = sender.pop())
    {
        return false;
    }
    let Some((msg, emitted_us)) = next
    else
    {
        return false;
    };
    let cap = BADGEED_CAP.load(Ordering::Acquire);
    if cap == 0 || ipc_buf.is_null()
    {
        DROPPED.fetch_add(lines_of(&msg), Ordering::Relaxed);
        return true;
    }
    let mut own_cut = 0;
    let _ = send_until_taken(
        || {
            let sending = Sending {
                pace: Pace::Resend,
                owner: Owner::Library,
                emitted_us: Some(emitted_us),
                span: Span::begin(),
            };
            // SAFETY: ipc_buf is non-null (checked above), so the caller's
            // contract makes it this thread's registered IPC buffer page.
            unsafe { send_message(cap, &msg, ipc_buf, sending, &mut own_cut) }
        },
        || {
            let _ = syscall::thread_sleep(SENDER_RETRY_MS);
        },
    );
    true
}

/// The pause, in milliseconds, between a log sender's calls of a message whose
/// last call failed ([`send_next`]): while logd is not receiving, each call is
/// cut to `LOG_CALL_UNANSWERED_TIMEOUT_MS`, so the sender makes about twenty
/// calls a second rather than a hundred.
const SENDER_RETRY_MS: u64 = 40;

/// Send one message through `send` until its outcome is not
/// [`Outcome::Failed`], with `pause` between the calls: the log sender's
/// keep of a message the receiver did not answer ([`send_next`]).
fn send_until_taken(mut send: impl FnMut() -> Outcome, mut pause: impl FnMut()) -> Outcome
{
    loop
    {
        let outcome = send();
        if outcome != Outcome::Failed
        {
            return outcome;
        }
        pause();
    }
}

/// Send, in order, what the calling thread holds and what the process's log
/// sender has not sent, before a message that goes past both, at `pace`: the
/// panic path's ([`log_call`]) and an exit's ([`flush_sender`]). With a log
/// sender, the held lines join its queue, the sender is given
/// [`LOG_CALL_TIMEOUT_MS`] to send the queue, less when an earlier drain has
/// waited that long in vain ([`drain_within`]), and what it has not sent by then
/// is sent from the calling thread, within one more [`LOG_CALL_TIMEOUT_MS`]
/// for all of it ([`send_held`]), under the queue's lock, so no later line of
/// any thread goes before it; only the message the sender is sending when the
/// bound ends, one the receiver has left unanswered that long, can arrive
/// after them.
///
/// # Safety
/// As for [`release_held`].
unsafe fn flush_queues(ipc_buf: *mut u64, pace: Pace)
{
    let mut span = Span::begin();
    if sender_installed()
    {
        let _ = with_held(&mut |queue| {
            let _ = with_sender(&mut |sender| queue.move_into(sender));
        });
        drain_sender();
        span = Span::begin();
        // SAFETY: the caller's contract covers `ipc_buf`.
        let _ = with_sender(&mut |sender| unsafe { send_held(sender, ipc_buf, pace, span) });
    }
    // What the thread still holds: all of it without a log sender, and with
    // one whose queue this thread cannot take (a panic while it held it).
    // SAFETY: the caller's contract covers `ipc_buf`.
    let _ = with_held(&mut |queue| unsafe { send_held(queue, ipc_buf, pace, span) });
}

/// Send what the process's log sender has not sent, after the calling
/// thread's held lines, before the process ends ([`flush_queues`]): std's
/// exit paths call it, `_start`'s after `main` returns and
/// `std::process::exit`'s. A process with no log sender sends only the
/// thread's held lines.
///
/// # Safety
/// As for [`release_held`].
pub unsafe fn flush_sender(ipc_buf: *mut u64)
{
    // SAFETY: the caller's contract covers `ipc_buf`.
    unsafe { flush_queues(ipc_buf, Pace::Resend) };
}

// ── Process-global registered name ──────────────────────────────────────────

/// Bytes of a registered name the process keeps: the most a log receiver
/// stores for a slot and reports (`ipc::log_query::SLOT_NAME_MAX`, which
/// logd's and init-logd's `MAX_NAME_LEN` equals), so the name sent again is
/// stored as the first registration was.
const NAME_KEPT_MAX: usize = SLOT_NAME_MAX;

/// Words of a [`NameCell`]'s bytes.
const NAME_WORDS: usize = NAME_KEPT_MAX / 8;

const _: () = assert!(NAME_KEPT_MAX % 8 == 0);

/// Attempts a [`NameCell::load`] makes before it gives up on a cell that a
/// store keeps changing. A store is a few dozen instructions and names are
/// registered at startup, so a reader that meets one finds it done on the
/// next attempt; the bound keeps a log call from spinning on a writer that
/// was preempted mid-store.
const NAME_LOAD_TRIES: u32 = 4;

/// A name of at most [`NAME_KEPT_MAX`] bytes that any thread of the process
/// reads without a lock: a sequence lock over its length and its bytes, packed
/// little-endian into words. `seq` is even while the cell is stable and odd
/// while a store writes it; a reader takes a copy only when `seq` was even
/// and unchanged across it.
struct NameCell
{
    /// The store count, twice over: odd while a store is writing.
    seq: AtomicU64,
    /// The name's length in bytes; 0 when no name is kept.
    len: AtomicUsize,
    /// The name's bytes, little-endian in each word; those past `len` are
    /// meaningless.
    words: [AtomicU64; NAME_WORDS],
}

impl NameCell
{
    const fn new() -> Self
    {
        Self {
            seq: AtomicU64::new(0),
            len: AtomicUsize::new(0),
            words: [const { AtomicU64::new(0) }; NAME_WORDS],
        }
    }

    /// Keep the first [`NAME_KEPT_MAX`] bytes of `name`. `false`, keeping
    /// nothing, while another store is writing the cell: two threads that
    /// register names at once race to the receiver too, so either name is as
    /// much the process's as the other, and the one being stored stands.
    fn store(&self, name: &[u8]) -> bool
    {
        let name = name.get(..NAME_KEPT_MAX).unwrap_or(name);
        let seq = self.seq.load(Ordering::Relaxed);
        if seq & 1 != 0
            || self
                .seq
                .compare_exchange(
                    seq,
                    seq.wrapping_add(1),
                    Ordering::Acquire,
                    Ordering::Relaxed,
                )
                .is_err()
        {
            return false;
        }
        // The odd `seq` is ordered before the writes below, so a reader that
        // sees one of them sees `seq` move.
        fence(Ordering::Release);
        let mut bytes = name.iter().copied();
        for word in &self.words
        {
            let mut chunk = [0u8; 8];
            for (dst, src) in chunk.iter_mut().zip(bytes.by_ref())
            {
                *dst = src;
            }
            word.store(u64::from_le_bytes(chunk), Ordering::Relaxed);
        }
        self.len.store(name.len(), Ordering::Relaxed);
        self.seq.store(seq.wrapping_add(2), Ordering::Release);
        true
    }

    /// Whether a name is kept; it may be one a store is replacing.
    fn is_set(&self) -> bool
    {
        self.len.load(Ordering::Relaxed) != 0
    }

    /// Copy the kept name into `out` and return its length; `None` when no
    /// name is kept, or when stores kept the cell changing through
    /// [`NAME_LOAD_TRIES`] attempts.
    fn load(&self, out: &mut [u8; NAME_KEPT_MAX]) -> Option<usize>
    {
        for _ in 0..NAME_LOAD_TRIES
        {
            let seq = self.seq.load(Ordering::Acquire);
            if seq & 1 != 0
            {
                core::hint::spin_loop();
                continue;
            }
            let len = self.len.load(Ordering::Relaxed);
            for (dst, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(&self.words)
            {
                *dst = word.load(Ordering::Relaxed).to_le_bytes();
            }
            // The reads above are ordered before the check of `seq` below.
            fence(Ordering::Acquire);
            if self.seq.load(Ordering::Relaxed) == seq
            {
                return (len != 0).then_some(len.min(NAME_KEPT_MAX));
            }
        }
        None
    }
}

/// The name this process registered on its installed log cap
/// ([`install_badged_cap`]) with [`register_name`]. While one is kept, the
/// process's stream messages on that cap carry [`SENDER_NAMED`], and
/// [`log_call`] sends the name again to a receiver that answers
/// `NAME_UNKNOWN`.
// restore: none
static REGISTERED_NAME: NameCell = NameCell::new();

/// The `STREAM_REGISTER_NAME` message carrying `name`, cut at
/// [`CHUNK_SIZE`] bytes.
fn name_message(name: &[u8]) -> IpcMessage
{
    let name = name.get(..CHUNK_SIZE).unwrap_or(name);
    let label = STREAM_REGISTER_NAME | length_bits(name.len());
    IpcMessage::builder(label).bytes(0, name).build()
}

/// [`SENDER_NAMED`] for a stream message on `cap` when `cap` is the
/// process's installed log cap and the process registered a name on it; 0
/// otherwise, a cap a caller passes for another endpoint included.
fn named_flag(cap: u64) -> u64
{
    if cap == BADGEED_CAP.load(Ordering::Acquire) && REGISTERED_NAME.is_set()
    {
        SENDER_NAMED
    }
    else
    {
        0
    }
}

// ── Process-global cap cache ────────────────────────────────────────────────

/// Badged SEND cap on the log endpoint, pre-installed at process
/// startup via [`install_badged_cap`]. Zero when no logger is
/// reachable (a process spawned before the log endpoint exists);
/// [`emit`] drops in that case. `AtomicU64` because a cap handle is `u64` in
/// the syscall ABI.
// restore: rebound
static BADGEED_CAP: AtomicU64 = AtomicU64::new(0);

/// Pre-install a badged SEND cap on the log endpoint. Called by
/// std's `_start` with the cap procmgr seeded in
/// `ProcessInfo.log_send_cap`, and by init's main thread with one init
/// derived for itself. Idempotent — last writer wins.
pub fn install_badged_cap(cap: u64)
{
    BADGEED_CAP.store(cap, Ordering::Release);
}

/// Rebind the log surface to the process a restore created
/// (docs/checkpoint-restore.md § Restore entry and handle rebinding): install
/// `cap`, the new process's badged SEND, and forget what was learned of the
/// captured process's receiver. The registered name is kept: the new
/// receiver answers `NAME_UNKNOWN` and [`log_call`] sends it again. The
/// captured process's log sender is not in the new one, so the sender is
/// uninstalled and the process sends its lines as it logs them until it starts
/// another ([`install_sender`]); what the captured sender had not sent is
/// lost.
// restore: reset
pub fn rebind_log(cap: u64)
{
    BADGEED_CAP.store(cap, Ordering::Release);
    PATIENCE.restore();
    DRAIN_RAN_OUT.store(false, Ordering::Relaxed);
    SENDER_SOURCE.store(core::ptr::null_mut(), Ordering::Release);
    SENDER_DRAIN.store(core::ptr::null_mut(), Ordering::Release);
}

/// Return the pre-installed badged SEND cap, or zero. Caller is
/// expected to have set it via [`install_badged_cap`] before the
/// first log call. `_ipc_buf` is unused.
pub fn ensure_badged_cap(_ipc_buf: *mut u64) -> u64
{
    BADGEED_CAP.load(Ordering::Acquire)
}

// ── Process-global level filter ─────────────────────────────────────────────

/// The most verbose level [`emit`] sends, an `ipc::stream_labels::LEVEL_*`
/// code; a message at a more verbose level is neither formatted nor sent.
/// [`LEVEL_INFO`] until std's `_start` installs the level the process's
/// `SERAPH_LOG` environment entry names ([`set_max_level`]).
// restore: none
static MAX_LEVEL: AtomicU64 = AtomicU64::new(LEVEL_INFO);

/// The environment entry std's `_start` reads, once, for the process's
/// [`MAX_LEVEL`]; its value is a [`parse_level`] name.
pub const LEVEL_ENV_KEY: &[u8] = b"SERAPH_LOG";

/// Set the most verbose level [`emit`] sends. Called by std's `_start`.
pub fn set_max_level(level: u64)
{
    MAX_LEVEL.store(rank(level), Ordering::Relaxed);
}

/// Whether [`emit`] sends a message at `level`.
#[must_use]
pub fn enabled(level: u64) -> bool
{
    rank(level) <= MAX_LEVEL.load(Ordering::Relaxed)
}

/// The level a `SERAPH_LOG` value names, one of the eight RFC 5424
/// severities: `emergency`, `alert`, `critical`, `error`, `warn`,
/// `notice`, `info`, or `debug`; `None` for any other value.
#[must_use]
pub fn parse_level(name: &[u8]) -> Option<u64>
{
    match name
    {
        b"emergency" => Some(LEVEL_EMERGENCY),
        b"alert" => Some(LEVEL_ALERT),
        b"critical" => Some(LEVEL_CRITICAL),
        b"error" => Some(LEVEL_ERROR),
        b"warn" => Some(LEVEL_WARN),
        b"notice" => Some(LEVEL_NOTICE),
        b"info" => Some(LEVEL_INFO),
        b"debug" => Some(LEVEL_DEBUG),
        _ => None,
    }
}

/// The process's level: the most verbose level [`emit`] sends, an
/// `ipc::stream_labels::LEVEL_*` code from [`LEVEL_EMERGENCY`] to [`LEVEL_DEBUG`].
#[must_use]
pub fn max_level() -> u64
{
    MAX_LEVEL.load(Ordering::Relaxed)
}

/// The [`parse_level`] name of `level`; `None` for a code outside
/// [`LEVEL_EMERGENCY`] to [`LEVEL_DEBUG`].
fn level_name(level: u64) -> Option<&'static [u8]>
{
    match level
    {
        LEVEL_EMERGENCY => Some(b"emergency"),
        LEVEL_ALERT => Some(b"alert"),
        LEVEL_CRITICAL => Some(b"critical"),
        LEVEL_ERROR => Some(b"error"),
        LEVEL_WARN => Some(b"warn"),
        LEVEL_NOTICE => Some(b"notice"),
        LEVEL_INFO => Some(b"info"),
        LEVEL_DEBUG => Some(b"debug"),
        _ => None,
    }
}

/// The longest entry [`level_entry`] writes: `SERAPH_LOG=emergency`, the
/// longest name, and its terminating NUL.
pub const LEVEL_ENTRY_MAX: usize = LEVEL_ENV_KEY.len() + 1 + b"emergency".len() + 1;

/// Write the environment entry that sets a process's level to `level`,
/// `SERAPH_LOG=<name>` and its terminating NUL, the form of one entry of an
/// env blob (`services/logd/docs/ipc-interface.md` § Levels), into the start
/// of `out`. Returns the entry's length, NUL included; `None`, writing
/// nothing, for a code [`parse_level`] names no level for or an `out` shorter
/// than the entry ([`LEVEL_ENTRY_MAX`] always suffices).
pub fn level_entry(level: u64, out: &mut [u8]) -> Option<usize>
{
    let parts: [&[u8]; 4] = [LEVEL_ENV_KEY, b"=", level_name(level)?, b"\0"];
    let len = parts.iter().map(|p| p.len()).sum();
    let entry = out.get_mut(..len)?;
    for (dst, &src) in entry.iter_mut().zip(parts.iter().copied().flatten())
    {
        *dst = src;
    }
    Some(len)
}

/// `level` as an order of verbosity: the codes [`LEVEL_EMERGENCY`] to
/// [`LEVEL_DEBUG`], the RFC 5424 severities, are already in that order, and
/// any other code reads as [`LEVEL_INFO`], as a receiver reads it.
fn rank(level: u64) -> u64
{
    level_or_info(level)
}

// ── Wire-format primitives ──────────────────────────────────────────────────

/// The `STREAM_BYTES` label of a chunk of `len` bytes at `level`, a
/// `ipc::stream_labels::LEVEL_*` code (a code past the eight sent as none,
/// which a receiver reads as informational).
fn stream_label(len: usize, level: u64) -> u64
{
    labelled(STREAM_BYTES, len, level)
}

/// The `STREAM_RECORD` label of a record of `len` bytes at `level`.
fn record_label(len: usize, level: u64) -> u64
{
    labelled(STREAM_RECORD, len, level)
}

/// `id` with a payload length of `len` bytes in the length field and
/// `level` in the level field (`ipc::stream_labels::length_bits`,
/// `level_bits`).
fn labelled(id: u64, len: usize, level: u64) -> u64
{
    id | length_bits(len) | level_bits(level)
}

/// Send `bytes` at `level` (an `ipc::stream_labels::LEVEL_*` code) as one or
/// more `STREAM_BYTES` messages on `cap`. Splits across IPC calls when the
/// payload exceeds [`CHUNK_SIZE`]; the receiver concatenates the bytes of
/// answered calls in order, and a line takes the level of the chunk carrying
/// its first byte.
/// Silently drops on a zero `cap`, null `ipc_buf`, empty `bytes`, or
/// mid-chunk IPC failure, a call the receiver leaves unanswered for
/// its bound ([`LOG_CALL_TIMEOUT_MS`]) among them: the chunks after the
/// failed one are not sent, and the failed one's bytes are dropped unless the
/// receiver had already received them ([`LOG_CALL_TIMEOUT_MS`]).
///
/// # Safety
/// `ipc_buf` must be null or point to the calling thread's 4 KiB-aligned IPC
/// buffer page as given to `syscall::cap_create_thread` (the contract of
/// `ipc::ipc_call`).
pub unsafe fn write_bytes(cap: u64, ipc_buf: *mut u64, level: u64, bytes: &[u8])
{
    // SAFETY: the caller's contract covers `ipc_buf`.
    let _ = unsafe { send_bytes(cap, ipc_buf, level, bytes, Pace::Resend) };
}

/// [`write_bytes`], reporting whether no chunk's call failed: `false` on a
/// zero `cap`, a null `ipc_buf`, or a failed call ([`send_chunks`]). A
/// chunk whose call timed out may still have been received, and then
/// written, so a `false` does not say its bytes were dropped
/// ([`LOG_CALL_TIMEOUT_MS`]). Empty `bytes` sends nothing and succeeds.
///
/// # Safety
/// As for [`write_bytes`].
unsafe fn send_bytes(cap: u64, ipc_buf: *mut u64, level: u64, bytes: &[u8], pace: Pace) -> bool
{
    if cap == 0 || ipc_buf.is_null()
    {
        return false;
    }
    let named = named_flag(cap);
    send_chunks(bytes, |chunk| {
        let msg = IpcMessage::builder(stream_label(chunk.len(), level) | named)
            .bytes(0, chunk)
            .build();
        // SAFETY: ipc_buf is non-null (checked above), so the caller's
        // contract makes it this thread's registered IPC buffer page.
        unsafe { log_call(cap, &msg, ipc_buf, pace, Owner::Library) }
    })
}

/// Send `bytes` in [`CHUNK_SIZE`] chunks through `call`. A chunk dropped at
/// the receiver's window, which `call` counts ([`settle`]), loses that
/// chunk alone: the rest of the message is still sent, so no line after it
/// goes uncounted, and the line it cut is ended before them
/// ([`TextLine::deliver`]). The chunks after a failed call are not sent, and
/// then the result is `false`.
fn send_chunks(bytes: &[u8], mut call: impl FnMut(&[u8]) -> Outcome) -> bool
{
    bytes
        .chunks(CHUNK_SIZE)
        .all(|chunk| call(chunk) != Outcome::Failed)
}

/// [`write_bytes`] for the panic path (std's panic output): each chunk is
/// sent once, and one logd refuses `WINDOW_FULL` is dropped and counted
/// rather than waited on, so a panicking thread, which may hold locks other
/// threads wait for, never sleeps on the log.
///
/// # Safety
/// As for [`write_bytes`].
pub unsafe fn write_bytes_once(cap: u64, ipc_buf: *mut u64, level: u64, bytes: &[u8])
{
    // SAFETY: the caller's contract covers `ipc_buf`.
    let _ = unsafe { send_bytes(cap, ipc_buf, level, bytes, Pace::Once) };
}

/// Send `record`, a record's payload (`ipc::log_record`), at `level` as one
/// `STREAM_RECORD` message on `cap`. A record fits one message, so nothing
/// is split. Silently drops on a zero `cap`, a null `ipc_buf`, or an IPC
/// failure, a call unanswered within its bound among them, unless the receiver
/// had already received the record ([`LOG_CALL_TIMEOUT_MS`]); the receiver's
/// reply, `RECORD_REJECTED` for a payload that is not a record, is
/// not reported.
///
/// # Safety
/// `ipc_buf` must be null or point to the calling thread's 4 KiB-aligned IPC
/// buffer page as given to `syscall::cap_create_thread` (the contract of
/// `ipc::ipc_call`).
pub unsafe fn write_record(cap: u64, ipc_buf: *mut u64, level: u64, record: &[u8])
{
    if cap == 0 || ipc_buf.is_null()
    {
        return;
    }
    let record = record.get(..CHUNK_SIZE).unwrap_or(record);
    let msg = IpcMessage::builder(record_label(record.len(), level) | named_flag(cap))
        .bytes(0, record)
        .build();
    // SAFETY: ipc_buf is non-null (checked above), so the caller's contract
    // makes it this thread's registered IPC buffer page.
    let _ = unsafe { log_call(cap, &msg, ipc_buf, Pace::Resend, Owner::Library) };
}

/// The record of `message` and `fields`, each field's value formatted with
/// `Display`. A record that does not fit is clipped as
/// `ipc::log_record::RecordWriter` describes, and a field whose key is not
/// a valid key is skipped (`seraph::log!` rejects one at compile time).
#[must_use]
pub fn build_record(
    message: core::fmt::Arguments<'_>,
    fields: &[(&str, &dyn core::fmt::Display)],
) -> RecordWriter
{
    let mut w = RecordWriter::new(message);
    for (key, value) in fields
    {
        w.field(key, format_args!("{value}"));
    }
    w
}

/// Send a `STREAM_REGISTER_NAME` message on `cap`. Names longer than
/// [`CHUNK_SIZE`] are truncated. The receiver stores the name for the
/// sender's badge, truncating it at its per-slot limit
/// (`services/logd/docs/ipc-interface.md` § `stream_labels::STREAM_REGISTER_NAME`).
/// When `cap` is the process's installed log cap ([`install_badged_cap`]),
/// the process keeps the name's first `ipc::log_query::SLOT_NAME_MAX` bytes,
/// marks its stream messages on that cap `ipc::stream_labels::SENDER_NAMED`,
/// and sends the name again to a receiver that answers one of them
/// `ipc::stream_labels::NAME_UNKNOWN`, as a restarted logd does. A name
/// the receiver refuses (`ipc::stream_labels::NAME_REFUSED`, a session
/// sender's registration of a name a system sender holds) is not kept, and
/// the one kept before stands, as the receiver's slot keeps its name. Of two
/// threads that register at once, either name may be the one kept, as
/// either may reach the receiver last.
///
/// # Safety
/// `ipc_buf` must be null or point to the calling thread's 4 KiB-aligned IPC
/// buffer page as given to `syscall::cap_create_thread` (the contract of
/// `ipc::ipc_call`).
pub unsafe fn register_name(cap: u64, ipc_buf: *mut u64, name: &[u8])
{
    if cap == 0 || ipc_buf.is_null() || name.is_empty()
    {
        return;
    }
    // SAFETY: ipc_buf is non-null (checked above), so the caller's contract
    // makes it this thread's registered IPC buffer page.
    let reply = unsafe { bounded_call(cap, &name_message(name), ipc_buf, Span::begin()) };
    if cap == BADGEED_CAP.load(Ordering::Acquire) && keeps_name(reply)
    {
        let _ = REGISTERED_NAME.store(name);
    }
}

/// Whether a registration answered `answer` (`None` for a failed call) is
/// kept to be sent again: every answer but
/// `ipc::stream_labels::NAME_REFUSED`, after which the receiver holds the
/// name the sender had, so the name kept before stands. A failed call's name
/// is kept, for the receiver that answers a later line `NAME_UNKNOWN`.
fn keeps_name(answer: Option<StreamAnswer>) -> bool
{
    answer != Some(StreamAnswer::NameRefused)
}

/// Format `args` followed by a newline and emit it at `level` through
/// [`write_bytes`],
/// staging the text in a [`CHUNK_SIZE`]-byte stack buffer that is sent each
/// time it fills, so a message of any length is sent in full, newline
/// included; a failed send drops the chunks after it, and the receiver may
/// emit a long message as several lines. Non-allocating — safe to call from
/// heap-independent paths (panic handlers, pre-bootstrap diagnostics).
///
/// # Safety
/// `ipc_buf` must be null or point to the calling thread's 4 KiB-aligned IPC
/// buffer page as given to `syscall::cap_create_thread` (the contract of
/// `ipc::ipc_call`).
pub unsafe fn write_args(cap: u64, ipc_buf: *mut u64, level: u64, args: core::fmt::Arguments<'_>)
{
    // SAFETY: the caller's contract covers `ipc_buf`.
    let send = |chunk: &[u8]| unsafe { send_bytes(cap, ipc_buf, level, chunk, Pace::Resend) };
    format_line(args, send);
}

/// Format `args` and a trailing newline into a [`STACK_BUF_LEN`]-byte
/// buffer, handing the buffer to `send` each time it fills and once at the
/// end. A `send` that returns `false` stops the message: nothing after it is
/// formatted or sent.
fn format_line(args: core::fmt::Arguments<'_>, send: impl FnMut(&[u8]) -> bool)
{
    use core::fmt::Write;

    struct ChunkWriter<F>
    {
        data: [u8; STACK_BUF_LEN],
        used: usize,
        send: F,
    }
    impl<F: FnMut(&[u8]) -> bool> ChunkWriter<F>
    {
        /// Hand the buffered bytes to `send` and empty the buffer.
        fn flush(&mut self) -> core::fmt::Result
        {
            let pending = self.data.get(..self.used).unwrap_or_default();
            let ok = pending.is_empty() || (self.send)(pending);
            self.used = 0;
            if ok { Ok(()) } else { Err(core::fmt::Error) }
        }
    }
    impl<F: FnMut(&[u8]) -> bool> Write for ChunkWriter<F>
    {
        fn write_str(&mut self, s: &str) -> core::fmt::Result
        {
            let mut rest = s.as_bytes();
            while !rest.is_empty()
            {
                if self.used >= self.data.len()
                {
                    self.flush()?;
                }
                let free = self.data.get_mut(self.used..).unwrap_or_default();
                let n = free.len().min(rest.len());
                for (dst, &src) in free.iter_mut().zip(rest)
                {
                    *dst = src;
                }
                // `used + n` is at most the buffer's length.
                self.used = self.used.saturating_add(n);
                rest = rest.get(n..).unwrap_or_default();
            }
            Ok(())
        }
    }

    let mut w = ChunkWriter {
        data: [0; STACK_BUF_LEN],
        used: 0,
        send,
    };
    // An Err means `send` failed; the rest of the message is dropped.
    if w.write_fmt(args).is_ok() && w.write_str("\n").is_ok()
    {
        let _ = w.flush();
    }
}

/// One-shot emit: format `args` and send it at `level` (an
/// `ipc::stream_labels::LEVEL_*` code) on the pre-installed badged SEND cap.
/// Drops a message more verbose than the process's level ([`enabled`])
/// before formatting it. Drops, in every build, when no cap is installed: a
/// process spawned before the log endpoint existed, or one given no log cap,
/// logs nowhere.
///
/// # Safety
/// `ipc_buf` must be null or point to the calling thread's 4 KiB-aligned IPC
/// buffer page as given to `syscall::cap_create_thread` (the contract of
/// `ipc::ipc_call`).
pub unsafe fn emit(ipc_buf: *mut u64, level: u64, args: core::fmt::Arguments<'_>)
{
    let cap = ensure_badged_cap(ipc_buf);
    if cap == 0 || !enabled(level)
    {
        return;
    }
    // SAFETY: the caller's contract covers `ipc_buf`.
    unsafe { write_args(cap, ipc_buf, level, args) };
}

/// The one `STREAM_BYTES` message of the line `line` at `level`, with its
/// newline and the label bit `named` ([`SENDER_NAMED`] or 0): a line longer
/// than the message holds, [`CHUNK_SIZE`] bytes with its newline, is cut at
/// the last character boundary that leaves room for the newline.
fn line_message(line: &str, level: u64, named: u64) -> IpcMessage
{
    let mut end = line.len().min(CHUNK_SIZE.saturating_sub(1));
    while !line.is_char_boundary(end)
    {
        end = end.saturating_sub(1);
    }
    let text = line.as_bytes().get(..end).unwrap_or_default();
    let mut bytes = [0u8; CHUNK_SIZE];
    for (dst, &src) in bytes.iter_mut().zip(text.iter().chain(b"\n"))
    {
        *dst = src;
    }
    // `end` is below `CHUNK_SIZE`, so the newline fits.
    let len = end.saturating_add(1);
    IpcMessage::builder(stream_label(len, level) | named)
        .bytes(0, bytes.get(..len).unwrap_or_default())
        .build()
}

/// [`emit_line_on`] on the process's installed log cap: one line, `line`,
/// as one `STREAM_BYTES` message, reporting whether the log took it, for a
/// sender that owes a run of lines whole and sends a line again when it was
/// not taken (crashd's report blocks when it holds no crash report's `SEND`,
/// `services/crashd/docs/operation.md` § Bounds). Returns `true` too when no
/// cap is installed.
///
/// # Safety
/// `ipc_buf` must be null or point to the calling thread's 4 KiB-aligned IPC
/// buffer page as given to `syscall::cap_create_thread` (the contract of
/// `ipc::ipc_call`).
pub unsafe fn emit_line(ipc_buf: *mut u64, level: u64, line: &str) -> bool
{
    let cap = ensure_badged_cap(ipc_buf);
    // SAFETY: the caller's contract covers `ipc_buf`.
    unsafe { emit_line_on(cap, ipc_buf, level, line) }
}

/// One line, `line`, as one `STREAM_BYTES` message on `cap`, the process's
/// installed log cap or another `SEND` on a log endpoint (crashd's crash
/// report's, `ipc::procmgr_labels::CRASH_REPORTER`), reporting whether the
/// log took it.
///
/// Returns `false` when the line's call failed, a call unanswered within its
/// bound or the thread's call deadline among them, after which the receiver
/// may still hold the line ([`LOG_CALL_TIMEOUT_MS`]); when logd refused it
/// `WINDOW_FULL` and the wait for room would pass the call's bound or the
/// thread's call deadline; when `cap` is a crash report's and its process or
/// session has ended (`CRASH_REPORT_ENDED`), after which logd takes no line
/// on it; and on a null `ipc_buf`. A line refused is
/// handed back, not counted as dropped ([`DROPPED`]): the caller sends it
/// again, and no notice reports a line that still arrives. Returns `true`
/// when the call was answered, and when nothing is owed: `cap` is zero, or
/// `level` is more verbose than the process's ([`enabled`]). A line longer
/// than one message is cut to fit it ([`line_message`]). The line is sent at
/// once, past the thread's held lines and the process's log sender
/// ([`log_call`]), so it can reach logd before lines logged ahead of it, and
/// its call waits on the receiver as any call does. A line on another cap
/// than the installed one carries no claim of the process's registered name
/// ([`named_flag`]).
///
/// # Safety
/// `ipc_buf` must be null or point to the calling thread's 4 KiB-aligned IPC
/// buffer page as given to `syscall::cap_create_thread` (the contract of
/// `ipc::ipc_call`).
pub unsafe fn emit_line_on(cap: u64, ipc_buf: *mut u64, level: u64, line: &str) -> bool
{
    if cap == 0 || !enabled(level)
    {
        return true;
    }
    if ipc_buf.is_null()
    {
        return false;
    }
    let msg = line_message(line, level, named_flag(cap));
    // SAFETY: ipc_buf is non-null (checked above), so the caller's contract
    // makes it this thread's registered IPC buffer page.
    let outcome = unsafe { log_call(cap, &msg, ipc_buf, Pace::Resend, Owner::Caller) };
    outcome == Outcome::Answered
}

/// One-shot emit of a record: build it from `message` and `fields`
/// ([`build_record`]) and send it at `level` on the pre-installed badged
/// SEND cap. Drops a record more verbose than the process's level
/// ([`enabled`]) before formatting it, and drops, in every build, when no
/// cap is installed, as [`emit`] does. Non-allocating: the record is staged
/// in a `RECORD_MAX_BYTES` stack buffer.
///
/// # Safety
/// `ipc_buf` must be null or point to the calling thread's 4 KiB-aligned IPC
/// buffer page as given to `syscall::cap_create_thread` (the contract of
/// `ipc::ipc_call`).
pub unsafe fn emit_record(
    ipc_buf: *mut u64,
    level: u64,
    message: core::fmt::Arguments<'_>,
    fields: &[(&str, &dyn core::fmt::Display)],
)
{
    let cap = ensure_badged_cap(ipc_buf);
    if cap == 0 || !enabled(level)
    {
        return;
    }
    let record = build_record(message, fields);
    // SAFETY: the caller's contract covers `ipc_buf`.
    unsafe { write_record(cap, ipc_buf, level, record.as_bytes()) };
}

#[cfg(test)]
mod tests
{
    use super::*;

    use ipc::stream_labels::{
        CRASH_REPORT_ENDED, NAME_REFUSED, NAME_UNKNOWN, RECORD_REJECTED, WINDOW_FULL,
    };

    // Defect caught: a chunk dropped at logd's window ending the message, so
    // the lines of the chunks after it were neither sent nor counted.
    #[test]
    fn a_dropped_chunk_loses_itself_alone_and_a_failed_call_ends_the_message()
    {
        let bytes = [b'x'; CHUNK_SIZE * 3];
        let mut calls = 0;
        let sent = send_chunks(&bytes, |_| {
            calls += 1;
            if calls == 2
            {
                Outcome::Dropped
            }
            else
            {
                Outcome::Answered
            }
        });
        assert!(sent);
        assert_eq!(calls, 3);
        let mut calls = 0;
        let sent = send_chunks(&bytes, |_| {
            calls += 1;
            if calls == 2
            {
                Outcome::Failed
            }
            else
            {
                Outcome::Answered
            }
        });
        assert!(!sent);
        assert_eq!(calls, 2);
    }

    // Defect caught: a message whose last chunk, the one with its newline,
    // was dropped at logd's window left the line its earlier chunks began
    // open, and the next text of the process joined it; and the lone newline
    // that ends it, refused by the same full window, let the next text join
    // it all the same.
    #[test]
    fn a_line_a_dropped_message_cut_is_ended_before_more_text()
    {
        use core::cell::RefCell;
        let line = TextLine::new();
        let text = |bytes: &[u8]| {
            IpcMessage::builder(stream_label(bytes.len(), LEVEL_INFO))
                .bytes(0, bytes)
                .build()
        };
        let (open, whole) = (text(b"ab"), text(b"cd\n"));
        // The length each call's message carries, in order: 1 for a line's
        // end.
        let calls = &RefCell::new(Vec::new());
        let with = |outcomes: &'static [Outcome]| {
            calls.borrow_mut().clear();
            let mut outcomes = outcomes.iter();
            move |m: &IpcMessage| {
                calls.borrow_mut().push(length_of(m.label));
                *outcomes.next().unwrap()
            }
        };
        let made = || calls.borrow().clone();
        // A chunk that leaves the line open, then the last one, dropped.
        assert_eq!(
            line.deliver(&open, &mut 0, with(&[Outcome::Answered])),
            Outcome::Answered
        );
        assert_eq!(made(), [2]);
        assert_eq!(
            line.deliver(&whole, &mut 0, with(&[Outcome::Dropped])),
            Outcome::Dropped
        );
        assert_eq!(made(), [3]);
        // The window is still full: the newline is refused, and the next
        // text is not sent, so it joins nothing.
        assert_eq!(
            line.deliver(&whole, &mut 0, with(&[Outcome::Dropped])),
            Outcome::Dropped
        );
        assert_eq!(made(), [1]);
        assert_eq!(
            line.deliver(&whole, &mut 0, with(&[Outcome::Failed])),
            Outcome::Failed
        );
        assert_eq!(made(), [1]);
        // The newline is taken, then the text goes, and the line is ended
        // once.
        assert_eq!(
            line.deliver(
                &whole,
                &mut 0,
                with(&[Outcome::Answered, Outcome::Answered])
            ),
            Outcome::Answered
        );
        assert_eq!(made(), [1, 3]);
        assert_eq!(
            line.deliver(&whole, &mut 0, with(&[Outcome::Answered])),
            Outcome::Answered
        );
        assert_eq!(made(), [3]);
        // A message dropped while no line is open cuts nothing.
        assert_eq!(
            line.deliver(&whole, &mut 0, with(&[Outcome::Dropped])),
            Outcome::Dropped
        );
        assert_eq!(
            line.deliver(&whole, &mut 0, with(&[Outcome::Answered])),
            Outcome::Answered
        );
        assert_eq!(made(), [3]);
    }

    // Defect caught: a message whose call failed, by a timeout or a reply no
    // receiver sends, leaving a line that its earlier messages began, or that
    // it may have begun itself, open, so the next text of the process joined
    // it.
    #[test]
    fn a_line_a_failed_call_cut_is_ended_before_more_text()
    {
        let (part, end, whole) = (text(b"ab"), text(b"cd\n"), text(b"next\n"));
        // The messages lost, after `before` was taken, and whether the next
        // text is preceded by a line end.
        for (before, lost, cuts) in [
            (Some(&part), &end, true),
            (Some(&part), &part, true),
            (None, &part, true),
            (None, &end, false),
            (Some(&end), &end, false),
        ]
        {
            let line = TextLine::new();
            if let Some(before) = before
            {
                line.deliver(before, &mut 0, |_| Outcome::Answered);
            }
            assert_eq!(
                line.deliver(lost, &mut 0, |_| Outcome::Failed),
                Outcome::Failed
            );
            let mut sent = Vec::new();
            for _ in 0..2
            {
                line.deliver(&whole, &mut 0, |m| {
                    sent.push(length_of(m.label));
                    Outcome::Answered
                });
            }
            let expected: &[usize] = if cuts { &[1, 5, 5] } else { &[5, 5] };
            assert_eq!(sent, expected);
        }
    }

    // Defect caught: the log sender's resend of a message whose call failed
    // ending the line that message continues, so each line of several
    // messages is split where logd restarted; or, once that message is given
    // up or another ended the line, the line left open.
    #[test]
    fn a_message_sent_again_continues_the_line_its_own_failure_cut()
    {
        let (part, end) = (text(b"ab"), text(b"cd\n"));
        let line = TextLine::new();
        // The length each call of a delivery carries, 1 for a line's end, with
        // `outcomes` those of its calls.
        let calls = |msg: &IpcMessage, own: &mut u64, outcomes: &[Outcome]| {
            let mut outcomes = outcomes.iter();
            let mut lengths = Vec::new();
            line.deliver(msg, own, |m| {
                lengths.push(length_of(m.label));
                *outcomes.next().unwrap()
            });
            lengths
        };
        let (taken, failed) = (Outcome::Answered, Outcome::Failed);
        assert_eq!(calls(&part, &mut 0, &[taken]), [2]);
        let mut own = 0;
        for outcome in [failed, failed, taken]
        {
            assert_eq!(calls(&end, &mut own, &[outcome]), [3]);
        }
        assert_eq!(calls(&end, &mut 0, &[taken]), [3]);

        // Given up at the window, the line it cut is ended.
        assert_eq!(calls(&part, &mut 0, &[taken]), [2]);
        let mut own = 0;
        assert_eq!(calls(&end, &mut own, &[failed]), [3]);
        assert_eq!(calls(&end, &mut own, &[Outcome::Dropped]), [3]);
        assert_eq!(calls(&end, &mut 0, &[taken, taken]), [1, 3]);

        // Another thread's message ends the line and is cut in turn: the
        // message sent again ends that line first.
        let mut own = 0;
        assert_eq!(calls(&part, &mut own, &[failed]), [2]);
        assert_eq!(calls(&part, &mut 0, &[taken, failed]), [1, 2]);
        assert_eq!(calls(&part, &mut own, &[taken, taken]), [1, 2]);
    }

    // Defect caught: a line on another sender's cap (crashd's crash report
    // SEND) carrying the process's drop notice, or the end of a line the
    // process's own text left cut, into that sender's stream, so the process's
    // own stream never showed the drops and its next text joined the cut
    // line; or a drop on that cap counted as the process's.
    #[test]
    fn a_message_on_another_cap_takes_nothing_of_the_process_s_stream()
    {
        let (count, line) = (AtomicU64::new(2), TextLine::new());
        line.open.store(true, Ordering::Relaxed);
        line.cut_by(&mut 0);
        let msg = line_message("x", LEVEL_NOTICE, 0);
        let sending = Sending {
            pace: Pace::Resend,
            owner: Owner::Library,
            emitted_us: None,
            span: Span { begun_us: 0 },
        };
        let mut sent = Vec::new();
        for outcome in [Outcome::Answered, Outcome::Dropped]
        {
            let result = send_in_stream(None, &msg, sending, &mut 0, |m, _| {
                sent.push(m.label);
                outcome
            });
            assert_eq!(result, outcome);
        }
        assert_eq!(sent, [msg.label, msg.label]);

        // The process's own next message carries both, then goes itself.
        sent.clear();
        send_in_stream(Some((&count, &line)), &msg, sending, &mut 0, |m, _| {
            sent.push(m.label);
            Outcome::Answered
        });
        let notice = drop_notice(2, 0).label;
        assert_eq!(sent, [notice, line_end_label(msg.label), msg.label]);
        assert_eq!(count.load(Ordering::Relaxed), 0);
        assert_eq!(line.cut.load(Ordering::Relaxed), 0);
    }

    // Defect caught: a panic whose message is several log messages waiting the
    // whole drain bound before each while logd is not receiving, so the
    // process holds its locks past the bounds of the calls that wait on it.
    #[test]
    fn a_drain_that_ran_out_shortens_the_next_until_a_call_is_answered()
    {
        let ran_out = AtomicBool::new(false);
        let bound_of = |left: Option<Duration>, runs_out: bool| {
            let mut given = None;
            drain_within(&ran_out, left, |ms| {
                given = Some(ms);
                runs_out
            });
            given
        };
        assert_eq!(bound_of(None, false), Some(LOG_CALL_TIMEOUT_MS));
        // A call deadline bounds a drain, whose end then says nothing of the
        // receiver, and one that has passed makes none.
        assert_eq!(bound_of(Some(Duration::from_millis(30)), true), Some(30));
        assert_eq!(bound_of(Some(Duration::ZERO), true), None);
        assert_eq!(bound_of(None, true), Some(LOG_CALL_TIMEOUT_MS));
        for runs_out in [true, false]
        {
            assert_eq!(
                bound_of(None, runs_out),
                Some(LOG_CALL_UNANSWERED_TIMEOUT_MS)
            );
        }
        // What an answered call, or a receiver known to have started, does.
        ran_out.store(false, Ordering::Relaxed);
        assert_eq!(bound_of(None, false), Some(LOG_CALL_TIMEOUT_MS));
    }

    #[test]
    fn the_line_end_keeps_the_text_label_but_its_length()
    {
        let msg = IpcMessage::builder(stream_label(3, LEVEL_WARN) | SENDER_NAMED)
            .bytes(0, b"ab\n")
            .build();
        assert!(ends_line(&msg));
        let end = line_end(&msg);
        assert_eq!(end.label, stream_label(1, LEVEL_WARN) | SENDER_NAMED);
        assert!(ends_line(&end));
        let open = IpcMessage::builder(stream_label(2, LEVEL_WARN))
            .bytes(0, b"ab")
            .build();
        assert!(!ends_line(&open));
    }

    #[test]
    fn a_record_is_built_from_its_message_and_displayed_fields()
    {
        use ipc::log_record::Record;
        let reason = 0x17u64;
        let record = build_record(
            format_args!("child {} exiting", 3),
            &[("code", &reason), ("name", &"a b=c")],
        );
        let rec = Record::decode(record.as_bytes()).expect("a record");
        assert_eq!(rec.message(), b"child 3 exiting");
        let fields: Vec<(&[u8], &[u8])> = rec.fields().map(|f| (f.key, f.value)).collect();
        assert_eq!(fields, [(&b"code"[..], &b"23"[..]), (b"name", b"a b=c")]);
    }

    /// A receiver on a clock of its own, and what each call made of it waited.
    struct Receiver
    {
        /// The time, in microseconds since boot.
        now_us: core::cell::Cell<u64>,
        /// Whether the process is one that does not wait on the log.
        no_wait: bool,
        /// The bound each call was given, in milliseconds.
        bounds: core::cell::RefCell<Vec<u32>>,
    }

    impl Receiver
    {
        fn new() -> Self
        {
            Self {
                now_us: core::cell::Cell::new(1_000_000),
                no_wait: false,
                bounds: core::cell::RefCell::new(Vec::new()),
            }
        }

        fn sleep(&self, ms: u32)
        {
            self.now_us.set(self.now_us.get() + u64::from(ms) * 1000);
        }

        fn span(&self) -> Span
        {
            Span {
                begun_us: self.now_us.get(),
            }
        }

        /// One call of a message sent within `limits`, which the receiver
        /// answers with `answer` after `after_ms`; whether it had a valid
        /// answer.
        fn call(&self, limits: &Limits<'_>, after_ms: u32, answer: Option<()>) -> bool
        {
            let limits = Limits {
                begun_us: self.now_us.get(),
                ..*limits
            };
            bounded(
                &limits,
                || self.now_us.get(),
                |bound| {
                    self.bounds.borrow_mut().push(bound);
                    self.sleep(after_ms.min(bound));
                    answer.filter(|()| after_ms <= bound)
                },
            )
            .is_some()
        }

        /// The limits of a message that begins now, by a thread with `left` of
        /// its call deadline to run.
        fn limits<'a>(&self, patience: &'a Patience, left: Option<Duration>) -> Limits<'a>
        {
            Limits {
                patience,
                no_wait: self.no_wait,
                span: self.span(),
                begun_us: self.now_us.get(),
                left,
            }
        }

        /// One call of a message of its own, by a thread without a call
        /// deadline.
        fn message(&self, patience: &Patience, after_ms: u32, answer: Option<()>) -> bool
        {
            self.call(&self.limits(patience, None), after_ms, answer)
        }

        /// The bounds since the last look.
        fn bounds(&self) -> Vec<u32>
        {
            self.bounds.take()
        }
    }

    // Defect caught: a receiver that answers nothing, or by a reply no
    // receiver sends, costing each message the full bound; or its waits,
    // split among calls that shorter bounds cut, adding up past it; or an
    // answer that does not give a slowed receiver its full bound back.
    #[test]
    fn calls_without_an_answer_cost_one_bound_in_all_until_one_is_answered()
    {
        const NEVER: u32 = u32::MAX;
        let (receiver, patience) = (Receiver::new(), Patience::new());
        // No answer in the last second of a message's span, then a malformed
        // one after 2 s, then at once: each takes the time it waited.
        let limits = receiver.limits(&patience, None);
        receiver.sleep(LOG_CALL_TIMEOUT_MS - 1000);
        assert!(!receiver.call(&limits, NEVER, Some(())));
        assert!(!receiver.message(&patience, 2000, None));
        assert!(!receiver.message(&patience, 0, None));
        assert!(!receiver.message(&patience, NEVER, Some(())));
        assert!(!receiver.message(&patience, NEVER, Some(())));
        assert_eq!(receiver.bounds(), [1000, 4000, 2000, 2000, 10]);
        // An answer within the short bound gives the full one back.
        assert!(receiver.message(&patience, 10, Some(())));
        assert!(receiver.message(&patience, 0, Some(())));
        assert_eq!(receiver.bounds(), [10, LOG_CALL_TIMEOUT_MS]);
    }

    // Defect caught: a call that its thread's call deadline cut taking its wait
    // off the patience, so the caller's next step (crashd's count of the lines
    // it could not log, and the next fault's report) has the short bound in
    // place of its own deadline.
    #[test]
    fn a_call_its_deadline_cut_takes_nothing_off_the_patience()
    {
        const NEVER: u32 = u32::MAX;
        let ms = Duration::from_millis;
        let (receiver, patience) = (Receiver::new(), Patience::new());
        for _ in 0..5
        {
            let limits = receiver.limits(&patience, Some(ms(2000)));
            assert!(!receiver.call(&limits, NEVER, Some(())));
        }
        assert!(receiver.message(&patience, 4990, Some(())));
        assert_eq!(receiver.bounds(), [2000, 2000, 2000, 2000, 2000, 5000]);

        // Nor off what other calls left of it; and a deadline past what is
        // left does not spare a call.
        assert!(!receiver.message(&patience, 3000, None));
        let limits = receiver.limits(&patience, Some(ms(1500)));
        assert!(!receiver.call(&limits, NEVER, Some(())));
        for _ in 0..2
        {
            let limits = receiver.limits(&patience, Some(ms(3000)));
            assert!(!receiver.call(&limits, NEVER, Some(())));
        }
        assert_eq!(receiver.bounds(), [5000, 1500, 2000, 10]);
    }

    // Defect caught: a process that does not wait on the log waiting out each
    // of its callers' deadlines on a silent receiver, for as many as there are.
    #[test]
    fn a_no_wait_process_is_charged_for_a_call_its_deadline_cut()
    {
        let receiver = Receiver {
            no_wait: true,
            ..Receiver::new()
        };
        let patience = Patience::new();
        let limits = receiver.limits(&patience, Some(Duration::from_secs(2)));
        assert!(!receiver.call(&limits, u32::MAX, Some(())));
        assert!(receiver.message(&patience, 2990, Some(())));
        assert_eq!(receiver.bounds(), [2000, 3000]);
    }

    // Defect caught: a deadline as long as a message's span, set just before the
    // message began (crashd's for the lines after a decline), taken as later
    // than the span because the two are equal or round to different
    // milliseconds; or a deadline past the bound sparing a call.
    #[test]
    fn a_deadline_is_first_when_no_later_than_the_patience_and_the_span()
    {
        const NEVER: u32 = u32::MAX;
        let full_us = u64::from(LOG_CALL_TIMEOUT_MS) * 1000;
        // The bounds of a call made `spent_us` into its message with `left_us`
        // of its deadline, then of a call without one, answered late.
        let bounds = |left_us: u64, spent_us: u64| {
            let (receiver, patience) = (Receiver::new(), Patience::new());
            let limits = receiver.limits(&patience, Some(Duration::from_micros(left_us)));
            receiver.now_us.set(receiver.now_us.get() + spent_us);
            assert!(!receiver.call(&limits, NEVER, Some(())));
            let answered = receiver.message(&patience, 4990, Some(()));
            (receiver.bounds(), answered)
        };
        // crashd's 5 s, set in the microsecond the message begins, then a few
        // before it, the call made at once or some microseconds later.
        for (set_before_us, spent_us) in [(0, 0), (0, 1), (0, 500), (3, 0), (3, 1), (3, 998)]
        {
            let (bounds, answered) = bounds(full_us - set_before_us - spent_us, spent_us);
            assert_eq!(bounds.last(), Some(&LOG_CALL_TIMEOUT_MS));
            assert!(answered, "{set_before_us} us before, {spent_us} us in");
        }
        // Equal to the span alone.
        assert_eq!(bounds(2_000_000, 3_000_000), (vec![2000, 5000], true));
        // Past the patience and the span, then past the span alone.
        assert_eq!(bounds(full_us + 1, 0), (vec![5000, 10], false));
        assert_eq!(bounds(2_000_001, 3_000_000), (vec![2000, 3000], false));
    }

    // Defect caught: a receiver slowed by load, which answers every call
    // within the bound but late, costing an ordinary process its lines after
    // the first few.
    #[test]
    fn a_receiver_that_always_answers_late_loses_no_line_of_an_ordinary_process()
    {
        let (receiver, patience) = (Receiver::new(), Patience::new());
        for _ in 0..100
        {
            assert!(receiver.message(&patience, 1500, Some(())));
        }
        assert_eq!(receiver.bounds(), [LOG_CALL_TIMEOUT_MS; 100]);
    }

    // Defect caught: a logd that answers every call just late costing a
    // process that does not wait on the log (procmgr) its wait on every line,
    // for as long as logd likes.
    #[test]
    fn a_receiver_that_always_answers_late_costs_a_no_wait_process_one_bound()
    {
        let receiver = Receiver {
            no_wait: true,
            ..Receiver::new()
        };
        let patience = Patience::new();
        let begun_us = receiver.now_us.get();
        for _ in 0..4
        {
            receiver.message(&patience, 1500, Some(()));
        }
        assert_eq!(receiver.bounds(), [5000, 3500, 2000, 500]);
        assert_eq!(
            receiver.now_us.get() - begun_us,
            u64::from(LOG_CALL_TIMEOUT_MS) * 1000
        );
        for _ in 0..3
        {
            receiver.message(&patience, 1500, Some(()));
        }
        assert_eq!(receiver.bounds(), [LOG_CALL_UNANSWERED_TIMEOUT_MS; 3]);
        // A prompt answer gives a second back, and an idle logd's answers the
        // whole patience.
        for _ in 0..7
        {
            assert!(receiver.message(&patience, 0, Some(())));
        }
        assert_eq!(receiver.bounds(), [10, 1010, 2010, 3010, 4010, 5000, 5000]);
        // One at the end of its second gives back what it took.
        assert!(receiver.message(&patience, LOG_CALL_PROMPT_MS, Some(())));
        assert!(receiver.message(&patience, 0, Some(())));
        assert_eq!(receiver.bounds(), [5000, 5000]);
    }

    // Defect caught: a logd that answers a no-wait process at once now and
    // then getting its whole bound back each time, and so 5 s of it again and
    // again.
    #[test]
    fn prompt_answers_between_late_ones_cost_a_no_wait_process_a_second_each()
    {
        const NEVER: u32 = u32::MAX;
        for prompt in 1..=8u32
        {
            for late_ms in [LOG_CALL_PROMPT_MS + 1, 4990, NEVER]
            {
                let receiver = Receiver {
                    no_wait: true,
                    ..Receiver::new()
                };
                let patience = Patience::new();
                let begun_us = receiver.now_us.get();
                let (mut calls, mut answered) = (0u64, 0u64);
                for _ in 0..20
                {
                    receiver.message(&patience, late_ms, Some(()));
                    for _ in 0..prompt
                    {
                        answered += u64::from(receiver.message(&patience, 0, Some(())));
                    }
                    calls += 1 + u64::from(prompt);
                }
                let waited_ms = (receiver.now_us.get() - begun_us) / 1000;
                let most_ms = u64::from(LOG_CALL_TIMEOUT_MS)
                    + answered * u64::from(LOG_CALL_PROMPT_MS)
                    + calls * u64::from(LOG_CALL_UNANSWERED_TIMEOUT_MS);
                assert!(
                    waited_ms <= most_ms,
                    "{prompt} prompt answers after each of {late_ms} ms cost {waited_ms} ms"
                );
            }
        }
    }

    // Defect caught: a logd that keeps one thread of a no-wait process waiting
    // while it answers another at once, the answer cancelling what the wait
    // cost.
    #[test]
    fn an_answer_to_one_thread_does_not_pay_for_another_s_wait()
    {
        let receiver = Receiver {
            no_wait: true,
            ..Receiver::new()
        };
        let patience = Patience::new();
        let waiting = patience.begin();
        assert!(receiver.message(&patience, 0, Some(())));
        patience.settle(waiting, u64::from(LOG_CALL_TIMEOUT_MS), 0);
        assert_eq!(
            Patience::left_ms(patience.begin()),
            LOG_CALL_UNANSWERED_TIMEOUT_MS
        );
    }

    // Defect caught: a call that timed out on a receiver since replaced, or
    // that has answered another thread since, taking its wait off the
    // patience with the new one, so the lines written while that starts are
    // dropped; or two threads' waits at once charged as one.
    #[test]
    fn a_wait_begun_before_a_restore_is_not_charged_after_it()
    {
        let patience = Patience::new();
        let (first, second) = (patience.begin(), patience.begin());
        patience.settle(first, 1200, 0);
        patience.settle(second, 1300, 0);
        assert_eq!(Patience::left_ms(patience.begin()), 2500);
        let old = patience.begin();
        patience.restore();
        patience.settle(old, 5000, 0);
        assert_eq!(Patience::left_ms(patience.begin()), LOG_CALL_TIMEOUT_MS);
        let new = patience.begin();
        patience.settle(new, u64::MAX, 0);
        assert_eq!(
            Patience::left_ms(patience.begin()),
            LOG_CALL_UNANSWERED_TIMEOUT_MS
        );
    }

    // Defect caught: a log call that outlives its thread's call deadline or
    // the span of its message, or that is made once either has passed.
    #[test]
    fn a_log_call_ends_with_its_message_s_span_and_its_thread_s_deadline()
    {
        let ms = Duration::from_millis;
        let span = Span { begun_us: 7 };
        let full = u64::from(LOG_CALL_TIMEOUT_MS) * 1000;
        assert_eq!(span.rest_ms(7, None), LOG_CALL_TIMEOUT_MS);
        // A part of a millisecond spent is one less left.
        assert_eq!(span.rest_ms(8, None), LOG_CALL_TIMEOUT_MS - 1);
        assert_eq!(span.rest_ms(7 + full - 3000, None), 3);
        assert_eq!(span.rest_ms(7 + full, None), 0);
        assert_eq!(span.rest_ms(u64::MAX, None), 0);
        assert_eq!(span.rest_ms(7, Some(ms(30))), 30);
        assert_eq!(span.rest_ms(7, Some(ms(60_000))), LOG_CALL_TIMEOUT_MS);
        assert_eq!(span.rest_ms(7, Some(Duration::ZERO)), 0);

        let (receiver, patience) = (Receiver::new(), Patience::new());
        for (begun_ms, left) in [(LOG_CALL_TIMEOUT_MS, None), (0, Some(Duration::ZERO))]
        {
            let limits = receiver.limits(&patience, left);
            receiver.sleep(begun_ms);
            assert!(!receiver.call(&limits, 0, Some(())));
        }
        assert_eq!(receiver.bounds(), []);
    }

    // Defect caught: a message a full bound for each of its calls and one more
    // for its sleeps: its name asked for, its window full again and again, and
    // the receiver answering each call just inside the bound.
    #[test]
    fn a_message_waits_one_bound_whatever_the_receiver_answers()
    {
        let named = stream_label(5, LEVEL_INFO) | SENDER_NAMED;
        let msg = IpcMessage::builder(named).bytes(0, b"line\n").build();
        // Each call's wait, and the hint of every answer but the first two.
        for (after_ms, retry_ms) in [(10, 1), (900, 400), (4990, 1), (1, 4000), (0, u32::MAX)]
        {
            let (receiver, patience) = (Receiver::new(), Patience::new());
            let limits = receiver.limits(&patience, None);
            let begun_us = receiver.now_us.get();
            let mut answers = [StreamAnswer::NameUnknown, StreamAnswer::Taken].into_iter();
            let outcome = deliver(
                &msg,
                || Some(name_message(b"vfsd")),
                |_| {
                    let answer = answers
                        .next()
                        .unwrap_or(StreamAnswer::WindowFull { retry_ms });
                    receiver.call(&limits, after_ms, Some(())).then_some(answer)
                },
                |hint| {
                    let rest = limits.span.rest_ms(receiver.now_us.get(), None);
                    let waits = may_wait(hint, rest);
                    if waits
                    {
                        receiver.sleep(hint);
                    }
                    waits
                },
                || (),
            );
            assert_ne!(outcome, Outcome::Answered);
            let waited_ms = (receiver.now_us.get() - begun_us) / 1000;
            assert!(
                waited_ms <= u64::from(LOG_CALL_TIMEOUT_MS),
                "{after_ms} ms a call and {retry_ms} ms a hint cost {waited_ms} ms"
            );
        }
    }

    // Defect caught: a held queue, or what an exit sends itself, a full bound
    // for each of its messages; its messages left at the end lost uncounted;
    // or a line their loss leaves open joined by the next text.
    #[test]
    fn a_queue_sent_at_once_ends_with_its_span()
    {
        let mut queue = empty();
        for line in [&b"one\n"[..], b"two", b" more\n", b"three\nfour\n"]
        {
            assert!(queue.push(&text(line), 1));
        }
        let (count, line) = (AtomicU64::new(0), TextLine::new());
        let receiver = Receiver::new();
        let span = receiver.span();
        let mut sent = 0;
        send_within(
            &mut queue,
            span,
            (|| receiver.now_us.get(), || None),
            &count,
            &line,
            |msg, _| {
                sent += 1;
                receiver.sleep(2500);
                line.deliver(msg, &mut 0, |_| Outcome::Answered);
            },
        );
        assert_eq!(sent, 2);
        assert!(queue.is_empty());
        assert_eq!(count.load(Ordering::Relaxed), 3);
        assert_ne!(line.cut.load(Ordering::Relaxed), 0);
    }

    // Defect caught: the messages left when the thread's call deadline ends
    // before the span each given to a call that is not made, and lost
    // uncounted (svcmgr's flush of its queue within a bound of its own).
    #[test]
    fn a_queue_sent_at_once_ends_with_the_threads_call_deadline()
    {
        let mut queue = empty();
        for line in [&b"one\n"[..], b"two", b" more\n", b"three\nfour\n"]
        {
            assert!(queue.push(&text(line), 1));
        }
        let (count, line) = (AtomicU64::new(0), TextLine::new());
        let receiver = Receiver::new();
        let span = receiver.span();
        let deadline_us = receiver.now_us.get() + 2_000_000;
        const { assert!(LOG_CALL_TIMEOUT_MS > 2000) };
        let mut sent = 0;
        send_within(
            &mut queue,
            span,
            (
                || receiver.now_us.get(),
                || {
                    Some(Duration::from_micros(
                        deadline_us.saturating_sub(receiver.now_us.get()),
                    ))
                },
            ),
            &count,
            &line,
            |msg, _| {
                sent += 1;
                receiver.sleep(1000);
                line.deliver(msg, &mut 0, |_| Outcome::Answered);
            },
        );
        assert_eq!(sent, 2);
        assert!(queue.is_empty());
        assert_eq!(count.load(Ordering::Relaxed), 3);
        assert_ne!(line.cut.load(Ordering::Relaxed), 0);
    }

    // Defect caught: the lines svcmgr holds for the death of a log sink that
    // died while it received nothing (in its handover from init-logd) dropped
    // by the restarted sink. A line of svcmgr's written while no receiver
    // received timed out, so every later call took the short bound, which the
    // restarted sink's start outlasts, and each held line timed out in turn.
    #[test]
    fn a_restarted_receiver_gets_the_full_bound_after_a_dead_one_timed_out()
    {
        let receiver = Receiver::new();
        // The restarted logd of the failed boot started receiving about 50 ms
        // after svcmgr wrote its first held line.
        let start_ms = 50;
        assert!(LOG_CALL_UNANSWERED_TIMEOUT_MS < start_ms && start_ms < LOG_CALL_TIMEOUT_MS);

        // A line written while no receiver receives times out.
        assert!(!receiver.message(&PATIENCE, u32::MAX, Some(())));
        // Its timeout shortens the next call below the restarted receiver's
        // start: the line is dropped.
        assert!(!receiver.message(&PATIENCE, start_ms, Some(())));
        // Told of the restart, the process waits the full bound for the next
        // line, which the restarted receiver answers, and later lines keep the
        // full bound.
        receiver_restarted();
        assert!(receiver.message(&PATIENCE, start_ms, Some(())));
        assert!(receiver.message(&PATIENCE, start_ms, Some(())));
        assert_eq!(receiver.bounds(), [5000, 10, 5000, 5000]);
    }

    #[test]
    fn a_record_label_carries_its_length_and_level()
    {
        use ipc::stream_labels::{LEVEL_ERROR, level_of};
        let label = record_label(37, LEVEL_ERROR);
        assert_eq!(label & 0xFFFF, STREAM_RECORD);
        assert_eq!(length_of(label), 37);
        assert_eq!(level_of(label), LEVEL_ERROR);
    }

    /// Format `args` through [`format_line`], recording each chunk sent;
    /// `fail_at` makes that send (0-based) fail.
    fn chunks_of(args: core::fmt::Arguments<'_>, fail_at: Option<usize>) -> Vec<Vec<u8>>
    {
        let mut sent = Vec::new();
        format_line(args, |chunk| {
            if fail_at == Some(sent.len())
            {
                return false;
            }
            sent.push(chunk.to_vec());
            true
        });
        sent
    }

    #[test]
    fn a_message_longer_than_the_buffer_arrives_whole_with_its_newline()
    {
        let long = "x".repeat(3 * STACK_BUF_LEN + 7);
        let sent = chunks_of(format_args!("{long}"), None);
        assert!(sent.iter().all(|c| c.len() <= STACK_BUF_LEN));
        let joined: Vec<u8> = sent.concat();
        assert_eq!(joined.len(), long.len() + 1);
        assert_eq!(&joined[..long.len()], long.as_bytes());
        assert_eq!(joined.last(), Some(&b'\n'));
    }

    #[test]
    fn a_message_that_exactly_fills_the_buffer_keeps_its_newline()
    {
        let exact = "y".repeat(STACK_BUF_LEN);
        let sent = chunks_of(format_args!("{exact}"), None);
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[1], b"\n");
    }

    #[test]
    fn a_chunk_label_carries_its_length_and_level()
    {
        use ipc::stream_labels::{LEVEL_SHIFT, level_of};
        let label = stream_label(CHUNK_SIZE, LEVEL_WARN);
        assert_eq!(label & 0xFFFF, STREAM_BYTES);
        assert_eq!(length_of(label), CHUNK_SIZE);
        assert_eq!(level_of(label), LEVEL_WARN);
        // A code past the eight is sent as none, read as info, and cannot
        // reach the bits above the level field.
        assert_eq!(level_of(stream_label(1, u64::MAX)), LEVEL_INFO);
        assert_eq!(stream_label(1, u64::MAX) >> LEVEL_SHIFT, 0);
        assert_eq!(level_of(stream_label(1, LEVEL_EMERGENCY)), LEVEL_EMERGENCY);
    }

    #[test]
    fn the_eight_level_names_parse_and_anything_else_does_not()
    {
        assert_eq!(parse_level(b"emergency"), Some(LEVEL_EMERGENCY));
        assert_eq!(parse_level(b"alert"), Some(LEVEL_ALERT));
        assert_eq!(parse_level(b"critical"), Some(LEVEL_CRITICAL));
        assert_eq!(parse_level(b"error"), Some(LEVEL_ERROR));
        assert_eq!(parse_level(b"warn"), Some(LEVEL_WARN));
        assert_eq!(parse_level(b"notice"), Some(LEVEL_NOTICE));
        assert_eq!(parse_level(b"info"), Some(LEVEL_INFO));
        assert_eq!(parse_level(b"debug"), Some(LEVEL_DEBUG));
        // The scale has no level past debug.
        assert_eq!(parse_level(b"trace"), None);
        assert_eq!(parse_level(b"WARN"), None);
        assert_eq!(parse_level(b""), None);
    }

    // Defect caught: an entry a child's `_start` would not parse back to the
    // level its spawner meant, so the child logs at another level.
    #[test]
    fn a_level_entry_parses_back_to_its_level()
    {
        for level in [
            LEVEL_EMERGENCY,
            LEVEL_ALERT,
            LEVEL_CRITICAL,
            LEVEL_ERROR,
            LEVEL_WARN,
            LEVEL_NOTICE,
            LEVEL_INFO,
            LEVEL_DEBUG,
        ]
        {
            let mut out = [0xAAu8; LEVEL_ENTRY_MAX + 4];
            let n = level_entry(level, &mut out).expect("a level's entry");
            assert!(n <= LEVEL_ENTRY_MAX);
            let entry = &out[..n];
            assert_eq!(entry.last(), Some(&0));
            let body = &entry[..n - 1];
            assert!(!body.contains(&0));
            let value = body
                .strip_prefix(LEVEL_ENV_KEY)
                .and_then(|r| r.strip_prefix(b"="))
                .expect("key=value");
            assert_eq!(parse_level(value), Some(level));
            // Nothing past the entry is written.
            assert!(out[n..].iter().all(|&b| b == 0xAA));
        }
        let mut out = [0u8; LEVEL_ENTRY_MAX];
        assert_eq!(
            level_entry(LEVEL_EMERGENCY, &mut out),
            Some(LEVEL_ENTRY_MAX)
        );
        assert_eq!(&out[..], b"SERAPH_LOG=emergency\0");
    }

    // Defect caught: an entry written past a short buffer, or for a code that
    // names no level.
    #[test]
    fn a_level_entry_needs_room_and_a_level()
    {
        let mut short = [0u8; LEVEL_ENTRY_MAX - 1];
        assert_eq!(level_entry(LEVEL_EMERGENCY, &mut short), None);
        assert!(short.iter().all(|&b| b == 0));
        let mut out = [0u8; LEVEL_ENTRY_MAX];
        assert_eq!(level_entry(LEVEL_DEBUG + 1, &mut out), None);
        assert_eq!(level_entry(u64::MAX, &mut out), None);
        // A shorter name fits a buffer the longest does not.
        let mut critical = [0u8; LEVEL_ENTRY_MAX - 1];
        assert_eq!(
            level_entry(LEVEL_CRITICAL, &mut critical),
            Some(LEVEL_ENTRY_MAX - 1)
        );
    }

    /// The one test that sets the process-global level, so no other test
    /// races it.
    #[test]
    fn the_filter_sends_its_level_and_every_less_verbose_one()
    {
        // The default is info.
        assert!(enabled(LEVEL_INFO) && enabled(LEVEL_NOTICE) && enabled(LEVEL_EMERGENCY));
        assert!(!enabled(LEVEL_DEBUG));
        assert_eq!(max_level(), LEVEL_INFO);
        set_max_level(LEVEL_WARN);
        assert_eq!(max_level(), LEVEL_WARN);
        assert!(enabled(LEVEL_EMERGENCY) && enabled(LEVEL_ERROR) && enabled(LEVEL_WARN));
        assert!(!enabled(LEVEL_NOTICE) && !enabled(LEVEL_INFO) && !enabled(LEVEL_DEBUG));
        // A code past the eight reads as info, as the receivers read it.
        assert!(!enabled(LEVEL_DEBUG + 1) && !enabled(u64::MAX));
        // A code past the eight sets info.
        set_max_level(LEVEL_DEBUG + 1);
        assert_eq!(max_level(), LEVEL_INFO);
        set_max_level(LEVEL_DEBUG);
        assert!(enabled(LEVEL_DEBUG) && enabled(LEVEL_DEBUG + 1));
        set_max_level(LEVEL_EMERGENCY);
        assert!(enabled(LEVEL_EMERGENCY) && !enabled(LEVEL_ALERT));
        set_max_level(LEVEL_INFO);
    }

    /// The answer to a message labelled `sent` of a reply labelled `label`,
    /// with `word` when the label is one that carries a word.
    fn answer(sent: u64, label: u64, word: u64) -> Option<StreamAnswer>
    {
        let reply = IpcMessage::builder(label);
        let reply = if label == WINDOW_FULL || label == ipc::gate::REQUEST_REFUSED
        {
            reply.word(0, word)
        }
        else
        {
            reply
        };
        StreamAnswer::take(sent, &reply.build()).ok()
    }

    /// A [`deliver`] of a message labelled `label`, with `name` the
    /// process's kept name and `replies` the outcome of each call in turn
    /// (`None`: the call failed): the label of each call made, and the
    /// delivery's result.
    ///
    /// Each reply is judged as a call's is ([`StreamAnswer::take`]).
    fn delivery(label: u64, name: Option<&[u8]>, replies: &[Option<u64>]) -> (Vec<u64>, bool)
    {
        let msg = IpcMessage::builder(label).bytes(0, b"line\n").build();
        let mut labels = Vec::new();
        let mut replies = replies.iter().copied();
        let delivered = deliver(
            &msg,
            || name.map(name_message),
            |m| {
                labels.push(m.label);
                replies
                    .next()
                    .expect("a call past the replies the test gives")
                    .and_then(|label| answer(m.label, label, 0))
            },
            |_| panic!("no reply here is WINDOW_FULL"),
            || (),
        );
        (labels, delivered == Outcome::Answered)
    }

    /// A [`deliver`] of a line whose calls are answered `replies` in turn,
    /// each a label and its first word, with `waits` the answers of the
    /// waits in turn: the label of each call made, the hints waited on, and
    /// the outcome.
    fn paced(replies: &[(u64, u64)], waits: &[bool]) -> (Vec<u64>, Vec<u32>, Outcome)
    {
        let msg = IpcMessage::builder(stream_label(5, LEVEL_INFO))
            .bytes(0, b"line\n")
            .build();
        let mut labels = Vec::new();
        let mut hints = Vec::new();
        let mut replies = replies.iter().copied();
        let mut waits = waits.iter().copied();
        let outcome = deliver(
            &msg,
            || None,
            |m| {
                labels.push(m.label);
                let (label, word) = replies.next()?;
                answer(m.label, label, word)
            },
            |hint| {
                hints.push(hint);
                waits.next().expect("a wait past those the test gives")
            },
            || (),
        );
        (labels, hints, outcome)
    }

    // Defect caught: a line logd refused for its window taken as delivered, so
    // it is lost uncounted, or sent again without the wait, so the sender
    // spins on logd.
    #[test]
    fn a_window_refusal_waits_the_hint_and_sends_the_same_message_again()
    {
        let line = stream_label(5, LEVEL_INFO);
        let (labels, hints, outcome) =
            paced(&[(WINDOW_FULL, 7), (WINDOW_FULL, 3), (0, 0)], &[true, true]);
        assert_eq!(labels, [line, line, line]);
        assert_eq!(hints, [7, 3]);
        assert_eq!(outcome, Outcome::Answered);
    }

    // Defect caught: a refused line whose wait was declined (no room in its
    // bound, or a process that must not wait) sent again or read as
    // delivered, so it is not counted as dropped.
    #[test]
    fn a_declined_wait_drops_the_message()
    {
        let (labels, hints, outcome) = paced(&[(WINDOW_FULL, 9)], &[false]);
        assert_eq!(labels.len(), 1);
        assert_eq!(hints, [9]);
        assert_eq!(outcome, Outcome::Dropped);
        // A call that fails is not a drop: the receiver may have it.
        assert_eq!(paced(&[], &[]).2, Outcome::Failed);
    }

    // Defect caught: a crash block's line logd dropped because its process had
    // ended taken as delivered, so crashd never logs it on its own cap and the
    // block has no end; or sent again to a slot that is gone.
    #[test]
    fn a_line_refused_for_an_ended_crash_report_is_not_taken()
    {
        // No wait is given, so one asked for panics.
        let (labels, _, outcome) = paced(&[(CRASH_REPORT_ENDED, 0)], &[]);
        assert_eq!(labels.len(), 1);
        assert_eq!(outcome, Outcome::Dropped);
    }

    // Defect caught: a line the receiver's request gate refused taken as
    // delivered, so its loss goes uncounted; or sent again, for ever by the
    // log sender, though the gate refuses it each time.
    #[test]
    fn a_line_the_request_gate_refuses_is_dropped_at_once()
    {
        let (labels, _, outcome) = paced(&[(ipc::gate::REQUEST_REFUSED, 4)], &[]);
        assert_eq!(labels.len(), 1);
        assert_eq!(outcome, Outcome::Dropped);
    }

    // Defect caught: a reply no receiver sends taken as an answer, so the line
    // is lost as delivered.
    #[test]
    fn a_reply_the_message_cannot_have_is_a_failed_call()
    {
        for reply in [
            (6, 0),
            (NAME_REFUSED, 0),
            (RECORD_REJECTED, 0),
            (1 << 32, 0),
        ]
        {
            assert_eq!(paced(&[reply], &[]).2, Outcome::Failed, "{reply:?}");
        }
    }

    // Defect caught: a resend that outlasts what is left of its message's span
    // or its thread's call deadline, so a refused sender waits on logd longer
    // than a wedged logd would hold it; or one left too little time to be
    // answered, so a line known refused is lost as one the receiver may hold.
    #[test]
    fn a_resend_waits_only_within_the_bound_and_the_deadline()
    {
        let full = LOG_CALL_TIMEOUT_MS;
        assert!(may_wait(10, full));
        assert!(may_wait(full - LOG_CALL_UNANSWERED_TIMEOUT_MS, full));
        assert!(!may_wait(full - LOG_CALL_UNANSWERED_TIMEOUT_MS + 1, full));
        assert!(!may_wait(1, 0));
        assert!(!may_wait(u32::MAX, u32::MAX - 1));
    }

    // Defect caught: a dropped chunk counted as no line, or a chunk of three
    // lines as one, so the drop notice understates the loss.
    #[test]
    fn a_dropped_message_counts_its_lines()
    {
        let bytes = |b: &[u8]| {
            IpcMessage::builder(stream_label(b.len(), LEVEL_INFO))
                .bytes(0, b)
                .build()
        };
        assert_eq!(lines_of(&bytes(b"a\nb\nc\n")), 3);
        assert_eq!(lines_of(&bytes(b"no newline")), 1);
        assert_eq!(lines_of(&IpcMessage::new(record_label(4, LEVEL_INFO))), 1);
        // The notice is a record at notice, carrying the count.
        let notice = drop_notice(37, SENDER_NAMED);
        assert_eq!(notice.label & 0xFFFF, STREAM_RECORD);
        assert_eq!(ipc::stream_labels::level_of(notice.label), LEVEL_NOTICE);
        assert_eq!(notice.label & SENDER_NAMED, SENDER_NAMED);
        let len = length_of(notice.label);
        let record =
            ipc::log_record::Record::decode(&notice.data_bytes()[..len]).expect("a record");
        assert_eq!(record.message(), b"log: 37 lines dropped");
    }

    // Defect caught: a line refused past its window whose wait the thread's
    // call deadline cut short, with time still left on the deadline, reported
    // as taken, so the caller that owes it does not send it again; or counted
    // as dropped, so a notice reports the loss of a line the caller still
    // delivers; or, sent through the library's own path, left uncounted, so
    // its loss goes unreported.
    #[test]
    fn a_refused_line_is_handed_back_to_a_caller_that_owns_it_and_counted_otherwise()
    {
        let msg = line_message("CRASH-END id=0123456789abcdef lines=42", LEVEL_NOTICE, 0);
        let left = Some(Duration::from_millis(9));
        let outcome = deliver(
            &msg,
            || None,
            |_| Some(StreamAnswer::WindowFull { retry_ms: 20 }),
            |hint| may_wait(hint, Span { begun_us: 0 }.rest_ms(0, left)),
            || (),
        );
        assert_eq!(outcome, Outcome::Dropped);

        let dropped = AtomicU64::new(0);
        assert!(!settle(outcome, Owner::Caller, &msg, &dropped));
        assert_eq!(dropped.load(Ordering::Relaxed), 0);
        assert!(!settle(outcome, Owner::Library, &msg, &dropped));
        assert_eq!(dropped.load(Ordering::Relaxed), 1);
        // A failed call is not a drop: the receiver may hold the line.
        assert!(!settle(Outcome::Failed, Owner::Library, &msg, &dropped));
        assert_eq!(dropped.load(Ordering::Relaxed), 1);
    }

    // Defect caught: a line sent without its newline, so the next line joins
    // it in the receiver; a line that fits cut; or one cut inside a character.
    #[test]
    fn a_line_is_one_message_with_its_newline_cut_to_fit()
    {
        let text = |m: &IpcMessage| {
            let len = length_of(m.label);
            m.data_bytes()[..len].to_vec()
        };
        let short = line_message("frame.7=0x1", LEVEL_NOTICE, SENDER_NAMED);
        assert_eq!(text(&short), b"frame.7=0x1\n");
        assert_eq!(short.label & 0xFFFF, STREAM_BYTES);
        assert_eq!(short.label & SENDER_NAMED, SENDER_NAMED);
        assert_eq!(ipc::stream_labels::level_of(short.label), LEVEL_NOTICE);

        let long = text(&line_message(&"a".repeat(CHUNK_SIZE), LEVEL_NOTICE, 0));
        assert_eq!(long.len(), CHUNK_SIZE);
        assert!(long.ends_with(b"a\n"));

        // A two-byte character across the cut is left out whole.
        let across = format!("{}\u{e9}", "a".repeat(CHUNK_SIZE - 2));
        let cut = text(&line_message(&across, LEVEL_NOTICE, 0));
        assert_eq!(cut.len(), CHUNK_SIZE - 1);
        assert!(cut.ends_with(b"a\n"));
    }

    /// The label of the `STREAM_REGISTER_NAME` message carrying `name`.
    fn register_label(name: &[u8]) -> u64
    {
        STREAM_REGISTER_NAME | length_bits(name.len())
    }

    // Defect caught: a refused line dropped, sent without the name first, or
    // refused again, so a sender's lines after a logd restart render as `[?]`
    // or are lost.
    #[test]
    fn a_refused_named_message_registers_the_name_then_is_resent_once_without_the_bit()
    {
        let named = stream_label(5, LEVEL_INFO) | SENDER_NAMED;
        let unnamed = stream_label(5, LEVEL_INFO);
        let (labels, delivered) = delivery(
            named,
            Some(b"svctest"),
            &[Some(NAME_UNKNOWN), Some(0), Some(0)],
        );
        assert_eq!(labels, [named, register_label(b"svctest"), unnamed]);
        assert!(delivered);
        // A receiver that refuses the resend too is not asked again.
        let (labels, _) = delivery(
            named,
            Some(b"svctest"),
            &[Some(NAME_UNKNOWN), Some(0), Some(NAME_UNKNOWN)],
        );
        assert_eq!(labels.len(), 3);
    }

    // Defect caught: a name the receiver refuses kept, so each later line is
    // marked named, refused NAME_UNKNOWN, registered and refused again, and
    // resent: three calls a line for good.
    #[test]
    fn a_refused_registration_forgets_the_name()
    {
        let named = stream_label(5, LEVEL_INFO) | SENDER_NAMED;
        let msg = IpcMessage::builder(named).bytes(0, b"line\n").build();
        let mut replies = [
            StreamAnswer::NameUnknown,
            StreamAnswer::NameRefused,
            StreamAnswer::Taken,
        ]
        .into_iter();
        let mut forgotten = false;
        let outcome = deliver(
            &msg,
            || Some(name_message(b"vfsd")),
            |_| replies.next(),
            |_| panic!("no reply here is WINDOW_FULL"),
            || forgotten = true,
        );
        assert_eq!(outcome, Outcome::Answered);
        assert!(forgotten);
        // A registration answered, or a failed call, keeps the name.
        assert!(keeps_name(Some(StreamAnswer::Taken)));
        assert!(keeps_name(None));
        assert!(!keeps_name(Some(StreamAnswer::NameRefused)));
        let mut forgotten = false;
        let mut replies = [
            StreamAnswer::NameUnknown,
            StreamAnswer::Taken,
            StreamAnswer::Taken,
        ]
        .into_iter();
        let _ = deliver(
            &msg,
            || Some(name_message(b"vfsd")),
            |_| replies.next(),
            |_| panic!("no reply here is WINDOW_FULL"),
            || forgotten = true,
        );
        assert!(!forgotten);
    }

    // Defect caught: a process that keeps no name loops on a refusal, or
    // drops the refused line instead of sending it unnamed.
    #[test]
    fn a_refused_message_with_no_name_kept_is_resent_without_a_registration()
    {
        let named = record_label(9, LEVEL_WARN) | SENDER_NAMED;
        let (labels, delivered) = delivery(named, None, &[Some(NAME_UNKNOWN), Some(0)]);
        assert_eq!(labels, [named, record_label(9, LEVEL_WARN)]);
        assert!(delivered);
    }

    // Defect caught: a failed registration that stops the resend, so the line
    // is lost, or a resend whose failure reads as delivered.
    #[test]
    fn the_resend_goes_whatever_the_registration_and_decides_the_outcome()
    {
        let named = stream_label(5, LEVEL_INFO) | SENDER_NAMED;
        let (labels, delivered) = delivery(named, Some(b"x"), &[Some(NAME_UNKNOWN), None, Some(0)]);
        assert_eq!(labels.len(), 3);
        assert!(delivered);
        let (_, delivered) = delivery(named, Some(b"x"), &[Some(NAME_UNKNOWN), Some(0), None]);
        assert!(!delivered);
    }

    // Defect caught: extra calls for a message the receiver consumed or
    // rejected for another reason, for a message from a sender that kept no
    // name (whose line a resend would duplicate), or after a failed call (a
    // wedged receiver then costs more than one bound per line).
    #[test]
    fn only_a_refusal_of_a_named_message_costs_further_calls()
    {
        let named = stream_label(5, LEVEL_INFO) | SENDER_NAMED;
        let unnamed = stream_label(5, LEVEL_INFO);
        assert_eq!(delivery(named, Some(b"x"), &[Some(0)]), (vec![named], true));
        let rejected = record_label(9, LEVEL_INFO) | SENDER_NAMED;
        assert_eq!(
            delivery(rejected, Some(b"x"), &[Some(RECORD_REJECTED)]),
            (vec![rejected], true)
        );
        assert_eq!(
            delivery(unnamed, Some(b"x"), &[Some(NAME_UNKNOWN)]),
            (vec![unnamed], false)
        );
        assert_eq!(delivery(named, Some(b"x"), &[None]), (vec![named], false));
    }

    // Defect caught: a kept name read back with another's length or bytes, or
    // past the width the receivers store, so the name sent again differs
    // from the one registered.
    #[test]
    fn a_kept_name_reads_back_as_stored_cut_at_the_receivers_width()
    {
        let cell = NameCell::new();
        let mut out = [0u8; NAME_KEPT_MAX];
        assert!(!cell.is_set());
        assert_eq!(cell.load(&mut out), None);

        assert!(cell.store(b"svctest"));
        assert!(cell.is_set());
        assert_eq!(cell.load(&mut out), Some(7));
        assert_eq!(&out[..7], b"svctest");

        let long: Vec<u8> = (0u8..=255).take(NAME_KEPT_MAX + 12).collect();
        assert!(cell.store(&long));
        assert_eq!(cell.load(&mut out), Some(NAME_KEPT_MAX));
        assert_eq!(&out[..], &long[..NAME_KEPT_MAX]);

        // A shorter name replaces a longer one whole.
        assert!(cell.store(b"ab"));
        assert_eq!(cell.load(&mut out), Some(2));
        assert_eq!(&out[..2], b"ab");
    }

    // Defect caught: a store that writes over one in progress, mixing two
    // names, or a load that takes a copy while a store writes it.
    #[test]
    fn a_store_in_progress_holds_off_another_store_and_every_load()
    {
        let cell = NameCell::new();
        let mut out = [0u8; NAME_KEPT_MAX];
        assert!(cell.store(b"first"));
        let stable = cell.seq.load(Ordering::Relaxed);
        // A store has begun: the sequence is odd.
        cell.seq.store(stable + 1, Ordering::Relaxed);
        assert!(!cell.store(b"second"));
        assert_eq!(cell.load(&mut out), None);
        // It ends without changing the name: the first stands.
        cell.seq.store(stable + 2, Ordering::Relaxed);
        assert_eq!(cell.load(&mut out), Some(5));
        assert_eq!(&out[..5], b"first");
    }

    #[test]
    fn a_short_message_is_one_chunk()
    {
        assert_eq!(
            chunks_of(format_args!("hi {}", 7), None),
            [b"hi 7\n".to_vec()]
        );
    }

    #[test]
    fn a_failed_send_drops_the_rest_of_the_message()
    {
        let long = "z".repeat(3 * STACK_BUF_LEN);
        let sent = chunks_of(format_args!("{long}"), Some(1));
        assert_eq!(sent.len(), 1);
    }

    /// A `STREAM_BYTES` message of `text` at the info level.
    fn text(text: &[u8]) -> IpcMessage
    {
        IpcMessage::builder(stream_label(text.len(), LEVEL_INFO))
            .bytes(0, text)
            .build()
    }

    /// An empty queue, allocated zeroed as its owner allocates it.
    fn empty() -> Box<HeldQueue>
    {
        // SAFETY: all-zero bytes are an empty queue (`HeldQueue`'s docs):
        // every field is an integer, a `bool` or a byte array.
        unsafe { Box::<HeldQueue>::new_zeroed().assume_init() }
    }

    /// The messages `queue` holds, as each one's label and payload.
    fn queued<const BYTES: usize>(queue: &MessageQueue<BYTES>) -> Vec<(u64, Vec<u8>)>
    {
        let mut at = queue.head;
        let mut out = Vec::new();
        while let Some((msg, _)) = queue.read(&mut at)
        {
            let len = payload_len(msg.label);
            out.push((msg.label, msg.data_bytes()[..len].to_vec()));
        }
        out
    }

    // Defect caught: a line logged under a hold reordered or altered on its
    // way through the queue.
    #[test]
    fn a_held_queue_gives_back_its_messages_in_order_as_queued()
    {
        let mut queue = empty();
        let record = RecordWriter::new(format_args!("rec"));
        let record = IpcMessage::builder(record_label(record.as_bytes().len(), LEVEL_WARN))
            .bytes(0, record.as_bytes())
            .build();
        assert!(queue.push(&text(b"one\n"), 0));
        assert!(queue.push(&record, 0));
        assert!(queue.push(&text(b"two\n"), 0));
        let got = queued(&queue);
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].1, b"one\n");
        assert_eq!(got[1].0, record.label);
        assert_eq!(got[2].1, b"two\n");
        assert_eq!(queue.queued_lines(), 3);
        queue.clear();
        assert_eq!(queued(&queue).len(), 0);
    }

    // Defect caught: an inner hold's end sending the queue while an outer
    // hold still holds the lock, or an unmatched end underflowing the count.
    #[test]
    fn only_the_outermost_end_of_nested_holds_releases_the_queue()
    {
        let mut state = HoldState::new();
        assert!(!state.holding());
        assert!(!state.end(), "an end with no hold begun releases nothing");
        state.begin();
        state.begin();
        assert!(state.holding());
        state.mark_queued();
        assert!(!state.end(), "the inner end leaves the outer hold");
        assert!(state.holding());
        assert!(state.end(), "the outer end releases the queue");
        assert!(!state.holding());
        assert!(!state.end());
        assert!(!state.take_pending(), "the release cleared the mark");
    }

    // Defect caught: every end of a hold that queued nothing reading and
    // sending the empty queue, a cost on every turn of a server that takes a
    // hold with its lock.
    #[test]
    fn an_outermost_end_with_nothing_queued_releases_nothing()
    {
        let mut state = HoldState::new();
        state.begin();
        assert!(!state.end());
        state.begin();
        state.mark_queued();
        assert!(
            state.take_pending(),
            "a send inside the hold takes the mark"
        );
        assert!(!state.end(), "nothing is left to release");
    }

    // Defect caught: a full queue overwriting what it holds, or text queued
    // after a dropped message joining the line that message cut.
    #[test]
    fn a_message_that_does_not_fit_is_dropped_and_its_cut_line_ended_first()
    {
        let mut queue = empty();
        let chunk = [b'x'; CHUNK_SIZE];
        let mut fitted = 0;
        while queue.push(&text(&chunk), 0)
        {
            fitted += 1;
        }
        assert_eq!(fitted, HELD_BYTES / (QUEUE_HEADER + CHUNK_SIZE));
        let before = queued(&queue);
        assert_eq!(queue.cut, text(&chunk).label, "the open line is cut");
        // A message that fits goes after a line end.
        assert!(queue.push(&text(b"next\n"), 0));
        let after = queued(&queue);
        assert_eq!(after.len(), before.len() + 2);
        assert_eq!(after[before.len()].1, b"\n");
        assert_eq!(after[before.len() + 1].1, b"next\n");
        assert_eq!(queue.cut, 0);
    }

    // Defect caught: a message dropped from the queue on a closed line
    // marking a cut, which would end a line nobody left open.
    #[test]
    fn a_dropped_message_on_an_ended_line_cuts_nothing()
    {
        let mut queue = empty();
        let mut line = [b'y'; CHUNK_SIZE];
        line[CHUNK_SIZE - 1] = b'\n';
        while queue.push(&text(&line), 0)
        {}
        assert_eq!(queue.cut, 0);
        assert!(!queue.open);
    }

    // Defect caught: the lines of a thread that ended inside a hold lost
    // without a count, so no notice says they were dropped.
    #[test]
    fn a_queue_dropped_with_messages_counts_their_lines_as_dropped()
    {
        let mut queue = empty();
        assert!(queue.is_empty());
        assert!(queue.push(&text(b"a\nb\n"), 0));
        assert!(!queue.is_empty());
        assert!(queue.push(&text(b"c\n"), 0));
        let before = DROPPED.load(Ordering::Relaxed);
        drop(queue);
        assert!(DROPPED.load(Ordering::Relaxed) >= before + 3);
        DROPPED.fetch_sub(3, Ordering::Relaxed);
    }

    /// An empty log sender's queue, allocated zeroed as std allocates it.
    fn empty_sender() -> Box<SenderQueue>
    {
        // SAFETY: all-zero bytes are an empty queue (`MessageQueue`'s docs):
        // every field is an integer, a `bool` or a byte array.
        unsafe { Box::<SenderQueue>::new_zeroed().assume_init() }
    }

    /// The messages `queue` gives up, taken off it in order, as each one's
    /// payload and emit time.
    fn popped<const BYTES: usize>(queue: &mut MessageQueue<BYTES>) -> Vec<(Vec<u8>, u64)>
    {
        let mut out = Vec::new();
        while let Some((msg, emitted_us)) = queue.pop()
        {
            let len = payload_len(msg.label);
            out.push((msg.data_bytes()[..len].to_vec(), emitted_us));
        }
        out
    }

    // Defect caught: a queued line stamped by its send rather than its emit,
    // which misdates every line a dead receiver delays (the sender queues it
    // for seconds), or lines given back out of their order.
    #[test]
    fn a_queued_message_keeps_its_emit_time_and_its_place()
    {
        let mut queue = empty_sender();
        assert!(queue.push(&text(b"first\n"), 100));
        assert!(queue.push(&text(b"second\n"), 250));
        assert_eq!(
            popped(&mut *queue),
            vec![(b"first\n".to_vec(), 100), (b"second\n".to_vec(), 250)]
        );
        assert!(queue.is_empty());
    }

    // Defect caught: a sent message whose label carries no age, a stale age
    // from an earlier send, or an age that disturbs its level, length or
    // named bit; or an emit time after the send wrapping to a huge age.
    #[test]
    fn a_message_is_sent_with_the_time_since_its_emit_as_its_age()
    {
        use ipc::stream_labels::{AGE_MAX_US, age_of, level_of};
        let msg = text(b"line\n");
        let label = aged(&msg, 1_000, 6_120).label;
        assert_eq!(age_of(label), 5_120);
        assert_eq!(level_of(label), LEVEL_INFO);
        assert_eq!(with_age(label, 0), with_age(msg.label, 0));
        let again = aged(&IpcMessage::builder(label).build(), 6_000, 8_048).label;
        assert_eq!(age_of(again), 2_048, "a later send replaces the age");
        // A part unit is left out, so the stamp is never before the emit.
        assert_eq!(age_of(aged(&msg, 1_000, 3_047).label), 1_024);
        assert_eq!(age_of(aged(&msg, 9_000, 6_000).label), 0);
        assert_eq!(age_of(aged(&msg, 0, u64::MAX).label), AGE_MAX_US);
    }

    // Defect caught: a queued message's age taken once, before a resend
    // after WINDOW_FULL (or a drop notice, a registration) delayed its
    // receipt, so its line is stamped late and after the next line's; or an
    // age set on a registration or on a message sent as it was logged.
    #[test]
    fn a_queued_message_is_aged_again_at_each_call()
    {
        use ipc::stream_labels::age_of;
        let msg = text(
            b"line
",
        );
        let kind = msg.label & 0xFFFF;
        let mut clock = 1_000;
        let mut ages = Vec::new();
        let outcome = deliver(
            &msg,
            || None,
            |m| {
                clock += 2_048;
                ages.push(age_of(attempt(m, kind, Some(1_000), clock).label));
                Some(
                    if ages.len() == 1
                    {
                        StreamAnswer::WindowFull { retry_ms: 1 }
                    }
                    else
                    {
                        StreamAnswer::Taken
                    },
                )
            },
            |_| true,
            || (),
        );
        assert_eq!(outcome, Outcome::Answered);
        assert_eq!(ages, vec![2_048, 4_096]);
        let name = IpcMessage::builder(msg.label + 1).build();
        assert_eq!(attempt(&name, kind, Some(1_000), 9_000).label, name.label);
        assert_eq!(attempt(&msg, kind, None, 9_000).label, msg.label);
    }

    // Defect caught: the log sender dropping, uncounted, a message whose call
    // the receiver left unanswered, so the lines of an outage are lost; or
    // sending again one that was answered or dropped at the window.
    #[test]
    fn the_sender_keeps_a_message_until_a_call_is_answered()
    {
        let mut results = vec![Outcome::Answered, Outcome::Failed, Outcome::Failed];
        let mut pauses = 0;
        let outcome = send_until_taken(|| results.pop().unwrap_or(Outcome::Failed), || pauses += 1);
        assert_eq!((outcome, pauses), (Outcome::Answered, 2));
        let mut sends = 0;
        let outcome = send_until_taken(
            || {
                sends += 1;
                Outcome::Dropped
            },
            || {},
        );
        assert_eq!((outcome, sends), (Outcome::Dropped, 1));
    }

    // Defect caught: a line on a cap other than the installed one (crashd's
    // crash report's SEND) carrying the process's named flag, so logd read
    // the other sender as named by the process's registration; or a zero cap
    // or a null buffer sending at all.
    #[test]
    fn a_line_on_another_cap_claims_no_name_and_sends_nothing_without_a_cap()
    {
        // SAFETY: a zero cap and a null buffer return before any call.
        assert!(unsafe { emit_line_on(0, core::ptr::null_mut(), LEVEL_NOTICE, "x") });
        // SAFETY: a null buffer returns before any call.
        assert!(!unsafe { emit_line_on(7, core::ptr::null_mut(), LEVEL_NOTICE, "x") });
        assert_eq!(named_flag(7), 0);
        let message = line_message("x", LEVEL_NOTICE, named_flag(7));
        assert_eq!(message.label & SENDER_NAMED, 0);
    }

    // Defect caught: a caller's message (emit_line) queued and reported
    // answered, so a line the receiver never took is not sent again; or the
    // panic path's message queued behind the lines it must follow.
    #[test]
    fn only_the_librarys_messages_at_the_usual_pace_are_queued()
    {
        assert!(queues(Pace::Resend, Owner::Library));
        assert!(!queues(Pace::Resend, Owner::Caller));
        assert!(!queues(Pace::Once, Owner::Library));
    }

    // Defect caught: a thread's held lines put on the sender's queue out of
    // their order, ahead of lines queued before them, or without their emit
    // times; or a held line that does not fit lost without a count.
    #[test]
    fn held_lines_join_the_sender_queue_after_what_it_holds_with_their_times()
    {
        let mut sender = empty_sender();
        assert!(sender.push(&text(b"earlier\n"), 1));
        let mut held = empty();
        assert!(held.push(&text(b"held one\n"), 2));
        assert!(held.push(&text(b"held two\n"), 3));
        held.move_into(&mut *sender);
        assert!(held.is_empty());
        assert_eq!(
            popped(&mut *sender),
            vec![
                (b"earlier\n".to_vec(), 1),
                (b"held one\n".to_vec(), 2),
                (b"held two\n".to_vec(), 3)
            ]
        );

        // A full sender queue drops and counts what does not fit.
        let chunk = [b'z'; CHUNK_SIZE - 1];
        let mut line = chunk.to_vec();
        line.push(b'\n');
        while sender.push(&text(&line), 4)
        {}
        let mut held = empty();
        assert!(held.push(&text(b"a\nb\n"), 5));
        let before = DROPPED.load(Ordering::Relaxed);
        held.move_into(&mut *sender);
        assert!(DROPPED.load(Ordering::Relaxed) >= before + 2);
        DROPPED.fetch_sub(2, Ordering::Relaxed);
    }

    // Defect caught: a sender queue that a dead receiver filled and the sender
    // then partly sent refusing new lines, because the room the sent ones left
    // at its front is never reused; or that room reused out of order.
    #[test]
    fn the_sender_queue_holds_its_bound_and_reuses_what_it_has_sent()
    {
        let mut queue = empty_sender();
        let mut line = vec![b'q'; CHUNK_SIZE - 1];
        line.push(b'\n');
        let mut fitted = 0u64;
        while queue.push(&text(&line), fitted)
        {
            fitted += 1;
        }
        let per = u64::try_from(QUEUE_HEADER + CHUNK_SIZE).unwrap();
        assert_eq!(fitted, u64::try_from(SENDER_BYTES).unwrap() / per);
        let (_, first) = queue.pop().unwrap();
        assert_eq!(first, 0);
        assert!(
            queue.push(&text(b"after\n"), 99),
            "the sent message's room is reused"
        );
        let rest = popped(&mut *queue);
        assert_eq!(rest.len(), usize::try_from(fitted).unwrap());
        assert_eq!(rest[0].1, 1);
        assert_eq!(rest.last().unwrap(), &(b"after\n".to_vec(), 99));
    }

    // Defect caught: a queue that says it takes a caller's lines and then drops
    // one of them, because the count leaves out a header, the line end a cut
    // line owes, or a message still queued; or one that refuses them for good,
    // because the room of the messages already sent is not counted.
    #[test]
    fn a_queue_takes_exactly_the_messages_it_has_room_for()
    {
        let full = text(&[b'f'; CHUNK_SIZE]);
        let whole = SENDER_BYTES / (QUEUE_HEADER + CHUNK_SIZE);
        let mut queue = empty_sender();
        assert!(queue.takes(whole));
        assert!(!queue.takes(whole + 1));

        for queued in 0..whole
        {
            let left = whole - queued;
            assert!(
                queue.takes(left) && !queue.takes(left + 1),
                "{queued} queued"
            );
            assert!(queue.push(&full, 1));
        }
        assert!(queue.takes(0) && !queue.takes(1));

        // The last line is open, so the refused message cuts it, and the next
        // one goes after a line end.
        assert!(!queue.push(&full, 2));
        assert_ne!(queue.cut, 0);
        let mut sent = 0;
        while !queue.takes(1)
        {
            assert!(queue.pop().is_some());
            sent += 1;
        }
        assert!(sent <= 2, "{sent} sent before one more fits");
        assert!(queue.push(&full, 3), "the room it reported is there");
    }

    // Defect caught: the line end of a line a dropped message cut, once the
    // queue is emptied, stamped with no time or another message's.
    #[test]
    fn a_cut_line_is_ended_at_the_time_of_the_message_that_cut_it()
    {
        let mut queue = empty();
        let chunk = [b'x'; CHUNK_SIZE];
        while queue.push(&text(&chunk), 5)
        {}
        assert_eq!(queue.cut_us, 5);
        assert!(!queue.push(&text(&chunk), 9));
        let got = popped(&mut *queue);
        assert_eq!(got.last().unwrap(), &(b"\n".to_vec(), 5));
        assert!(queue.is_empty());
    }
}
