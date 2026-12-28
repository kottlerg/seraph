// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/log_query.rs

//! The wire format of logd's query labels,
//! [`QUERY_SLOTS`](crate::log_labels::QUERY_SLOTS),
//! [`QUERY_HISTORY`](crate::log_labels::QUERY_HISTORY),
//! [`QUERY_ORIGIN`](crate::log_labels::QUERY_ORIGIN),
//! [`QUERY_SLOT_IDENTITY`](crate::log_labels::QUERY_SLOT_IDENTITY),
//! [`LOG_SUBSCRIBE`](crate::log_labels::LOG_SUBSCRIBE) and
//! [`CRASH_ORIGIN`](crate::log_labels::CRASH_ORIGIN)
//! (`services/logd/docs/ipc-interface.md` § Queries, § Subscriptions,
//! § `CRASH_ORIGIN`).
//!
//! The count of a request's words is held by its row of the request gate
//! (`crate::log_labels::TABLE`). A reply's label carries its status,
//! its entry count, and whether more entries follow ([`reply_label`]), or is
//! the gate's one refusal ([`QUERY_NOT_ADMITTED`]); its data
//! words carry the entries: fixed [`SLOT_ENTRY_WORDS`]-word slot entries
//! ([`SlotPage`], [`slot_entry`]), or word-aligned history entries of a
//! [`HISTORY_HEADER_WORDS`]-word header and their bytes ([`HistoryPage`],
//! [`HistoryEntries`]). The server builds a page and the client reads it with
//! the same definitions.

// Under `rustc-dep-of-std` the crate root is `no_core`, and a submodule needs
// its own prelude import (see `recv_guard.rs`).
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use syscall_abi::MSG_DATA_WORDS_MAX;

use crate::IpcMessage;
use crate::gate::REQUEST_REFUSED;
use crate::log_labels::{
    CRASH_ORIGIN, Class, LOG_SUBSCRIBE, OwnerId, PROFILE_NAME_MAX, ProfileName, QUERY_HISTORY,
    QUERY_ORIGIN, QUERY_SLOT_IDENTITY, QUERY_SLOTS, SessionId,
};
use crate::log_record::RECORD_MAX_BYTES;
use crate::procmgr_labels::{
    CREATE_APP_ENTRY_MAX, CREATE_APP_IDENTIFIER_MAX, IDENTITY_FLAGS, IDENTITY_RECORDED,
    ROOT_SCOPE_WORDS, RootScope,
};
use crate::reply::{self, Fault};

/// Reply status: the page follows.
pub const QUERY_OK: u64 = 0;
/// Reply status: the request arrived on the endpoint of a session logd no
/// longer serves or, for a read, holds no read scope for. A request whose
/// badge does not authorise its label is refused by the request gate instead
/// ([`QUERY_NOT_ADMITTED`]).
pub const QUERY_DENIED: u64 = 1;
/// Reply status: a request word holds a value the label does not define, or a
/// [`LOG_SUBSCRIBE`] arrived without its signal.
pub const QUERY_INVALID: u64 = 3;
/// Reply status, whose meaning its request decides. An ascending
/// [`QUERY_HISTORY`] walk names an instance epoch that is not the answering
/// logd's: the logd instance the caller followed is gone, and with it the
/// `seq` numbering of its cursor. A [`QUERY_ORIGIN`] names a session
/// reference logd keeps no origin of, or a [`QUERY_SLOT_IDENTITY`] a serial no
/// live or retired slot holds, or either one that a session reader's scope
/// hides: the instance still answers, and the caller's cursor stands.
/// init-logd, which serves no query, refuses every authorised one so before
/// the handover (`services/logd/docs/handover-protocol.md` § Answers before
/// the release).
pub const QUERY_STALE: u64 = 4;
/// Reply status: the [`LOG_SUBSCRIBE`] pool the request's badge draws from is
/// full.
pub const QUERY_FULL: u64 = 5;
/// Reply status: a [`SINK_SET`](crate::log_labels::SINK_SET) names no device
/// sink of logd's.
pub const QUERY_NO_SINK: u64 = 6;
/// The status [`reply_status`] reads from a refusal of the request gate,
/// whose label, one for every protocol, is
/// [`REQUEST_REFUSED`]: the request's label, badge or counts are none its
/// table admits, and `data[0]` says which (`crate::gate::refusal_of`).
pub const QUERY_NOT_ADMITTED: u64 = reply_status(REQUEST_REFUSED);

/// Slot state: the slot is in logd's badge table.
pub const SLOT_LIVE: u8 = 0;
/// Slot state: a death procmgr posted evicted the slot; the entry carries the
/// death's exit reason.
pub const SLOT_EVICTED_DEATH: u8 = 1;
/// Slot state: a death-queue resync evicted the slot.
pub const SLOT_EVICTED_RESYNC: u8 = 2;
/// Slot state: a slot of the previous boot, which logd made for the entries
/// it installed from its persistent store; its badge is that boot's, so
/// several such slots can share one, and a [`QUERY_SLOTS`] resume at one
/// names it by its slot serial.
pub const SLOT_PREVIOUS: u8 = 3;

/// Longest display name a slot entry carries, in bytes: logd's
/// `MAX_NAME_LEN`, which `logd-codec` asserts equal.
pub const SLOT_NAME_MAX: usize = 48;

/// Data words one slot entry takes: the badge, the state and name length, the
/// exit reason, the name, the slot serial and the name generation.
pub const SLOT_ENTRY_WORDS: usize = 5 + SLOT_NAME_MAX / 8;

/// Slot entries one [`QUERY_SLOTS`] reply carries at most.
pub const SLOTS_PAGE: usize = MSG_DATA_WORDS_MAX / SLOT_ENTRY_WORDS;

/// History entry kind: a text line.
pub const ENTRY_TEXT: u8 = 0;
/// History entry kind: a log record, whose bytes are its `STREAM_RECORD`
/// payload ([`crate::log_record`]).
pub const ENTRY_RECORD: u8 = 1;

/// History entry origin: retained by the answering logd instance.
pub const ORIGIN_LIVE: u8 = 0;
/// History entry origin: installed from init-logd's handover, which wrote it
/// to the console itself.
pub const ORIGIN_RELAYED: u8 = 1;
/// History entry origin: installed from the previous boot's persistent store;
/// its `us` is that boot's clock.
pub const ORIGIN_PREVIOUS: u8 = 2;

/// Header words of one history entry: `seq`, `us`, the slot serial, and the
/// level, kind, origin, byte length and name generation.
pub const HISTORY_HEADER_WORDS: usize = 4;

/// Longest entry bytes one reply holds: the data words a header leaves.
pub const HISTORY_BYTES_MAX: usize = (MSG_DATA_WORDS_MAX - HISTORY_HEADER_WORDS) * 8;

// Every retained entry fits one reply, so a walk always advances.
const _: () = assert!(HISTORY_BYTES_MAX >= RECORD_MAX_BYTES);
// The name length fits its byte of the state word.
const _: () = assert!(SLOT_NAME_MAX <= 0xFF && SLOT_NAME_MAX % 8 == 0);

/// Bit 0 of a [`QUERY_HISTORY`] request's `data[0]`: one badge's entries only.
const HISTORY_ONE_BADGE: u64 = 1;
/// Bit 1 of a [`QUERY_HISTORY`] request's `data[0]`: resume before a `seq`.
const HISTORY_RESUME: u64 = 2;
/// Bit 2 of a [`QUERY_HISTORY`] request's `data[0]`: walk ascending from a
/// `seq`, that entry included.
const HISTORY_ASCENDING: u64 = 4;
/// Bit 3 of a [`QUERY_HISTORY`] request's `data[0]`: only entries at or more
/// severe than a level.
const HISTORY_LEAST: u64 = 8;
/// The most verbose level a filter names, `ipc::stream_labels::LEVEL_DEBUG`.
const LEVEL_MAX: u8 = crate::stream_labels::LEVEL_DEBUG as u8;

/// Bit of a reply label saying more entries follow the page.
const REPLY_MORE: u64 = 1 << 32;

/// A reply label: `status` in bits 0-15, `count` in bits 16-31, `more` in
/// bit 32.
#[must_use]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "`more` is the reply label's more-entries bit (bit 32)"
)]
pub const fn reply_label(status: u64, count: usize, more: bool) -> u64
{
    (status & 0xFFFF) | (((count as u64) & 0xFFFF) << 16) | if more { REPLY_MORE } else { 0 }
}

/// The status a reply label carries.
#[must_use]
pub const fn reply_status(label: u64) -> u64
{
    label & 0xFFFF
}

/// The entry count a reply label carries.
#[must_use]
pub const fn reply_count(label: u64) -> usize
{
    ((label >> 16) & 0xFFFF) as usize
}

/// Whether a reply label says more entries follow its page.
#[must_use]
pub const fn reply_more(label: u64) -> bool
{
    label & REPLY_MORE != 0
}

/// A refusal: `status` and no entries.
#[must_use]
pub const fn refusal(status: u64) -> IpcMessage
{
    IpcMessage::new(reply_label(status, 0, false))
}

/// Where a [`QUERY_SLOTS`] walk resumes: after the entry of this badge and
/// state (entries ascend by badge, then state), or, for [`SLOT_PREVIOUS`],
/// after the previous slot whose slot serial `badge` holds (the previous
/// slots follow every other, by ascending serial).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotCursor
{
    pub badge: u64,
    pub state: u8,
}

/// A [`QUERY_SLOTS`] request: from the start, or after `after`.
#[must_use]
pub fn slots_request(after: Option<SlotCursor>) -> IpcMessage
{
    let (resume, badge, state) = match after
    {
        Some(c) => (1, c.badge, u64::from(c.state)),
        None => (0, 0, 0),
    };
    IpcMessage::builder(QUERY_SLOTS)
        .words(0, &[resume, badge, state])
        .build()
}

/// Read a [`QUERY_SLOTS`] request: its resume point, or the refusal status.
///
/// # Errors
/// [`QUERY_INVALID`] for a `data[0]` other than 0 or 1 or a resume state no
/// slot has.
pub fn decode_slots_request(msg: &IpcMessage) -> Result<Option<SlotCursor>, u64>
{
    match msg.word(0)
    {
        0 => Ok(None),
        1 => match u8::try_from(msg.word(2))
        {
            Ok(state @ SLOT_LIVE..=SLOT_PREVIOUS) => Ok(Some(SlotCursor {
                badge: msg.word(1),
                state,
            })),
            _ => Err(QUERY_INVALID),
        },
        _ => Err(QUERY_INVALID),
    }
}

/// The order and start of a [`QUERY_HISTORY`] walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Walk
{
    /// Newest first: from the newest entry, or only entries older than
    /// `before`, the last one a page carried.
    Down
    {
        before: Option<u64>
    },
    /// Oldest first, from the entry `from`, that entry included (0: from the
    /// oldest), so a reader asks for the `seq` after the last one it read.
    /// `epoch` is the instance epoch the caller follows
    /// ([`Subscribed::epoch`]); logd answers [`QUERY_STALE`] when it is not
    /// its own, and 0 asks no check.
    Up
    {
        from: u64, epoch: u64
    },
}

impl Default for Walk
{
    fn default() -> Self
    {
        Self::Down { before: None }
    }
}

/// A [`QUERY_HISTORY`] request: every sender's entries or one badge's, at
/// every level or at a level and the more severe, newest first or oldest
/// first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HistoryRequest
{
    /// One badge's entries only, its live slot's and its retired slot's.
    pub badge: Option<u64>,
    /// The order and the start of the walk.
    pub walk: Walk,
    /// Only entries at this level or more severe: an
    /// `ipc::stream_labels::LEVEL_*` code, 0 to 7.
    pub least: Option<u8>,
}

impl HistoryRequest
{
    /// The request message.
    #[must_use]
    pub fn message(&self) -> IpcMessage
    {
        let mut flags = 0;
        if self.badge.is_some()
        {
            flags |= HISTORY_ONE_BADGE;
        }
        let (seq, epoch) = match self.walk
        {
            Walk::Down { before } =>
            {
                if before.is_some()
                {
                    flags |= HISTORY_RESUME;
                }
                (before.unwrap_or(0), 0)
            }
            Walk::Up { from, epoch } =>
            {
                flags |= HISTORY_ASCENDING;
                (from, epoch)
            }
        };
        if self.least.is_some()
        {
            flags |= HISTORY_LEAST;
        }
        IpcMessage::builder(QUERY_HISTORY)
            .words(
                0,
                &[
                    flags,
                    self.badge.unwrap_or(0),
                    seq,
                    self.least.map_or(0, u64::from),
                    epoch,
                ],
            )
            .build()
    }

    /// Read a request message.
    ///
    /// # Errors
    /// [`QUERY_INVALID`] for a `data[0]` with a bit the label does not define
    /// or with both the resume and the ascending bit, or a level past 7.
    pub fn decode(msg: &IpcMessage) -> Result<Self, u64>
    {
        let flags = msg.word(0);
        if flags & !(HISTORY_ONE_BADGE | HISTORY_RESUME | HISTORY_ASCENDING | HISTORY_LEAST) != 0
            || flags & (HISTORY_RESUME | HISTORY_ASCENDING) == HISTORY_RESUME | HISTORY_ASCENDING
        {
            return Err(QUERY_INVALID);
        }
        let least = if flags & HISTORY_LEAST == 0
        {
            None
        }
        else
        {
            match u8::try_from(msg.word(3))
            {
                Ok(level) if level <= LEVEL_MAX => Some(level),
                _ => return Err(QUERY_INVALID),
            }
        };
        let walk = if flags & HISTORY_ASCENDING == 0
        {
            Walk::Down {
                before: (flags & HISTORY_RESUME != 0).then(|| msg.word(2)),
            }
        }
        else
        {
            Walk::Up {
                from: msg.word(2),
                epoch: msg.word(4),
            }
        };
        Ok(Self {
            badge: (flags & HISTORY_ONE_BADGE != 0).then(|| msg.word(1)),
            walk,
            least,
        })
    }
}

/// One slot entry of a [`QUERY_SLOTS`] reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotEntry
{
    pub badge: u64,
    /// [`SLOT_LIVE`], [`SLOT_EVICTED_DEATH`], [`SLOT_EVICTED_RESYNC`], or
    /// [`SLOT_PREVIOUS`].
    pub state: u8,
    /// The exit reason of the death that evicted the slot; 0 for any other
    /// state.
    pub exit_reason: u64,
    /// The slot serial, which the slot's history entries carry: from 1, never
    /// reused within a logd instance.
    pub serial: u64,
    /// The slot's name generation: how many names it registered.
    pub generation: u32,
    /// The instance number of the slot's name: 1 for the first instance of
    /// the name logd numbered, `n` for the n-th, which logd's console shows
    /// as `name#n`; 0 for a slot that registered none.
    pub instance: u32,
    /// The session reference of the slot's origin, which [`QUERY_ORIGIN`]
    /// reads: from 1, one per session logd opened, never reused within a logd
    /// instance; 0 for a slot of the system's origin, a sender on the master
    /// log endpoint (`services/logd/docs/sinks.md` § Session origin).
    pub session: u32,
    /// Whether the slot is a service of its session, its badge of the
    /// session-service kind (`crate::log_labels::SESSION_SERVICE`); `false`
    /// for a slot of the system's origin.
    pub service: bool,
    /// Whether the slot has no origin: a [`SLOT_PREVIOUS`] slot whose
    /// records the persistent store kept with no origin, its
    /// `session` 0 all the same (`services/logd/docs/sinks.md`
    /// § Persistent store).
    pub unowned: bool,
    /// Whether the slot is a crash report's: its badge of the crash-report
    /// kind (`crate::log_labels::CRASH_REPORT`), which only procmgr mints,
    /// for a holder of its debug authority, so its lines are none of the
    /// process's own (`services/logd/docs/sinks.md` § Crash reports).
    pub crash_report: bool,
    name: [u8; SLOT_NAME_MAX],
    name_len: usize,
}

impl SlotEntry
{
    /// The slot's display name; empty for a slot that registered none.
    #[must_use]
    pub fn name(&self) -> &[u8]
    {
        // `slot_entry` keeps `name_len <= SLOT_NAME_MAX`, so `get` always finds
        // the range.
        self.name.get(..self.name_len).unwrap_or_default()
    }

    /// The resume point after this entry: its badge and state, or, for a
    /// [`SLOT_PREVIOUS`] slot, its serial in place of the badge.
    #[must_use]
    pub const fn cursor(&self) -> SlotCursor
    {
        SlotCursor {
            badge: if self.state == SLOT_PREVIOUS
            {
                self.serial
            }
            else
            {
                self.badge
            },
            state: self.state,
        }
    }
}

/// One slot as [`SlotPage::push`] writes it.
#[derive(Clone, Copy, Debug)]
pub struct SlotFields<'a>
{
    pub badge: u64,
    /// [`SLOT_LIVE`], [`SLOT_EVICTED_DEATH`], [`SLOT_EVICTED_RESYNC`], or
    /// [`SLOT_PREVIOUS`].
    pub state: u8,
    pub exit_reason: u64,
    pub serial: u64,
    pub generation: u32,
    pub instance: u32,
    /// The session reference of the slot's origin; 0 for the system's.
    pub session: u32,
    /// Whether the slot is a service of its session.
    pub service: bool,
    /// Whether the slot has no origin ([`SlotEntry::unowned`]).
    pub unowned: bool,
    /// Whether the slot is a crash report's ([`SlotEntry::crash_report`]).
    pub crash_report: bool,
    /// Truncated to [`SLOT_NAME_MAX`] bytes.
    pub name: &'a [u8],
}

/// A [`QUERY_SLOTS`] reply under construction.
pub struct SlotPage
{
    words: [u64; MSG_DATA_WORDS_MAX],
    count: usize,
}

impl Default for SlotPage
{
    fn default() -> Self
    {
        Self {
            words: [0; MSG_DATA_WORDS_MAX],
            count: 0,
        }
    }
}

impl SlotPage
{
    /// Whether the page holds [`SLOTS_PAGE`] entries.
    #[must_use]
    pub const fn is_full(&self) -> bool
    {
        self.count == SLOTS_PAGE
    }

    /// Append one entry; a name past [`SLOT_NAME_MAX`] bytes is truncated.
    /// Returns `false`, writing nothing, when the page is full.
    pub fn push(&mut self, slot: &SlotFields<'_>) -> bool
    {
        if self.is_full()
        {
            return false;
        }
        let name = slot.name.get(..SLOT_NAME_MAX).unwrap_or(slot.name);
        // A page short of `SLOTS_PAGE` entries has room for one more.
        let Some(
            [
                badge_word,
                state_word,
                reason_word,
                name_words @ ..,
                serial_word,
                generation_word,
            ],
        ) = self
            .count
            .checked_mul(SLOT_ENTRY_WORDS)
            .and_then(|base| self.words.get_mut(base..)?.get_mut(..SLOT_ENTRY_WORDS))
        else
        {
            return false;
        };
        *badge_word = slot.badge;
        *state_word = u64::from(slot.state)
            | ((name.len() as u64) << 8)
            | (u64::from(slot.service) << 16)
            | (u64::from(slot.unowned) << 17)
            | (u64::from(slot.crash_report) << 18)
            | (u64::from(slot.instance) << 32);
        *reason_word = slot.exit_reason;
        pack_bytes(name_words, name);
        *serial_word = slot.serial;
        *generation_word = u64::from(slot.generation) | (u64::from(slot.session) << 32);
        // The count is below `SLOTS_PAGE`, so this cannot saturate.
        self.count = self.count.saturating_add(1);
        true
    }

    /// The reply: [`QUERY_OK`], the entries, and `more`.
    #[must_use]
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "`more` is the reply label's more-entries bit (bit 32)"
    )]
    pub fn reply(&self, more: bool) -> IpcMessage
    {
        // `count <= SLOTS_PAGE`, so the entries' words fit `words`.
        let used = self.count.saturating_mul(SLOT_ENTRY_WORDS);
        IpcMessage::builder(reply_label(QUERY_OK, self.count, more))
            .words(0, self.words.get(..used).unwrap_or_default())
            .build()
    }
}

/// Entry `index` of a [`QUERY_SLOTS`] reply. `None` when `index` is past the
/// label's count or the reply's words, or the entry's name length is past
/// [`SLOT_NAME_MAX`].
#[must_use]
pub fn slot_entry(reply: &IpcMessage, index: usize) -> Option<SlotEntry>
{
    if index >= reply_count(reply.label)
    {
        return None;
    }
    let [
        badge,
        state_word,
        exit_reason,
        name_words @ ..,
        serial,
        generation,
    ] = reply
        .words()
        .get(index.checked_mul(SLOT_ENTRY_WORDS)?..)?
        .get(..SLOT_ENTRY_WORDS)?
    else
    {
        return None;
    };
    let name_len = usize::try_from((state_word >> 8) & 0xFF)
        .ok()
        .filter(|&l| l <= SLOT_NAME_MAX)?;
    let mut name = [0u8; SLOT_NAME_MAX];
    for (chunk, word) in name.chunks_mut(8).zip(name_words)
    {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    Some(SlotEntry {
        badge: *badge,
        state: (state_word & 0xFF) as u8,
        exit_reason: *exit_reason,
        serial: *serial,
        generation: (*generation & 0xFFFF_FFFF) as u32,
        instance: (state_word >> 32) as u32,
        session: (*generation >> 32) as u32,
        service: state_word & (1 << 16) != 0,
        unowned: state_word & (1 << 17) != 0,
        crash_report: state_word & (1 << 18) != 0,
        name,
        name_len,
    })
}

/// The data words of a [`QUERY_ORIGIN`] reply's origin: four, then the
/// profile name's.
pub const ORIGIN_WORDS: usize = 4 + PROFILE_NAME_MAX / 8;
const _: () = assert!(ORIGIN_WORDS <= MSG_DATA_WORDS_MAX && PROFILE_NAME_MAX % 8 == 0);

/// A [`QUERY_ORIGIN`] request for the origin of session reference
/// `session` (`SlotEntry::session`).
#[must_use]
pub fn origin_request(session: u32) -> IpcMessage
{
    IpcMessage::builder(QUERY_ORIGIN)
        .word(0, u64::from(session))
        .build()
}

/// Read a [`QUERY_ORIGIN`] request: the session reference it names.
///
/// # Errors
/// [`QUERY_INVALID`] for a reference of 0, the system's origin, or one past
/// `u32::MAX`.
pub fn decode_origin_request(msg: &IpcMessage) -> Result<u32, u64>
{
    u32::try_from(msg.word(0))
        .ok()
        .filter(|&session| session != 0)
        .ok_or(QUERY_INVALID)
}

/// A session origin, as a [`QUERY_ORIGIN`] reply carries it: a session of
/// this logd instance's boot, or a previous boot's origin, which the
/// persistent store keeps by class and owner alone
/// (`services/logd/docs/sinks.md` § Persistent store).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OriginEntry
{
    /// The session's origin class.
    pub class: Class,
    /// Whether the session ended (`crate::log_labels::END_SESSION`, or its
    /// minter's `RESET_SESSIONS`); always set for a previous boot's origin.
    pub ended: bool,
    /// The session's owner.
    pub owner: OwnerId,
    /// The session's id and profile name; `None` for a previous boot's
    /// origin.
    pub session: Option<OriginSession>,
}

/// What an [`OriginEntry`] of this boot's session carries beside its class
/// and owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OriginSession
{
    /// logd's id of the session, as its `OPEN_SESSION` replied it.
    pub id: SessionId,
    /// The session's profile name.
    pub profile: ProfileName,
}

impl OriginEntry
{
    /// The session's profile name; empty for a previous boot's origin.
    #[must_use]
    pub fn profile(&self) -> &[u8]
    {
        self.session.as_ref().map_or(&[], |s| s.profile.as_bytes())
    }
}

/// Bit 17 of a [`QUERY_ORIGIN`] reply's `data[0]`: a previous boot's origin.
const ORIGIN_PREVIOUS_BOOT: u64 = 1 << 17;

/// The [`QUERY_ORIGIN`] reply of `origin`: [`QUERY_OK`] with one entry,
/// `data[0]` the class in bits 0 to 7, the profile name's length in bits 8
/// to 15, the ended flag in bit 16 and the previous-boot flag in bit 17,
/// `data[1]` and `data[2]` the owner's id, `data[3]` the session's id, and
/// the profile name from `data[4]` on. A previous boot's origin has the
/// ended flag, an id word of 0 and no profile name. A reference that names no
/// origin logd keeps is refused [`QUERY_STALE`] ([`refusal`]).
#[must_use]
pub fn origin_reply(origin: &OriginEntry) -> IpcMessage
{
    let profile = origin.profile();
    let [low, high] = origin.owner.words();
    let (id, previous) = match origin.session
    {
        Some(session) => (session.id.word(), 0),
        None => (0, ORIGIN_PREVIOUS_BOOT | (1 << 16)),
    };
    IpcMessage::builder(reply_label(QUERY_OK, 1, false))
        .word(
            0,
            origin.class.code()
                | ((profile.len() as u64) << 8)
                | (u64::from(origin.ended) << 16)
                | previous,
        )
        .words(1, &[low, high, id])
        .bytes(4, profile)
        .build()
}

/// The origin a [`QUERY_ORIGIN`] reply carries. `None` for a refusal, a
/// reply of another count or of other words than the four and those its
/// profile name fills, an unknown class, a bit set past the previous-boot
/// flag, a session id [`SessionId::from_word`] refuses, a profile name outside
/// the name form, or a previous boot's origin without the ended flag or with
/// an id word or a profile name.
#[must_use]
pub fn origin_entry(reply: &IpcMessage) -> Option<OriginEntry>
{
    if reply_status(reply.label) != QUERY_OK || reply_count(reply.label) != 1
    {
        return None;
    }
    let (&[head, low, high, id], name) = reply.words().split_first_chunk()?;
    let len = usize::try_from((head >> 8) & 0xFF).ok()?;
    if head >> 18 != 0 || name.len() != len.div_ceil(8)
    {
        return None;
    }
    let ended = head & (1 << 16) != 0;
    let session = if head & ORIGIN_PREVIOUS_BOOT == 0
    {
        Some(OriginSession {
            id: SessionId::from_word(id)?,
            profile: ProfileName::from_words(name, len)?,
        })
    }
    else if ended && len == 0 && id == 0
    {
        None
    }
    else
    {
        return None;
    };
    Some(OriginEntry {
        class: Class::from_code(head & 0xFF)?,
        ended,
        owner: OwnerId::from_words(low, high),
        session,
    })
}

/// The origin a crash report's lines land under, as a [`CRASH_ORIGIN`]
/// reply carries it: the system's, or a session's class and owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrashOrigin
{
    /// The system's origin: the crash report's badge is on the master log
    /// endpoint.
    System,
    /// A session's origin: the crash report's badge is on the session's log
    /// endpoint.
    Session
    {
        /// The session's origin class.
        class: Class,
        /// The session's owner.
        owner: OwnerId,
    },
}

/// A [`CRASH_ORIGIN`] request: the label alone.
#[must_use]
pub const fn crash_origin_request() -> IpcMessage
{
    IpcMessage::new(CRASH_ORIGIN)
}

/// The [`CRASH_ORIGIN`] reply of `origin`: [`QUERY_OK`] with one entry,
/// `data[0]` 0 for the system's origin and 1 more than the class's code
/// (`Class::code`) for a session's, and `data[1]` and `data[2]` the
/// session's owner's id, both 0 for the system's origin.
#[must_use]
pub fn crash_origin_reply(origin: &CrashOrigin) -> IpcMessage
{
    let (head, [low, high]) = match origin
    {
        CrashOrigin::System => (0, [0, 0]),
        CrashOrigin::Session { class, owner } => (class.code().saturating_add(1), owner.words()),
    };
    IpcMessage::builder(reply_label(QUERY_OK, 1, false))
        .words(0, &[head, low, high])
        .build()
}

/// The origin a [`CRASH_ORIGIN`] reply carries. `None` for a refusal, a
/// reply of another count or of other than three words, one that carries a
/// capability, which the caller deletes as it does any reply's it does not
/// keep, a `data[0]` past a session class's, or the system's origin with an
/// owner word set.
#[must_use]
pub fn crash_origin(reply: &IpcMessage) -> Option<CrashOrigin>
{
    if reply_status(reply.label) != QUERY_OK
        || reply_count(reply.label) != 1
        || !reply.caps().is_empty()
    {
        return None;
    }
    let &[head, low, high] = reply.words()
    else
    {
        return None;
    };
    match head
    {
        0 => (low == 0 && high == 0).then_some(CrashOrigin::System),
        _ => Some(CrashOrigin::Session {
            class: Class::from_code(head.checked_sub(1)?)?,
            owner: OwnerId::from_words(low, high),
        }),
    }
}

/// [`QUERY_SLOT_IDENTITY`] answer state: logd is asking procmgr.
pub const SLOT_IDENTITY_PENDING: u64 = 0;
/// [`QUERY_SLOT_IDENTITY`] answer state: no identity is known. procmgr no
/// longer knew the process that held the badge when the slot was made (the
/// process ended and left procmgr's ring of recent identities before logd
/// asked), the slot came from another logd instance, logd's queue of asks was
/// full when the slot was made and a later ask is not yet answered, or the ask
/// failed.
pub const SLOT_IDENTITY_UNKNOWN: u64 = 1;
/// [`QUERY_SLOT_IDENTITY`] answer state: the sender was not created from an
/// app, or is not a process (the kernel, logd's own lines).
pub const SLOT_IDENTITY_NONE: u64 = 2;
/// [`QUERY_SLOT_IDENTITY`] answer state: the identity procmgr recorded
/// follows.
pub const SLOT_IDENTITY_RECORDED: u64 = 3;

/// The data word of a recorded [`QUERY_SLOT_IDENTITY`] answer that starts
/// the identifier's name block: past the state word and the root's scope.
pub const SLOT_IDENTITY_NAMES_WORD: usize = 1 + ROOT_SCOPE_WORDS;

/// The most data words a [`QUERY_SLOT_IDENTITY`] reply carries: the state
/// word, the root's scope, and the identifier's and the entry's name blocks
/// at their longest.
pub const SLOT_IDENTITY_MAX_WORDS: usize = SLOT_IDENTITY_NAMES_WORD
    + 1
    + CREATE_APP_IDENTIFIER_MAX.div_ceil(8)
    + 1
    + CREATE_APP_ENTRY_MAX.div_ceil(8);
const _: () = assert!(SLOT_IDENTITY_MAX_WORDS <= MSG_DATA_WORDS_MAX);

/// A [`QUERY_SLOT_IDENTITY`] request for the slot of serial `serial`
/// (`SlotEntry::serial`).
#[must_use]
pub fn slot_identity_request(serial: u64) -> IpcMessage
{
    IpcMessage::builder(QUERY_SLOT_IDENTITY)
        .word(0, serial)
        .build()
}

/// Read a [`QUERY_SLOT_IDENTITY`] request: the slot serial it names.
///
/// # Errors
/// [`QUERY_INVALID`] for a serial of 0, which no slot has.
pub fn decode_slot_identity_request(msg: &IpcMessage) -> Result<u64, u64>
{
    Some(msg.word(0))
        .filter(|&serial| serial != 0)
        .ok_or(QUERY_INVALID)
}

/// A slot's app identity, as a [`QUERY_SLOT_IDENTITY`] reply carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotIdentity<'a>
{
    /// [`SLOT_IDENTITY_PENDING`].
    Pending,
    /// [`SLOT_IDENTITY_UNKNOWN`].
    Unknown,
    /// [`SLOT_IDENTITY_NONE`].
    NoApp,
    /// [`SLOT_IDENTITY_RECORDED`]: what procmgr's `QUERY_SENDER_IDENTITY`
    /// answered of the app the sender was created from.
    Recorded
    {
        /// procmgr's identity flags (`procmgr_labels::IDENTITY_FLAGS`),
        /// `IDENTITY_RECORDED` among them.
        flags: u64,
        /// The scope the sender's tree gave the app's root, and its label.
        root: RootScope<'a>,
        /// The app's identifier.
        identifier: &'a [u8],
        /// The entry's name.
        entry: &'a [u8],
    },
}

impl<'a> SlotIdentity<'a>
{
    /// The [`QUERY_SLOT_IDENTITY`] reply of the identity: [`QUERY_OK`] with
    /// one entry, its data words those [`Self::encode`] writes. `None` when
    /// [`Self::encode`] writes none.
    #[must_use]
    pub fn reply(&self) -> Option<IpcMessage>
    {
        let mut words = [0u64; SLOT_IDENTITY_MAX_WORDS];
        let count = self.encode(&mut words)?;
        Some(
            IpcMessage::builder(reply_label(QUERY_OK, 1, false))
                .words(0, words.get(..count)?)
                .build(),
        )
    }

    /// Write the identity's data words to `out` and return how many there
    /// are: `data[0]` the state in bits 0 to 7 and, for a recorded identity,
    /// the flags in bits 8 to 15, then the root's scope
    /// ([`RootScope::encode`]) from `data[1]` and the identifier's and the
    /// entry's name blocks (`crate::with_name_block`) from
    /// [`SLOT_IDENTITY_NAMES_WORD`]. `None` for a recorded identity whose
    /// flags lack `IDENTITY_RECORDED` or hold a bit outside
    /// `IDENTITY_FLAGS`, whose root is no valid scope, or whose names are
    /// empty or past their longest.
    #[must_use]
    pub fn encode(&self, out: &mut [u64; SLOT_IDENTITY_MAX_WORDS]) -> Option<usize>
    {
        let (head, root, identifier, entry) = match *self
        {
            Self::Pending => (SLOT_IDENTITY_PENDING, None, &[][..], &[][..]),
            Self::Unknown => (SLOT_IDENTITY_UNKNOWN, None, &[][..], &[][..]),
            Self::NoApp => (SLOT_IDENTITY_NONE, None, &[][..], &[][..]),
            Self::Recorded {
                flags,
                root,
                identifier,
                entry,
            } =>
            {
                if flags & IDENTITY_RECORDED == 0 || flags & !IDENTITY_FLAGS != 0
                {
                    return None;
                }
                (
                    SLOT_IDENTITY_RECORDED | (flags << 8),
                    Some(root),
                    identifier,
                    entry,
                )
            }
        };
        *out.first_mut()? = head;
        let Some(root) = root
        else
        {
            return Some(1);
        };
        root.encode(out, 1)?;
        let entry_at = crate::procmgr_labels::put_name_block(
            out,
            SLOT_IDENTITY_NAMES_WORD,
            identifier,
            CREATE_APP_IDENTIFIER_MAX,
        )?;
        crate::procmgr_labels::put_name_block(out, entry_at, entry, CREATE_APP_ENTRY_MAX)
    }

    /// The identity a [`QUERY_SLOT_IDENTITY`] reply carries. `None` for a
    /// refusal, a reply of another count or of other words than its state
    /// carries, an unknown state, a state word with bits set past the flags
    /// or flags on a state other than recorded, flags that lack
    /// `IDENTITY_RECORDED` or hold a bit outside `IDENTITY_FLAGS`, a root
    /// scope that does not decode ([`RootScope::decode`]), or name blocks
    /// that do not (`crate::name_block`).
    #[must_use]
    pub fn decode(reply: &'a IpcMessage) -> Option<Self>
    {
        if reply_status(reply.label) != QUERY_OK || reply_count(reply.label) != 1
        {
            return None;
        }
        let (&head, rest) = reply.words().split_first()?;
        if head >> 16 != 0
        {
            return None;
        }
        let flags = head >> 8;
        let bare = flags == 0 && rest.is_empty();
        match head & 0xFF
        {
            SLOT_IDENTITY_PENDING if bare => Some(Self::Pending),
            SLOT_IDENTITY_UNKNOWN if bare => Some(Self::Unknown),
            SLOT_IDENTITY_NONE if bare => Some(Self::NoApp),
            SLOT_IDENTITY_RECORDED
                if flags & IDENTITY_RECORDED != 0 && flags & !IDENTITY_FLAGS == 0 =>
            {
                let root = RootScope::decode(reply, 1)?;
                let identifier =
                    crate::name_block(reply, SLOT_IDENTITY_NAMES_WORD, CREATE_APP_IDENTIFIER_MAX)?;
                let entry_at =
                    (SLOT_IDENTITY_NAMES_WORD + 1).saturating_add(identifier.len().div_ceil(8));
                let entry = crate::name_block(reply, entry_at, CREATE_APP_ENTRY_MAX)?;
                let end = entry_at
                    .saturating_add(1)
                    .saturating_add(entry.len().div_ceil(8));
                (reply.word_count() == end).then_some(Self::Recorded {
                    flags,
                    root,
                    identifier,
                    entry,
                })
            }
            _ => None,
        }
    }
}

/// A [`LOG_SUBSCRIBE`] request: the signal, a capability to a Notification of
/// the subscriber's with the notify right, which logd signals when it retains
/// an entry (`services/logd/docs/ipc-interface.md` § Subscriptions).
#[must_use]
pub fn subscribe_request(signal: u64) -> IpcMessage
{
    IpcMessage::builder(LOG_SUBSCRIBE).cap(signal).build()
}

/// Read a [`LOG_SUBSCRIBE`] request: its signal capability, in the receiver's
/// capability space.
///
/// # Errors
/// [`QUERY_INVALID`] for a request with other than one capability.
pub fn decode_subscribe_request(msg: &IpcMessage) -> Result<u64, u64>
{
    match *msg.caps()
    {
        [signal] => Ok(signal),
        _ => Err(QUERY_INVALID),
    }
}

/// A subscription logd accepted: the [`QUERY_OK`] reply to [`LOG_SUBSCRIBE`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Subscribed
{
    /// The token, the reply's one capability, in the capability space of
    /// whoever holds the message: a capability, with no rights, to a
    /// Notification of logd's. Its deletion, or its holder's death, ends the
    /// subscription, when no copy of it is left.
    pub token: u64,
    /// The subscription's place in its pool.
    pub index: u64,
    /// The instance epoch: the monotonic time, in microseconds since boot,
    /// the answering logd started, which no other instance shares; never 0.
    pub epoch: u64,
    /// The `seq` of the oldest entry held, or [`Self::next`] when none is.
    pub oldest: u64,
    /// The `seq` the next entry retained takes.
    pub next: u64,
}

impl Subscribed
{
    /// The reply message.
    #[must_use]
    pub fn reply(&self) -> IpcMessage
    {
        IpcMessage::builder(reply_label(QUERY_OK, 0, false))
            .word(0, self.index)
            .word(1, self.epoch)
            .word(2, self.oldest)
            .word(3, self.next)
            .cap(self.token)
            .build()
    }

    /// Take a reply: a [`QUERY_OK`] label with no count and nothing more, the
    /// four words, and the token, which the caller then owns.
    ///
    /// # Errors
    /// [`Fault::Refused`] with the reply's status when that is not
    /// [`QUERY_OK`] and the reply carries no capability, [`Fault::Malformed`]
    /// for any other reply; every capability the reply delivered is deleted
    /// first.
    pub fn take(reply: &IpcMessage) -> Result<Self, Fault>
    {
        Self::take_with(reply, reply::delete)
    }

    /// [`Subscribed::take`], deleting each capability of a reply it does not
    /// take with `delete`.
    pub(crate) fn take_with(reply: &IpcMessage, delete: impl FnMut(u64)) -> Result<Self, Fault>
    {
        if reply.label == reply_label(QUERY_OK, 0, false)
            && let (&[index, epoch, oldest, next], &[token]) = (reply.words(), reply.caps())
        {
            return Ok(Self {
                token,
                index,
                epoch,
                oldest,
                next,
            });
        }
        match reply_status(reply::capless_with(reply, delete)?.label)
        {
            QUERY_OK => Err(Fault::Malformed),
            status => Err(Fault::Refused(status)),
        }
    }
}

/// One history entry, as a [`QUERY_HISTORY`] reply carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HistoryEntryView<'a>
{
    /// logd-wide arrival sequence; the resume point after this entry.
    pub seq: u64,
    /// The stamp, microseconds since boot: for a sender's line, the time it
    /// was emitted, as its sender claimed it within `stream_labels::AGE_MAX_US`
    /// before its receipt; for a kernel line, the kernel's own time; for an
    /// [`ORIGIN_PREVIOUS`] entry, the previous boot's clock. History order is
    /// receipt order, so stamps need not ascend with `seq`.
    pub us: u64,
    /// The serial of the sender's slot, which the slot's [`QUERY_SLOTS`] row
    /// carries with its badge and name.
    pub serial: u64,
    /// The slot's name generation when the entry was retained.
    pub generation: u32,
    /// The entry's level, an `ipc::stream_labels::LEVEL_*` code: its RFC 5424
    /// severity, 0 to 7.
    pub level: u8,
    /// [`ENTRY_TEXT`] or [`ENTRY_RECORD`], 0 to 15.
    pub kind: u8,
    /// [`ORIGIN_LIVE`], [`ORIGIN_RELAYED`] or [`ORIGIN_PREVIOUS`], 0 to 15.
    pub origin: u8,
    /// A text line's bytes, or a record's payload.
    pub bytes: &'a [u8],
}

/// A [`QUERY_HISTORY`] reply under construction.
pub struct HistoryPage
{
    words: [u64; MSG_DATA_WORDS_MAX],
    used: usize,
    count: usize,
}

impl Default for HistoryPage
{
    fn default() -> Self
    {
        Self {
            words: [0; MSG_DATA_WORDS_MAX],
            used: 0,
            count: 0,
        }
    }
}

impl HistoryPage
{
    /// Append one entry. Returns `false`, writing nothing, when it does not
    /// fit the words left, or its bytes are longer than [`HISTORY_BYTES_MAX`].
    pub fn push(&mut self, entry: &HistoryEntryView<'_>) -> bool
    {
        if entry.bytes.len() > HISTORY_BYTES_MAX
        {
            return false;
        }
        // The bytes are at most `HISTORY_BYTES_MAX`, so `need` cannot
        // saturate.
        let need = HISTORY_HEADER_WORDS.saturating_add(entry.bytes.len().div_ceil(8));
        let Some([seq, us, serial, meta, byte_words @ ..]) = self
            .words
            .get_mut(self.used..)
            .and_then(|rest| rest.get_mut(..need))
        else
        {
            return false;
        };
        *seq = entry.seq;
        *us = entry.us;
        *serial = entry.serial;
        *meta = u64::from(entry.level)
            | (u64::from(entry.kind & 0xF) << 8)
            | (u64::from(entry.origin & 0xF) << 12)
            | ((entry.bytes.len() as u64) << 16)
            | (u64::from(entry.generation) << 32);
        pack_bytes(byte_words, entry.bytes);
        // `used + need` and the count stay within the page's
        // `MSG_DATA_WORDS_MAX` words, so neither saturates.
        self.used = self.used.saturating_add(need);
        self.count = self.count.saturating_add(1);
        true
    }

    /// Whether the page holds no entry.
    #[must_use]
    pub const fn is_empty(&self) -> bool
    {
        self.count == 0
    }

    /// The reply: [`QUERY_OK`], the entries, and `more`.
    #[must_use]
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "`more` is the reply label's more-entries bit (bit 32)"
    )]
    pub fn reply(&self, more: bool) -> IpcMessage
    {
        IpcMessage::builder(reply_label(QUERY_OK, self.count, more))
            // `used <= MSG_DATA_WORDS_MAX`, so `get` always finds the range.
            .words(0, self.words.get(..self.used).unwrap_or_default())
            .build()
    }
}

/// The entries of a [`QUERY_HISTORY`] reply, in the reply's order (the
/// walk's). Ends after the label's count of entries, or at the first entry
/// whose header or bytes overrun the reply; a caller that needs the whole
/// page compares the entries it read with [`reply_count`].
pub struct HistoryEntries<'a>
{
    words: &'a [u64],
    bytes: &'a [u8],
    offset: usize,
    left: usize,
}

impl<'a> HistoryEntries<'a>
{
    /// Iterate `reply`'s entries.
    #[must_use]
    pub fn new(reply: &'a IpcMessage) -> Self
    {
        Self {
            words: reply.words(),
            bytes: reply.data_bytes(),
            offset: 0,
            left: reply_count(reply.label),
        }
    }
}

#[cfg(any(test, kani, fuzzing))]
impl<'a> HistoryEntries<'a>
{
    /// The walk of `reply`'s entries from word `offset` with `left` entries
    /// left: any state the walk can stand in, for the step checks of
    /// `crate::property`.
    pub(crate) fn at(reply: &'a IpcMessage, offset: usize, left: usize) -> Self
    {
        Self {
            words: reply.words(),
            bytes: reply.data_bytes(),
            offset,
            left,
        }
    }

    /// The word the next entry is read at, and the entries left.
    pub(crate) fn state(&self) -> (usize, usize)
    {
        (self.offset, self.left)
    }
}

impl<'a> Iterator for HistoryEntries<'a>
{
    type Item = HistoryEntryView<'a>;

    fn next(&mut self) -> Option<Self::Item>
    {
        if self.left == 0
        {
            return None;
        }
        let &[seq, us, serial, meta] = self
            .words
            .get(self.offset..)?
            .first_chunk::<HISTORY_HEADER_WORDS>()?;
        let len = ((meta >> 16) & 0xFFFF) as usize;
        // The header was found, so `body` (its end) fits a `usize`.
        let body = self.offset.saturating_add(HISTORY_HEADER_WORDS);
        let Some(bytes) = body
            .checked_mul(8)
            .and_then(|start| self.bytes.get(start..)?.get(..len))
        else
        {
            self.left = 0;
            return None;
        };
        let view = HistoryEntryView {
            seq,
            us,
            serial,
            generation: (meta >> 32) as u32,
            level: (meta & 0xFF) as u8,
            kind: ((meta >> 8) & 0xF) as u8,
            origin: ((meta >> 12) & 0xF) as u8,
            bytes,
        };
        // The bytes were found, so the next offset is within the reply.
        self.offset = body.saturating_add(len.div_ceil(8));
        self.left = self.left.saturating_sub(1);
        Some(view)
    }
}

/// Pack `bytes` little-endian into `words`, zero-padding the last word and
/// zeroing the words after it; `words` must hold `bytes.len().div_ceil(8)`.
fn pack_bytes(words: &mut [u64], bytes: &[u8])
{
    words.fill(0);
    for (word, chunk) in words.iter_mut().zip(bytes.chunks(8))
    {
        *word = u64::from_le_bytes(crate::padded_word(chunk));
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use std::vec::Vec;

    use super::*;

    #[test]
    fn reply_label_round_trips()
    {
        let label = reply_label(QUERY_INVALID, 7, true);
        assert_eq!(reply_status(label), QUERY_INVALID);
        assert_eq!(reply_count(label), 7);
        assert!(reply_more(label));
        let label = reply_label(QUERY_OK, 0, false);
        assert_eq!(label, 0);
        assert!(!reply_more(label));
    }

    // Defect caught: a refusal of the request gate read as a page, or as
    // another status, by the decoders of logd's replies.
    #[test]
    fn a_gate_refusal_reads_as_not_admitted()
    {
        let msg = IpcMessage::new(LOG_SUBSCRIBE);
        let reply = crate::gate::gate_with(&crate::log_labels::TABLE, &msg, |_| {})
            .map(|admitted| admitted.op())
            .unwrap_err()
            .reply();
        assert_eq!(reply_status(reply.label), QUERY_NOT_ADMITTED);
        assert_eq!(
            Subscribed::take_with(&reply, |_| {}),
            Err(Fault::Refused(QUERY_NOT_ADMITTED))
        );
        assert_eq!(crash_origin(&reply), None);
        assert!(
            ![
                QUERY_OK,
                QUERY_DENIED,
                QUERY_INVALID,
                QUERY_STALE,
                QUERY_FULL,
                QUERY_NO_SINK
            ]
            .contains(&QUERY_NOT_ADMITTED)
        );
    }

    #[test]
    fn slots_request_round_trips()
    {
        let start = slots_request(None);
        assert_eq!(start.label, QUERY_SLOTS);
        assert_eq!(decode_slots_request(&start), Ok(None));
        let cursor = SlotCursor {
            badge: u64::MAX - 3,
            state: SLOT_EVICTED_RESYNC,
        };
        assert_eq!(
            decode_slots_request(&slots_request(Some(cursor))),
            Ok(Some(cursor))
        );
        let previous = SlotCursor {
            badge: 17,
            state: SLOT_PREVIOUS,
        };
        assert_eq!(
            decode_slots_request(&slots_request(Some(previous))),
            Ok(Some(previous))
        );
    }

    #[test]
    fn slots_request_refuses_bad_words()
    {
        let msg = IpcMessage::builder(QUERY_SLOTS).word(0, 2).build();
        assert_eq!(decode_slots_request(&msg), Err(QUERY_INVALID));
        let msg = IpcMessage::builder(QUERY_SLOTS)
            .words(0, &[1, 0, u64::from(SLOT_PREVIOUS) + 1])
            .build();
        assert_eq!(decode_slots_request(&msg), Err(QUERY_INVALID));
    }

    #[test]
    fn history_request_round_trips()
    {
        for req in [
            HistoryRequest::default(),
            HistoryRequest {
                badge: Some(0),
                ..HistoryRequest::default()
            },
            HistoryRequest {
                badge: Some(77),
                walk: Walk::Down { before: Some(0) },
                least: Some(0),
            },
            HistoryRequest {
                badge: None,
                walk: Walk::Down {
                    before: Some(u64::MAX),
                },
                least: Some(LEVEL_MAX),
            },
            HistoryRequest {
                badge: None,
                walk: Walk::Up { from: 0, epoch: 0 },
                least: None,
            },
            HistoryRequest {
                badge: Some(5),
                walk: Walk::Up {
                    from: u64::MAX,
                    epoch: 123_456,
                },
                least: Some(3),
            },
        ]
        {
            let msg = req.message();
            assert_eq!(msg.label, QUERY_HISTORY);
            assert_eq!(HistoryRequest::decode(&msg), Ok(req));
        }
    }

    #[test]
    fn history_request_refuses_bad_words()
    {
        // A flag the label does not define; resume and ascending together; a
        // level past 7.
        for (flags, level) in [
            (16, 0),
            (HISTORY_RESUME | HISTORY_ASCENDING, 0),
            (HISTORY_LEAST, 8),
        ]
        {
            let msg = IpcMessage::builder(QUERY_HISTORY)
                .word(0, flags)
                .word(3, level)
                .build();
            assert_eq!(HistoryRequest::decode(&msg), Err(QUERY_INVALID));
        }
        // A level word is read only under its flag.
        let msg = IpcMessage::builder(QUERY_HISTORY).word(3, 99).build();
        assert_eq!(HistoryRequest::decode(&msg), Ok(HistoryRequest::default()));
    }

    #[test]
    fn slot_page_fills_and_reads_back()
    {
        let mut page = SlotPage::default();
        let long = [b'n'; SLOT_NAME_MAX + 5];
        for i in 0..SLOTS_PAGE
        {
            let name: &[u8] = match i
            {
                0 => b"",
                1 => &long,
                _ => b"svc x=1",
            };
            assert!(page.push(&SlotFields {
                badge: 100 + i as u64,
                state: (i % 3) as u8,
                exit_reason: i as u64 * 7,
                serial: 1 + i as u64,
                generation: if i == 1 { u32::MAX } else { i as u32 },
                instance: if i == 1 { u32::MAX } else { 2 * i as u32 },
                session: if i == 2 { u32::MAX } else { 3 * i as u32 },
                service: i % 2 == 0,
                unowned: i % 3 == 1,
                crash_report: i % 4 == 3,
                name,
            }));
        }
        assert!(page.is_full());
        assert!(!page.push(&SlotFields {
            badge: 1,
            state: SLOT_LIVE,
            exit_reason: 0,
            serial: 99,
            generation: 0,
            instance: 0,
            session: 0,
            service: false,
            unowned: false,
            crash_report: false,
            name: b"over",
        }));
        let reply = page.reply(true);
        assert!(reply.word_count() <= MSG_DATA_WORDS_MAX);
        assert_eq!(reply_count(reply.label), SLOTS_PAGE);
        assert!(reply_more(reply.label));
        let e = slot_entry(&reply, 0).expect("entry 0");
        assert_eq!(
            (e.badge, e.state, e.exit_reason, e.name()),
            (100, 0, 0, &b""[..])
        );
        assert_eq!((e.serial, e.generation, e.instance), (1, 0, 0));
        assert_eq!((e.session, e.service), (0, true));
        let e = slot_entry(&reply, 1).expect("entry 1");
        assert_eq!(e.name(), &long[..SLOT_NAME_MAX]);
        assert_eq!(
            (e.serial, e.generation, e.instance),
            (2, u32::MAX, u32::MAX)
        );
        assert_eq!((e.session, e.service), (3, false));
        let e = slot_entry(&reply, 2).expect("entry 2");
        assert_eq!((e.generation, e.session, e.service), (2, u32::MAX, true));
        assert!(!e.crash_report);
        let e = slot_entry(&reply, 3).expect("entry 3");
        assert!(e.crash_report && !e.service && !e.unowned);
        let e = slot_entry(&reply, SLOTS_PAGE - 1).expect("last entry");
        assert_eq!(e.badge, 100 + SLOTS_PAGE as u64 - 1);
        assert_eq!(e.name(), b"svc x=1");
        assert_eq!(e.instance, 2 * (SLOTS_PAGE as u32 - 1));
        assert_eq!(e.cursor().badge, e.badge);
        assert!(slot_entry(&reply, SLOTS_PAGE).is_none());
    }

    #[test]
    fn slot_entry_refuses_overruns()
    {
        // A count past the words carried.
        let reply = IpcMessage::builder(reply_label(QUERY_OK, 2, false))
            .words(0, &[0; SLOT_ENTRY_WORDS])
            .build();
        assert!(slot_entry(&reply, 0).is_some());
        assert!(slot_entry(&reply, 1).is_none());
        // A name length past the limit.
        let mut words = [0u64; SLOT_ENTRY_WORDS];
        words[1] = ((SLOT_NAME_MAX as u64) + 1) << 8;
        let reply = IpcMessage::builder(reply_label(QUERY_OK, 1, false))
            .words(0, &words)
            .build();
        assert!(slot_entry(&reply, 0).is_none());
        // The last word's high half is the session reference, the state
        // word's bit 16 the service flag.
        let mut words = [0u64; SLOT_ENTRY_WORDS];
        words[1] = 1 << 16;
        words[SLOT_ENTRY_WORDS - 1] = (7 << 32) | 5;
        let reply = IpcMessage::builder(reply_label(QUERY_OK, 1, false))
            .words(0, &words)
            .build();
        let e = slot_entry(&reply, 0).expect("entry");
        assert_eq!((e.generation, e.session, e.service), (5, 7, true));
        // A QUERY_OK with no entry reads as an empty last page.
        let empty = IpcMessage::new(0);
        assert_eq!(reply_status(empty.label), QUERY_OK);
        assert!(slot_entry(&empty, 0).is_none());
        assert!(!reply_more(empty.label));
        // A query before the handover is refused, not an empty page.
        let stale = refusal(QUERY_STALE);
        assert_eq!(reply_status(stale.label), QUERY_STALE);
        assert!(slot_entry(&stale, 0).is_none());
    }

    // Defect caught: a QUERY_SLOT_IDENTITY request read for serial 0, which no
    // slot has.
    #[test]
    fn a_slot_identity_request_names_a_slot_serial()
    {
        assert_eq!(
            decode_slot_identity_request(&slot_identity_request(7)),
            Ok(7)
        );
        assert_eq!(
            decode_slot_identity_request(&slot_identity_request(0)),
            Err(QUERY_INVALID)
        );
    }

    // Defect caught: a slot identity whose state, flags, root or names are
    // read back otherwise than written, a recorded state read without its
    // record flag, flags read on a state that carries none, or a reply without
    // its state word read as pending, or taken with a word its state lacks.
    #[test]
    fn a_slot_identity_round_trips_in_each_state()
    {
        use crate::procmgr_labels::{IDENTITY_INTERPRETED, TRUST_SCOPE_MACHINE};
        let identifier = [b'a'; CREATE_APP_IDENTIFIER_MAX];
        let entry = [b'e'; CREATE_APP_ENTRY_MAX];
        let recorded = SlotIdentity::Recorded {
            flags: IDENTITY_RECORDED | IDENTITY_INTERPRETED,
            root: RootScope {
                scope: TRUST_SCOPE_MACHINE,
                label: b"site",
            },
            identifier: &identifier,
            entry: &entry,
        };
        for identity in [
            SlotIdentity::Pending,
            SlotIdentity::Unknown,
            SlotIdentity::NoApp,
            recorded,
            SlotIdentity::Recorded {
                flags: IDENTITY_RECORDED,
                root: RootScope::NONE,
                identifier: b"org.example.app",
                entry: b"main",
            },
        ]
        {
            let reply = identity.reply().unwrap();
            assert_eq!(SlotIdentity::decode(&reply), Some(identity));
            let more = [reply.words(), &[0]].concat();
            for words in [&[][..], &more[..more.len() - 2], &more]
            {
                let bad = IpcMessage::builder(reply.label).words(0, words).build();
                assert_eq!(SlotIdentity::decode(&bad), None, "{} words", words.len());
            }
        }
        let unflagged = SlotIdentity::Recorded {
            flags: IDENTITY_INTERPRETED,
            root: RootScope::NONE,
            identifier: b"org.example.app",
            entry: b"main",
        };
        assert!(unflagged.reply().is_none());
        let flagged = IpcMessage::builder(reply_label(QUERY_OK, 1, false))
            .word(0, SLOT_IDENTITY_UNKNOWN | (IDENTITY_RECORDED << 8))
            .build();
        assert_eq!(SlotIdentity::decode(&flagged), None);
        let bare = IpcMessage::builder(reply_label(QUERY_OK, 1, false))
            .word(0, SLOT_IDENTITY_RECORDED)
            .build();
        assert_eq!(SlotIdentity::decode(&bare), None);
        assert_eq!(SlotIdentity::decode(&refusal(QUERY_STALE)), None);
    }

    // Defect caught: a QUERY_ORIGIN request taken for the system's origin, or
    // an origin reply misread.
    #[test]
    fn origin_wire_round_trips()
    {
        assert_eq!(decode_origin_request(&origin_request(9)), Ok(9));
        assert_eq!(
            decode_origin_request(&origin_request(0)),
            Err(QUERY_INVALID)
        );
        let past = IpcMessage::builder(QUERY_ORIGIN)
            .word(0, u64::from(u32::MAX) + 1)
            .build();
        assert_eq!(decode_origin_request(&past), Err(QUERY_INVALID));
        let longest = [b'z'; PROFILE_NAME_MAX];
        for (class, ended, name) in [
            (Class::Interactive, false, &b"user.1"[..]),
            (Class::Server, true, &longest[..]),
        ]
        {
            let origin = OriginEntry {
                class,
                ended,
                owner: OwnerId([3; 16]),
                session: Some(OriginSession {
                    id: SessionId {
                        slot: 4,
                        generation: 1,
                    },
                    profile: ProfileName::new(name).unwrap(),
                }),
            };
            let reply = origin_reply(&origin);
            assert!(reply.word_count() <= MSG_DATA_WORDS_MAX);
            assert_eq!(origin_entry(&reply), Some(origin));
        }
        assert_eq!(origin_entry(&refusal(QUERY_STALE)), None);
        // A previous boot's origin: class and owner, ended, no id or profile.
        let previous = OriginEntry {
            class: Class::Interactive,
            ended: true,
            owner: OwnerId([9; 16]),
            session: None,
        };
        let reply = origin_reply(&previous);
        assert_eq!(reply.word(3), 0);
        assert_eq!(origin_entry(&reply), Some(previous));
        // One with an id word, a profile length, or the ended flag clear is
        // refused.
        for (word, set) in [(3usize, 5u64), (0, 3 << 8), (0, 0)]
        {
            let mut words = reply.words().to_vec();
            if set == 0
            {
                words[0] &= !(1 << 16);
            }
            else
            {
                words[word] |= set;
            }
            let bad = IpcMessage::builder(reply.label).words(0, &words).build();
            assert_eq!(origin_entry(&bad), None);
        }
        // A reply short of its four words, or with one past them, is refused.
        let more = [reply.words(), &[0]].concat();
        for words in [&more[..1], &more[..3], &more[..]]
        {
            let bad = IpcMessage::builder(reply.label).words(0, words).build();
            assert_eq!(origin_entry(&bad), None, "{} words", words.len());
        }
        // A bit past the previous-boot flag is refused.
        let mut words = reply.words().to_vec();
        words[0] |= 1 << 18;
        let bad = IpcMessage::builder(reply.label).words(0, &words).build();
        assert_eq!(origin_entry(&bad), None);
    }

    fn view(seq: u64, kind: u8, bytes: &[u8]) -> HistoryEntryView<'_>
    {
        HistoryEntryView {
            seq,
            us: seq * 10,
            serial: seq + 1000,
            generation: (seq as u32).wrapping_mul(0x9E37_79B9),
            level: crate::stream_labels::LEVEL_ERROR as u8,
            kind,
            origin: (seq % 2) as u8,
            bytes,
        }
    }

    #[test]
    fn history_page_round_trips()
    {
        let mut page = HistoryPage::default();
        assert!(page.is_empty());
        let a = view(9, ENTRY_TEXT, b"hello");
        let b = view(8, ENTRY_RECORD, &[1, 0, b'm']);
        let c = view(7, ENTRY_TEXT, b"");
        let d = view(6, ENTRY_TEXT, b"exactly8");
        for e in [&a, &b, &c, &d]
        {
            assert!(page.push(e));
        }
        let reply = page.reply(false);
        let read: Vec<_> = HistoryEntries::new(&reply).collect();
        assert_eq!(read, [a, b, c, d]);
        assert!(!reply_more(reply.label));
    }

    // Defect caught: an entry's severity lost or moved to another level on
    // its way through a query reply.
    #[test]
    fn each_severity_round_trips_through_a_history_page()
    {
        let mut page = HistoryPage::default();
        let entries: Vec<_> = (0u8..=7)
            .map(|level| HistoryEntryView {
                level,
                ..view(u64::from(level), ENTRY_TEXT, b"x")
            })
            .collect();
        for e in &entries
        {
            assert!(page.push(e));
        }
        let reply = page.reply(false);
        let read: Vec<_> = HistoryEntries::new(&reply).collect();
        assert_eq!(read, entries);
    }

    #[test]
    fn largest_entry_fills_one_reply()
    {
        let bytes = [0xA5u8; RECORD_MAX_BYTES];
        let big = view(1, ENTRY_RECORD, &bytes);
        let mut page = HistoryPage::default();
        assert!(page.push(&big));
        // Nothing else fits after it.
        assert!(!page.push(&view(0, ENTRY_TEXT, b"")));
        let reply = page.reply(true);
        assert_eq!(reply.word_count(), MSG_DATA_WORDS_MAX);
        let read: Vec<_> = HistoryEntries::new(&reply).collect();
        assert_eq!(read, [big]);
        // Bytes past the reply's room are refused, not cut.
        let over = [0u8; HISTORY_BYTES_MAX + 1];
        assert!(!HistoryPage::default().push(&view(2, ENTRY_TEXT, &over)));
    }

    #[test]
    fn history_entries_stop_at_an_overrun()
    {
        // The header claims more bytes than the reply carries.
        let words = [5, 50, 1005, 3 | (100 << 16), 0];
        let reply = IpcMessage::builder(reply_label(QUERY_OK, 1, false))
            .words(0, &words)
            .build();
        assert_eq!(HistoryEntries::new(&reply).count(), 0);
        // A count past the entries carried.
        let mut page = HistoryPage::default();
        assert!(page.push(&view(4, ENTRY_TEXT, b"x")));
        let mut reply = page.reply(false);
        reply.label = reply_label(QUERY_OK, 3, false);
        assert_eq!(HistoryEntries::new(&reply).count(), 1);
    }

    #[test]
    fn subscribe_request_round_trips()
    {
        let msg = subscribe_request(41);
        assert_eq!(msg.label, LOG_SUBSCRIBE);
        assert_eq!(decode_subscribe_request(&msg), Ok(41));
        // A request with a capability more, or none, is refused.
        let two = IpcMessage::builder(LOG_SUBSCRIBE).cap(41).cap(42).build();
        assert_eq!(decode_subscribe_request(&two), Err(QUERY_INVALID));
        assert_eq!(
            decode_subscribe_request(&IpcMessage::new(LOG_SUBSCRIBE)),
            Err(QUERY_INVALID)
        );
    }

    #[test]
    fn subscribed_reply_round_trips()
    {
        let s = Subscribed {
            token: 77,
            index: 3,
            epoch: 1_234_567,
            oldest: 10,
            next: u64::MAX,
        };
        assert_eq!(
            Subscribed::take_with(&s.reply(), |_| panic!("deleted")),
            Ok(s)
        );
        assert_eq!(
            Subscribed::take_with(&refusal(QUERY_FULL), |_| {}),
            Err(Fault::Refused(QUERY_FULL))
        );
    }

    // Defect caught: the capabilities of a subscribe reply that is none left in
    // the follower's CSpace, one more for each time it subscribes; or such a
    // reply, with a word or a capability too few or too many, taken.
    #[test]
    fn a_subscribe_reply_of_another_shape_leaves_no_capability()
    {
        let ok = reply_label(QUERY_OK, 0, false);
        let shapes: [(u64, usize, &[u64]); 6] = [
            (ok, 4, &[]),
            (ok, 4, &[77, 78]),
            (ok, 3, &[77]),
            (ok, 5, &[77]),
            (reply_label(QUERY_OK, 1, false), 4, &[77]),
            (reply_label(QUERY_FULL, 0, false), 0, &[77, 78, 79]),
        ];
        for (label, words, caps) in shapes
        {
            let reply = caps
                .iter()
                .fold(
                    IpcMessage::builder(label).words(0, &[1; 5][..words]),
                    |b, &cap| b.cap(cap),
                )
                .build();
            let mut deleted = [0u64; 4];
            let mut count = 0;
            let taken = Subscribed::take_with(&reply, |cap| {
                deleted[count] = cap;
                count += 1;
            });
            assert_eq!(taken, Err(Fault::Malformed), "label {label} words {words}");
            assert_eq!(deleted[..count], *caps, "label {label} words {words}");
        }
    }

    // Defect caught: the origin or the name generation of an entry lost, or
    // spilling into the kind or the length, on its way through a reply.
    #[test]
    fn entry_meta_fields_round_trip_at_their_limits()
    {
        let entries = [
            HistoryEntryView {
                generation: u32::MAX,
                origin: ORIGIN_RELAYED,
                kind: ENTRY_RECORD,
                level: 7,
                ..view(1, ENTRY_TEXT, b"edge")
            },
            HistoryEntryView {
                generation: 0,
                origin: ORIGIN_LIVE,
                serial: u64::MAX,
                ..view(2, ENTRY_TEXT, b"")
            },
        ];
        let mut page = HistoryPage::default();
        for e in &entries
        {
            assert!(page.push(e));
        }
        let reply = page.reply(false);
        let read: Vec<_> = HistoryEntries::new(&reply).collect();
        assert_eq!(read, entries);
    }

    // Defect caught: a crash origin read as another (a session's class off by
    // one, the system's taken with an owner, an unknown class taken), or read
    // of a reply that carries a capability or other than its three words, whose
    // missing ones read as the system's origin.
    #[test]
    fn a_crash_origin_reads_back_as_built()
    {
        let owner = OwnerId([7; 16]);
        for origin in [
            CrashOrigin::System,
            CrashOrigin::Session {
                class: Class::Interactive,
                owner,
            },
            CrashOrigin::Session {
                class: Class::Server,
                owner,
            },
        ]
        {
            assert_eq!(crash_origin(&crash_origin_reply(&origin)), Some(origin));
        }
        let reply = |words: &[u64]| {
            IpcMessage::builder(reply_label(QUERY_OK, 1, false))
                .words(0, words)
                .build()
        };
        assert_eq!(
            crash_origin(&reply(&[1, 5, 6])),
            Some(CrashOrigin::Session {
                class: Class::Interactive,
                owner: OwnerId::from_words(5, 6),
            })
        );
        assert_eq!(crash_origin(&reply(&[0, 1, 0])), None);
        assert_eq!(crash_origin(&reply(&[0, 0, 1])), None);
        assert_eq!(crash_origin(&reply(&[3, 0, 0])), None);
        for words in [&[][..], &[0], &[0, 0], &[0, 0, 0, 0]]
        {
            assert_eq!(crash_origin(&reply(words)), None, "{words:?}");
        }
        assert_eq!(crash_origin(&refusal(QUERY_DENIED)), None);
        assert_eq!(
            crash_origin(
                &IpcMessage::builder(reply_label(QUERY_OK, 1, false))
                    .words(0, &[0, 0, 0])
                    .cap(7)
                    .build()
            ),
            None
        );
        assert_eq!(
            crash_origin(
                &IpcMessage::builder(reply_label(QUERY_OK, 2, false))
                    .words(0, &[0, 0, 0])
                    .build()
            ),
            None
        );
    }
}

#[cfg(kani)]
mod proofs
{
    //! The contract of logd's query requests and replies (`crate::property`)
    //! on every message up to the bounds below. A request decoder reads only
    //! a request's first `REQUEST_WORDS` data words and its capabilities, and
    //! reads a word past the message's count as 0, so its harness over every
    //! count up to `REQUEST_WORDS` covers every request. A slot entry is read
    //! at every index of a message of every count up to two entries and a
    //! word. The walk of a history reply is
    //! one step, proved from every offset of a whole message with any count
    //! left; the whole walk is proved on replies of up to `HISTORY_BASE`
    //! words. The walk's loop over a longer reply lies outside these
    //! harnesses: it runs the proved step from the state the step leaves, and
    //! the replay test and the fuzz target `ipc` run it whole, as they run the
    //! round trip of a reply's entries through a `HistoryPage`. A slot entry's
    //! round trip through a `SlotPage` is proved on every entry's fields.
    //! An origin and a slot identity are decoded and round-trip on names, and
    //! a root's label round-trips, up to the bounds their harnesses state,
    //! past which the fuzz target and the replay test run them.

    use syscall_abi::{MSG_CAP_SLOTS_MAX, MSG_DATA_WORDS_MAX};

    use super::{
        OriginEntry, OriginSession, SLOT_ENTRY_WORDS, SLOT_NAME_MAX, SlotFields, SlotIdentity,
    };
    use crate::IpcMessage;
    use crate::log_labels::{Class, OwnerId, ProfileName, SessionId};
    use crate::procmgr_labels::{IDENTITY_FLAGS, IDENTITY_RECORDED, RootScope};
    use crate::property;

    /// The data words a request decoder reads, `QUERY_HISTORY`'s five, and one
    /// past them.
    const REQUEST_WORDS: usize = 6;

    /// The longest reply the whole-walk harness reads: one entry's header
    /// and two words of its bytes.
    const HISTORY_BASE: usize = 6;

    /// The longest reply the slot-entry harness reads: two entries and a
    /// word of a third.
    const SLOT_BASE: usize = 2 * SLOT_ENTRY_WORDS + 1;

    /// A message of any label, up to `N` data words of any value and up to
    /// [`MSG_CAP_SLOTS_MAX`] capabilities.
    fn any_message<const N: usize>() -> IpcMessage
    {
        let data: [u64; N] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= N);
        let caps: [u64; MSG_CAP_SLOTS_MAX] = kani::any();
        let count: usize = kani::any();
        kani::assume(count <= MSG_CAP_SLOTS_MAX);
        property::message(kani::any(), &caps[..count], &data[..len])
    }

    /// A reply label of any value reads its status, count and more bit, and
    /// one built of any of them carries them. No loop.
    #[kani::proof]
    fn every_reply_label_reads_its_fields()
    {
        property::log::reply_label_holds(kani::any(), kani::any(), kani::any());
    }

    /// Every `QUERY_SLOTS` request is read exactly and round-trips. The
    /// longest loop is the builder's walk of the capabilities, so an unwind
    /// bound of `MSG_CAP_SLOTS_MAX + 2` covers it.
    #[kani::proof]
    #[kani::unwind(6)]
    fn every_slots_request_is_read_exactly()
    {
        property::log::slots_request_holds(&any_message::<REQUEST_WORDS>());
    }

    /// Every `QUERY_ORIGIN` request is read exactly and round-trips. Unwind
    /// bound as for the slots request.
    #[kani::proof]
    #[kani::unwind(6)]
    fn every_origin_request_is_read_exactly()
    {
        property::log::origin_request_holds(&any_message::<REQUEST_WORDS>());
    }

    /// Every `QUERY_ORIGIN` reply of up to 6 data words is decoded exactly:
    /// they reach the head word, the owner, the session's id and a name of up
    /// to 16 bytes, and every refusal: a longer name is one the words do not
    /// cover, or past the longest, by the same length checks. The round trip
    /// of what it reads is [`every_origin_is_read_back_as_it_was_built`]'s.
    /// The longest loop is the walk of the name's 16 bytes, so an unwind
    /// bound of 17 covers it.
    #[kani::proof]
    #[kani::unwind(17)]
    fn every_origin_reply_is_decoded_exactly()
    {
        let _ = property::log::origin_decoded(&any_message::<REQUEST_WORDS>());
    }

    /// Every origin, a previous boot's or a session's of any id and a name of
    /// up to 9 bytes, is read back from its reply as it was built. 9 bytes
    /// reach a name's second word, and a longer name is copied by the same
    /// loops. The longest loops are the name's 9 bytes and the 8 words a name
    /// is read into, so an unwind bound of 10 covers them.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_origin_is_read_back_as_it_was_built()
    {
        let class = if kani::any()
        {
            Class::Interactive
        }
        else
        {
            Class::Server
        };
        let owner = OwnerId(kani::any());
        let ended = kani::any();
        let session = if kani::any()
        {
            let bytes: [u8; 9] = kani::any();
            let profile = ProfileName::new(property::any_name(&bytes));
            let id = SessionId::from_word(kani::any());
            kani::assume(profile.is_some() && id.is_some());
            id.zip(profile)
                .map(|(id, profile)| OriginSession { id, profile })
        }
        else
        {
            None
        };
        property::log::origin_round_trip_holds(&OriginEntry {
            class,
            ended: ended || session.is_none(),
            owner,
            session,
        });
    }

    /// Every `QUERY_SLOT_IDENTITY` reply of up to 11 data words is decoded
    /// exactly: they reach the state word, the root's scope and label, two
    /// one-word names and every refusal of each. A longer name is read by
    /// the same length check. The round trip of what it reads is
    /// [`every_slot_identity_is_read_back_as_it_was_built`]'s. The longest
    /// loop is the label's 32 bytes, so an unwind bound of 33 covers it.
    #[kani::proof]
    #[kani::unwind(33)]
    fn every_slot_identity_is_decoded_exactly()
    {
        let _ = property::log::slot_identity_decoded(&any_message::<11>());
    }

    /// Every slot identity, one of the three states with no record or a
    /// record of any flags a reply can carry, any valid root scope with a
    /// label of up to 9 bytes and names of up to 9 bytes, is read back from
    /// its reply as it was built. The label's 32 bytes are the longest loop,
    /// so an unwind bound of 33 covers it; 9 bytes reach a name's second
    /// word, and a longer name is copied by the same loops.
    #[kani::proof]
    #[kani::unwind(33)]
    fn every_slot_identity_is_read_back_as_it_was_built()
    {
        let first: [u8; 9] = kani::any();
        let second: [u8; 9] = kani::any();
        let label: [u8; 9] = kani::any();
        let flags: u64 = kani::any();
        kani::assume(flags & IDENTITY_RECORDED != 0 && flags & !IDENTITY_FLAGS == 0);
        let len: usize = kani::any();
        kani::assume(len <= label.len());
        let root = RootScope {
            scope: kani::any(),
            label: &label[..len],
        };
        kani::assume(root.is_valid());
        let identity = match kani::any()
        {
            0u8 => SlotIdentity::Pending,
            1 => SlotIdentity::Unknown,
            2 => SlotIdentity::NoApp,
            _ => SlotIdentity::Recorded {
                flags,
                root,
                identifier: property::any_name(&first),
                entry: property::any_name(&second),
            },
        };
        property::log::slot_identity_round_trip_holds(&identity);
    }

    /// Every `QUERY_SLOT_IDENTITY` request is read exactly and round-trips.
    /// Unwind bound as for the slots request.
    #[kani::proof]
    #[kani::unwind(6)]
    fn every_slot_identity_request_is_read_exactly()
    {
        property::log::slot_identity_request_holds(&any_message::<REQUEST_WORDS>());
    }

    /// Every `QUERY_HISTORY` request is read exactly and round-trips. Unwind
    /// bound as for the slots request.
    #[kani::proof]
    #[kani::unwind(6)]
    fn every_history_request_is_read_exactly()
    {
        property::log::history_request_holds(&any_message::<REQUEST_WORDS>());
    }

    /// Every `QUERY_SUBSCRIBE` request is read exactly and round-trips.
    /// Unwind bound as for the slots request.
    #[kani::proof]
    #[kani::unwind(6)]
    fn every_subscribe_request_is_read_exactly()
    {
        property::log::subscribe_request_holds(&any_message::<REQUEST_WORDS>());
    }

    /// Every `CRASH_ORIGIN` reply, of which the decoder reads the first three
    /// data words, is read exactly and round-trips. Unwind bound as for the
    /// slots request.
    #[kani::proof]
    #[kani::unwind(6)]
    fn every_crash_origin_is_read_exactly()
    {
        property::log::crash_origin_wire_holds(&any_message::<REQUEST_WORDS>());
    }

    /// Every `LOG_SUBSCRIBE` reply is taken exactly and round-trips, or its
    /// capabilities are deleted; one it takes has four data words. Unwind
    /// bound as for the slots request.
    #[kani::proof]
    #[kani::unwind(6)]
    fn every_subscribe_reply_is_read_exactly()
    {
        property::log::subscribed_holds(&any_message::<REQUEST_WORDS>());
    }

    /// Every entry index of every `QUERY_SLOTS` reply of up to `SLOT_BASE`
    /// words is read exactly: entries 0 and 1 are all in a reply of that
    /// length, entry 2 is cut, later ones are past it, and a shorter reply
    /// cuts them at every word. The decoder reads an entry by its index, the
    /// label's count and the reply's word count only, so a longer reply moves
    /// the same bounds. The longest loop is the walk of a name's six words or
    /// of a word's 8 bytes, so an unwind bound of 10 covers it.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_slot_entry_is_read_exactly()
    {
        property::log::slot_entry_holds(&any_message::<SLOT_BASE>(), kani::any());
    }

    /// Every slot entry's fields, with a name of any length up to one byte
    /// past [`SLOT_NAME_MAX`], are pushed to a page and read back as pushed,
    /// the name cut to [`SLOT_NAME_MAX`] bytes; every entry a reply can hold
    /// is among them. An entry's place in a reply is checked by the harness
    /// above. The longest loop is the walk of a name's seven words or of a
    /// word's 8 bytes, so an unwind bound of 10 covers it.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_slot_entry_round_trips()
    {
        let name: [u8; SLOT_NAME_MAX + 1] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= name.len());
        property::log::slot_push_holds(&SlotFields {
            badge: kani::any(),
            state: kani::any(),
            exit_reason: kani::any(),
            serial: kani::any(),
            generation: kani::any(),
            instance: kani::any(),
            session: kani::any(),
            service: kani::any(),
            unowned: kani::any(),
            crash_report: kani::any(),
            name: &name[..len],
        });
    }

    /// Step of a history reply's walk: from any word offset of any reply of
    /// up to [`MSG_DATA_WORDS_MAX`] words, with any count left, the walk
    /// yields the entry there or ends. The longest loop is the builder's walk
    /// of the capabilities, so an unwind bound of `MSG_CAP_SLOTS_MAX + 2`
    /// covers it.
    #[kani::proof]
    #[kani::unwind(6)]
    fn every_history_walk_step_is_exact()
    {
        property::log::history_step_holds(
            &any_message::<MSG_DATA_WORDS_MAX>(),
            kani::any(),
            kani::any(),
        );
    }

    /// Base of a history reply's walk: every reply of up to `HISTORY_BASE`
    /// words is walked whole. An entry takes at least its four header words,
    /// so the walk takes at most 2 steps, and the longest loop is the
    /// builder's walk of the capabilities, so an unwind bound of
    /// `MSG_CAP_SLOTS_MAX + 2` covers every loop.
    #[kani::proof]
    #[kani::unwind(6)]
    fn every_short_history_reply_is_walked_whole()
    {
        property::log::history_holds(&any_message::<HISTORY_BASE>());
    }
}
