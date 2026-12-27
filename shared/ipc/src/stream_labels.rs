// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/stream_labels.rs

//! IPC labels for the system log stream: the badged SEND cap each process
//! holds (`ProcessInfo.log_send_cap`) on the log endpoint of its tree, logd's
//! master log endpoint outside every session, and the session's own log
//! endpoint, whose request gate is `log_labels::SESSION_TABLE`, for a process
//! of a session.
//!
//! Text is a byte stream. The producer issues
//! `ipc_call(cap, label=STREAM_BYTES | length_bits(byte_len) | level_bits(level), …)`
//! per write (chunked at `MSG_DATA_WORDS_MAX * 8` per call). The receiver
//! reads `byte_len.div_ceil(8)` data words from its IPC buffer and unpacks
//! `byte_len` bytes. The receiver replies with label 0 and no payload to
//! unblock the writer, or, to a message it did not consume, with
//! [`NAME_UNKNOWN`] (bit 30 below), [`WINDOW_FULL`], or, on a crash report's
//! badge alone, [`CRASH_REPORT_ENDED`].
//! No multi-chunk reassembly framing on the wire — line buffering
//! (e.g. logd's `[name]` per-newline prefix) lives in the receiver.
//!
//! A record ([`STREAM_RECORD`]) is one complete log line whose message text
//! and fields are framed apart, in one message ([`crate::log_record`]).
//!
//! # Label encoding
//! - Bits 0-15: label ID ([`STREAM_BYTES`] or [`STREAM_RECORD`])
//! - Bits 16-25 ([`LENGTH_SHIFT`], [`LENGTH_MASK`]): byte length of the
//!   payload in this call (0..=512; at most
//!   [`crate::log_record::RECORD_MAX_BYTES`] for a record), written by
//!   [`length_bits`] and read by [`length_of`].
//! - Bits 26-29 ([`LEVEL_SHIFT`], [`LEVEL_MASK`]): the log level, the RFC 5424
//!   severity plus one ([`level_bits`]), 0 when the sender gives none, which
//!   reads as informational ([`level_of`]). A text line takes the level of
//!   the message that carries its first byte
//!   (`services/logd/docs/ipc-interface.md` § `stream_labels::STREAM_BYTES`);
//!   a record carries its own.
//! - Bit 30 ([`SENDER_NAMED`]): the sender has registered a display name
//!   ([`STREAM_REGISTER_NAME`]), so a receiver that holds none for its badge
//!   answers [`NAME_UNKNOWN`] and consumes nothing.
//! - Bits 31-47 ([`AGE_SHIFT`], [`AGE_MASK`]): the message's age, the time
//!   from its emit to its send in units of 1024 µs ([`AGE_UNIT_SHIFT`]),
//!   rounded down and saturated at [`AGE_MAX_US`], about 134 s
//!   ([`age_bits`]), 0 for a message sent as it was emitted. A sender that
//!   queues a message before it sends it (`shared/log`'s held and sent
//!   queues) gives its age, so the receiver stamps the line it completes with
//!   the time it was emitted, its receipt less its age ([`age_of`]). The age
//!   is set at each call of the message, so it leaves out only the time that
//!   call waits for the receiver: the stamp is at most the call's bound after
//!   the emit.
//! - Bits 48-63: zero. A sender sets none of them, so a request-gate row for
//!   these labels masks them all and no stream label reaches the gate's
//!   [`crate::gate::SHARED_LABELS`].

// Under `rustc-dep-of-std` the crate root is `no_core`, and a submodule needs
// its own prelude import (see `recv_guard.rs`).
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::IpcMessage;
use crate::gate::{REQUEST_REFUSED, Refusal};
use crate::reply::{self, Fault};

/// Base label ID for stream-bytes messages (bits 0-15).
pub const STREAM_BYTES: u64 = 10;
/// Shift of the length field in a [`STREAM_BYTES`], [`STREAM_RECORD`] or
/// [`STREAM_REGISTER_NAME`] label.
pub const LENGTH_SHIFT: u32 = 16;
/// Mask of the length field, applied after [`LENGTH_SHIFT`]: 10 bits, room
/// for every payload a message carries (`MSG_DATA_WORDS_MAX * 8` bytes).
pub const LENGTH_MASK: u64 = 0x3FF;
/// Shift of the level field in a [`STREAM_BYTES`] or [`STREAM_RECORD`] label.
pub const LEVEL_SHIFT: u32 = 26;
/// Mask of the level field, applied after [`LEVEL_SHIFT`].
pub const LEVEL_MASK: u64 = 0xF;

// The levels are the eight RFC 5424 severities, each code the severity's
// number, from the most severe to the least (`services/logd/docs/ipc-interface.md`
// § Levels).

/// RFC 5424 severity 0, emergency: the system cannot go on.
pub const LEVEL_EMERGENCY: u64 = 0;
/// RFC 5424 severity 1, alert: an operator must act now.
pub const LEVEL_ALERT: u64 = 1;
/// RFC 5424 severity 2, critical: a component is lost and the system
/// degrades around it.
pub const LEVEL_CRITICAL: u64 = 2;
/// RFC 5424 severity 3, error: work was lost or the component cannot go on.
pub const LEVEL_ERROR: u64 = 3;
/// RFC 5424 severity 4, warning: an unexpected condition the component
/// handles.
pub const LEVEL_WARN: u64 = 4;
/// RFC 5424 severity 5, notice: a significant normal event, logged once.
pub const LEVEL_NOTICE: u64 = 5;
/// RFC 5424 severity 6, informational: normal operation, the level of a bare
/// `seraph::log!` and of a label that gives none.
pub const LEVEL_INFO: u64 = 6;
/// RFC 5424 severity 7, debug: detail for diagnosing a component.
pub const LEVEL_DEBUG: u64 = 7;

/// `level` when it is one of the eight `LEVEL_*` codes, [`LEVEL_INFO`] for any
/// other code, as a receiver reads a label that carries none of them.
#[must_use]
pub const fn level_or_info(level: u64) -> u64
{
    if level <= LEVEL_DEBUG
    {
        level
    }
    else
    {
        LEVEL_INFO
    }
}

/// The level field of a [`STREAM_BYTES`] or [`STREAM_RECORD`] label carrying
/// `level`, a `LEVEL_*` code, already shifted: the code plus one, so that a
/// field of 0 means that no level was given. A code past [`LEVEL_DEBUG`]
/// gives the field 0, which [`level_of`] reads as [`LEVEL_INFO`].
#[must_use]
pub const fn level_bits(level: u64) -> u64
{
    if level <= LEVEL_DEBUG
    {
        // `level` is at most `LEVEL_DEBUG`, so the sum fits the field.
        level.saturating_add(1) << LEVEL_SHIFT
    }
    else
    {
        0
    }
}

/// The level a [`STREAM_BYTES`] or [`STREAM_RECORD`] label carries, a
/// `LEVEL_*` code from [`LEVEL_EMERGENCY`] to [`LEVEL_DEBUG`]: the field
/// less one, with a field of 0 (no level given) and the unassigned fields 9
/// to 15 read as [`LEVEL_INFO`].
#[must_use]
pub const fn level_of(label: u64) -> u64
{
    match (label >> LEVEL_SHIFT) & LEVEL_MASK
    {
        field @ 1..=8 => field.saturating_sub(1),
        _ => LEVEL_INFO,
    }
}

/// The length field of a stream label for a payload of `len` bytes, already
/// shifted, saturated at [`LENGTH_MASK`]: a length past the field reads as
/// one larger than any payload a message carries, never as a short one, and
/// never reaches the level field. A receiver takes at most the bytes the
/// message carries of a [`STREAM_BYTES`] or [`STREAM_REGISTER_NAME`] and
/// refuses a [`STREAM_RECORD`] longer than
/// [`crate::log_record::RECORD_MAX_BYTES`].
#[must_use]
pub const fn length_bits(len: usize) -> u64
{
    let len = len as u64;
    let field = if len > LENGTH_MASK { LENGTH_MASK } else { len };
    field << LENGTH_SHIFT
}

/// The payload length in bytes a stream label carries.
#[must_use]
pub const fn length_of(label: u64) -> usize
{
    ((label >> LENGTH_SHIFT) & LENGTH_MASK) as usize
}

/// `label` with its length field set to `len` bytes ([`length_bits`]),
/// every other field kept.
#[must_use]
pub const fn with_length(label: u64, len: usize) -> u64
{
    (label & !(LENGTH_MASK << LENGTH_SHIFT)) | length_bits(len)
}

/// Shift of the age field in a [`STREAM_BYTES`] or [`STREAM_RECORD`] label.
pub const AGE_SHIFT: u32 = 31;
/// Mask of the age field, applied after [`AGE_SHIFT`]: 17 bits of
/// [`AGE_UNIT_SHIFT`] units, ending at bit 47.
pub const AGE_MASK: u64 = (1 << 17) - 1;
/// The age field's unit, as a shift of microseconds: 1024 µs.
pub const AGE_UNIT_SHIFT: u32 = 10;
/// The largest age a label carries, in microseconds, about 134 s. A message
/// queued longer is sent with this age, so its line is stamped no earlier than
/// this long before its receipt.
pub const AGE_MAX_US: u64 = AGE_MASK << AGE_UNIT_SHIFT;

/// The age field of a [`STREAM_BYTES`] or [`STREAM_RECORD`] label for a
/// message sent `age_us` microseconds after it was emitted, already shifted:
/// whole [`AGE_UNIT_SHIFT`] units, rounded down, so the stamp a receiver
/// takes from it is never before the emit, saturated at [`AGE_MAX_US`].
#[must_use]
pub const fn age_bits(age_us: u64) -> u64
{
    let units = age_us >> AGE_UNIT_SHIFT;
    let field = if units > AGE_MASK { AGE_MASK } else { units };
    field << AGE_SHIFT
}

/// The age a [`STREAM_BYTES`] or [`STREAM_RECORD`] label carries, in
/// microseconds: how long before its send the message was emitted, a multiple
/// of 1024 µs, 0 for one sent as it was emitted. A receiver stamps the line
/// the message completes with its receipt time less this.
#[must_use]
pub const fn age_of(label: u64) -> u64
{
    ((label >> AGE_SHIFT) & AGE_MASK) << AGE_UNIT_SHIFT
}

/// `label` with its age field set to `age_us` microseconds ([`age_bits`]),
/// every other field kept.
#[must_use]
pub const fn with_age(label: u64, age_us: u64) -> u64
{
    (label & !(AGE_MASK << AGE_SHIFT)) | age_bits(age_us)
}

/// [`STREAM_BYTES`] and [`STREAM_RECORD`] label bit: the sender has
/// registered a display name ([`STREAM_REGISTER_NAME`]) on the cap it
/// sends on. logd answers a message carrying it, from a badge whose slot
/// holds no name, with [`NAME_UNKNOWN`] and consumes nothing: its table
/// lost the name, as a restarted logd's fresh table has
/// (`services/logd/docs/ipc-interface.md`
/// § `stream_labels::STREAM_REGISTER_NAME`). init-logd ignores it.
pub const SENDER_NAMED: u64 = 1 << 30;

// The fields are disjoint and lie below bit 48, so no stream label sets a
// bit of `gate::SHARED_LABELS` and a gate row can mask them all.
const _: () = {
    let id: u64 = 0xFFFF;
    let length = LENGTH_MASK << LENGTH_SHIFT;
    core::assert!(id & length == 0, "the length field overlaps the id");
    let level = LEVEL_MASK << LEVEL_SHIFT;
    core::assert!(
        (id | length) & level == 0,
        "the level field overlaps a field"
    );
    core::assert!(
        (id | length | level) & SENDER_NAMED == 0,
        "the named bit overlaps a field"
    );
    let age = AGE_MASK << AGE_SHIFT;
    let all = id | length | level | SENDER_NAMED;
    core::assert!(all & age == 0, "the age field overlaps a field");
    let all = all | age;
    core::assert!(
        all & crate::gate::SHARED_LABELS == 0,
        "a stream label field reaches bit 48"
    );
    core::assert!(
        LENGTH_MASK as usize >= crate::MSG_DATA_WORDS_MAX * 8,
        "the length field is too narrow for a payload"
    );
    core::assert!(
        AGE_MAX_US >= 134_000_000,
        "the age range is not about 134 s"
    );
};

/// Whether a [`STREAM_BYTES`] or [`STREAM_RECORD`] label carries
/// [`SENDER_NAMED`].
#[must_use]
pub const fn sender_named(label: u64) -> bool
{
    label & SENDER_NAMED != 0
}

/// [`STREAM_BYTES`] and [`STREAM_RECORD`] reply label: the message
/// carries [`SENDER_NAMED`] and the receiver holds no name for the
/// sender's badge, so it consumed nothing. The sender registers its name
/// again and sends the message once more without the bit.
pub const NAME_UNKNOWN: u64 = 2;
/// [`STREAM_BYTES`] and [`STREAM_RECORD`] reply label: the message would
/// take the sender's entries that logd's `hold` sink has not written past
/// the sender's window, so logd consumed nothing of it. `data[0]` is the
/// retry hint in milliseconds, 1 to logd's stall bound: the sender sleeps
/// it and sends the same message again
/// (`services/logd/docs/ipc-interface.md` § Hold window). init-logd answers it
/// to a sender past its console budget
/// (`services/logd/docs/handover-protocol.md` § Console budget).
pub const WINDOW_FULL: u64 = 3;
/// [`STREAM_BYTES`] and [`STREAM_RECORD`] reply label, on a crash report's
/// badge alone (`log_labels::crash_report_badge`): the report's process, or
/// its session, has ended, so logd consumed nothing of the message and
/// takes no later one. The crash service, which outlives the process it
/// reports, sends what it still owes on its own log cap. A message of any other
/// ended sender is dropped and answered as consumed
/// (`services/logd/docs/ipc-interface.md` § Crash reports). init-logd never
/// answers it.
pub const CRASH_REPORT_ENDED: u64 = 5;
/// Register (or update) the display name for the sender's log stream.
///
/// Payload: name bytes via `.bytes(0, name)` with byte length in the
/// label's length field ([`length_bits`]), same encoding as `STREAM_BYTES`. The mediator
/// looks up the slot for the sender's badge (delivered by the kernel
/// from the badged SEND cap) and stores the bytes as that slot's
/// display name, truncated to the mediator's per-slot buffer.
/// Init's bootstrap log thread and logd number each instance of a
/// display name, shown as `[name]` for the first and `[name#n]` for a
/// later one, and store a `#` in a registered name as `_`
/// (`services/logd/docs/sinks.md` § Display names;
/// `services/logd/docs/ipc-interface.md`
/// § `stream_labels::STREAM_REGISTER_NAME`). Both reply 0, or
/// [`NAME_REFUSED`].
pub const STREAM_REGISTER_NAME: u64 = 11;
/// [`STREAM_REGISTER_NAME`] reply label: the sender is of a session's origin
/// and the name is one a sender of the system's origin registered in this
/// logd instance, or the sender's badge is a crash report's
/// (`log_labels::CRASH_REPORT`), whose slot logd names itself, on any endpoint
/// and for any name; the slot keeps the name it had. init-logd, which serves
/// no session, answers it to a crash report's badge alone
/// (`services/logd/docs/sinks.md` § Display names;
/// `services/logd/docs/ipc-interface.md` § Crash reports).
pub const NAME_REFUSED: u64 = 4;

/// One log record: a message and its fields, framed apart
/// ([`crate::log_record`]). Payload: the record via `.bytes(0, record)`,
/// its byte length and its level in the label's fields, as on
/// [`STREAM_BYTES`]. A record is complete in its message, so it does not
/// join the sender's partial text line. The receiver replies
/// [`RECORD_ACCEPTED`], or [`RECORD_REJECTED`] for a payload that is not a
/// record, which it neither renders nor stores
/// (`services/logd/docs/ipc-interface.md`
/// § `stream_labels::STREAM_RECORD`).
pub const STREAM_RECORD: u64 = 15;
/// [`STREAM_RECORD`] reply label: the record was rendered and stored.
pub const RECORD_ACCEPTED: u64 = 0;
/// [`STREAM_RECORD`] reply label: the payload is not a record (its
/// length is over the limit or disagrees with the label, or
/// `log_record::Record::decode` refuses it).
pub const RECORD_REJECTED: u64 = 1;

/// The receiver's answer to a stream message, a [`STREAM_BYTES`], a
/// [`STREAM_RECORD`] or a [`STREAM_REGISTER_NAME`], as its sender reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamAnswer
{
    /// The receiver took the message (label 0, [`RECORD_ACCEPTED`]).
    Taken,
    /// The payload is not a record ([`RECORD_REJECTED`]).
    Rejected,
    /// The receiver holds no name for the sender ([`NAME_UNKNOWN`]).
    NameUnknown,
    /// The slot keeps the name it had ([`NAME_REFUSED`]).
    NameRefused,
    /// The sender's window is full ([`WINDOW_FULL`]).
    WindowFull
    {
        /// The retry hint in milliseconds, at least 1, so a sender that
        /// sleeps it does not spin whatever the receiver sent.
        retry_ms: u32,
    },
    /// The crash report's process or session has ended
    /// ([`CRASH_REPORT_ENDED`]).
    CrashReportEnded,
    /// The receiver's request gate refused the message
    /// ([`REQUEST_REFUSED`]), consuming nothing: it would refuse it again.
    Refused,
}

impl StreamAnswer
{
    /// Read the reply to the stream message sent with the label `sent`.
    ///
    /// # Errors
    ///
    /// [`Fault::Malformed`] for a reply that is no answer to that message: a
    /// label none of its answers has, one of another message's ([`NAME_UNKNOWN`]
    /// for a message without [`SENDER_NAMED`] among them), a count of data
    /// words its label does not carry, or a capability, which no answer
    /// carries. Every capability it delivered is deleted first.
    pub fn take(sent: u64, reply: &IpcMessage) -> Result<Self, Fault>
    {
        Self::take_with(sent, reply, reply::delete)
    }

    /// [`StreamAnswer::take`], deleting each capability with `delete`.
    pub(crate) fn take_with(
        sent: u64,
        reply: &IpcMessage,
        delete: impl FnMut(u64),
    ) -> Result<Self, Fault>
    {
        let reply = reply::capless_with(reply, delete)?;
        let id = sent & 0xFFFF;
        let line = id == STREAM_BYTES || id == STREAM_RECORD;
        match (reply.label, reply.words())
        {
            (RECORD_ACCEPTED, []) => Ok(Self::Taken),
            (RECORD_REJECTED, []) if id == STREAM_RECORD => Ok(Self::Rejected),
            (NAME_UNKNOWN, []) if line && sender_named(sent) => Ok(Self::NameUnknown),
            (NAME_REFUSED, []) if id == STREAM_REGISTER_NAME => Ok(Self::NameRefused),
            (WINDOW_FULL, &[hint]) if line => Ok(Self::WindowFull {
                retry_ms: u32::try_from(hint).unwrap_or(u32::MAX).max(1),
            }),
            (CRASH_REPORT_ENDED, []) if line => Ok(Self::CrashReportEnded),
            (REQUEST_REFUSED, &[code]) if Refusal::from_code(code).is_some() => Ok(Self::Refused),
            _ => Err(Fault::Malformed),
        }
    }
}

#[cfg(kani)]
mod proofs
{
    //! The contract of a stream label's fields (`crate::property`) on every
    //! label.

    use crate::property;

    /// Every label's level and named bit are read exactly. No loop.
    #[kani::proof]
    fn every_stream_label_is_read_exactly()
    {
        property::log::stream_label_holds(kani::any());
    }

    /// Every reply of up to 2 data words to a message of any label is read as
    /// its label, its words and the label sent say, and its capabilities are
    /// deleted. The longest loop walks the 4 capabilities, so an unwind bound
    /// of 5 covers it.
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_stream_answer_is_read_exactly()
    {
        property::log::stream_answer_holds(kani::any(), &property::any_message::<2>());
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use crate::IpcMessage;
    use crate::gate::REQUEST_REFUSED;
    use crate::reply::Fault;
    use crate::stream_labels::{self, StreamAnswer};

    // Defect caught: a capability on a log reply left in the sender's CSpace,
    // or its message then taken as answered.
    #[test]
    fn a_stream_answer_with_a_capability_is_malformed_and_the_capability_deleted()
    {
        for label in [0, stream_labels::NAME_UNKNOWN, 77]
        {
            let reply = IpcMessage::builder(label).cap(9).cap(10).build();
            let mut deleted = std::vec::Vec::new();
            let read = StreamAnswer::take_with(stream_labels::STREAM_BYTES, &reply, |cap| {
                deleted.push(cap);
            });
            assert_eq!(read, Err(Fault::Malformed));
            assert_eq!(deleted, [9, 10]);
        }
    }

    // Defect caught: an answer to another message taken as this one's, so a
    // receiver that answers NAME_UNKNOWN to a message without a name has it
    // sent again for ever; a label no answer has read as the message taken; or
    // a hint of 0 that has the sender spin.
    #[test]
    fn an_answer_is_read_against_the_message_it_answers()
    {
        use stream_labels::{
            CRASH_REPORT_ENDED, NAME_REFUSED, NAME_UNKNOWN, RECORD_REJECTED, SENDER_NAMED,
            STREAM_BYTES, STREAM_RECORD, STREAM_REGISTER_NAME, WINDOW_FULL,
        };
        let read = |sent: u64, label: u64, words: &[u64]| {
            let reply = IpcMessage::builder(label).words(0, words).build();
            StreamAnswer::take_with(sent, &reply, |_| {}).ok()
        };
        let full = |retry_ms| Some(StreamAnswer::WindowFull { retry_ms });
        for sent in [STREAM_BYTES, STREAM_RECORD]
        {
            assert_eq!(read(sent, 0, &[]), Some(StreamAnswer::Taken));
            assert_eq!(read(sent, 0, &[1]), None);
            assert_eq!(
                read(sent | SENDER_NAMED, NAME_UNKNOWN, &[]),
                Some(StreamAnswer::NameUnknown)
            );
            assert_eq!(read(sent, NAME_UNKNOWN, &[]), None);
            assert_eq!(read(sent, NAME_REFUSED, &[]), None);
            assert_eq!(
                read(sent, CRASH_REPORT_ENDED, &[]),
                Some(StreamAnswer::CrashReportEnded)
            );
            assert_eq!(read(sent, WINDOW_FULL, &[40]), full(40));
            assert_eq!(read(sent, WINDOW_FULL, &[0]), full(1));
            assert_eq!(read(sent, WINDOW_FULL, &[u64::MAX]), full(u32::MAX));
            assert_eq!(read(sent, WINDOW_FULL, &[]), None);
            assert_eq!(
                read(sent, REQUEST_REFUSED, &[1]),
                Some(StreamAnswer::Refused)
            );
            assert_eq!(read(sent, REQUEST_REFUSED, &[99]), None);
            assert_eq!(read(sent, 77, &[]), None);
        }
        assert_eq!(
            read(STREAM_RECORD, RECORD_REJECTED, &[]),
            Some(StreamAnswer::Rejected)
        );
        assert_eq!(read(STREAM_BYTES, RECORD_REJECTED, &[]), None);
        assert_eq!(
            read(STREAM_REGISTER_NAME, NAME_REFUSED, &[]),
            Some(StreamAnswer::NameRefused)
        );
        assert_eq!(read(STREAM_REGISTER_NAME, WINDOW_FULL, &[1]), None);
    }

    /// The eight levels, most severe first.
    const LEVELS: [u64; 8] = [
        stream_labels::LEVEL_EMERGENCY,
        stream_labels::LEVEL_ALERT,
        stream_labels::LEVEL_CRITICAL,
        stream_labels::LEVEL_ERROR,
        stream_labels::LEVEL_WARN,
        stream_labels::LEVEL_NOTICE,
        stream_labels::LEVEL_INFO,
        stream_labels::LEVEL_DEBUG,
    ];

    // Defect caught: a severity that reads back as another, emergency (0)
    // above all, which a field without the offset would confuse with a label
    // that gives no level.
    #[test]
    fn each_severity_reads_back_from_its_label()
    {
        use stream_labels::{STREAM_BYTES, length_bits, length_of, level_bits, level_of};
        for level in LEVELS
        {
            let label = STREAM_BYTES | length_bits(40) | level_bits(level);
            assert_eq!(level_of(label), level);
            // The level field leaves the id and the length intact.
            assert_eq!(label & 0xFFFF, STREAM_BYTES);
            assert_eq!(length_of(label), 40);
        }
    }

    // Defect caught: a label that gives no level, or an unassigned field,
    // read as emergency or as any level but informational.
    #[test]
    fn a_label_without_a_level_and_an_unassigned_field_read_as_info()
    {
        use stream_labels::{
            LEVEL_DEBUG, LEVEL_INFO, LEVEL_SHIFT, STREAM_BYTES, length_bits, level_bits, level_of,
            level_or_info,
        };
        assert_eq!(level_of(STREAM_BYTES | length_bits(40)), LEVEL_INFO);
        for field in 9..=15u64
        {
            assert_eq!(level_of(STREAM_BYTES | (field << LEVEL_SHIFT)), LEVEL_INFO);
        }
        // A code past debug is kept as info, and sent as no level.
        assert_eq!(level_or_info(LEVEL_DEBUG + 1), LEVEL_INFO);
        assert_eq!(level_or_info(LEVEL_DEBUG), LEVEL_DEBUG);
        assert_eq!(level_bits(LEVEL_DEBUG + 1), 0);
        assert_eq!(level_bits(u64::MAX), 0);
    }

    // Defect caught: a named-sender bit inside the id, length, or level field,
    // which would change a line's label, length, or level, or a full field
    // that reads as the bit.
    #[test]
    fn the_named_sender_bit_lies_outside_every_other_label_field()
    {
        use stream_labels::{
            LENGTH_MASK, LENGTH_SHIFT, LEVEL_MASK, LEVEL_SHIFT, LEVEL_WARN, SENDER_NAMED,
            STREAM_RECORD, length_bits, length_of, level_bits, level_of, sender_named,
        };
        let full = 0xFFFF | (LENGTH_MASK << LENGTH_SHIFT) | (LEVEL_MASK << LEVEL_SHIFT);
        assert!(!sender_named(full));
        assert_eq!(full & SENDER_NAMED, 0);
        let label = STREAM_RECORD | length_bits(37) | level_bits(LEVEL_WARN) | SENDER_NAMED;
        assert!(sender_named(label));
        assert_eq!(label & 0xFFFF, STREAM_RECORD);
        assert_eq!(length_of(label), 37);
        assert_eq!(level_of(label), LEVEL_WARN);
    }

    // Defect caught: a length past the field that wraps to a short length, or
    // spills into the level field; a payload of a full message that does not
    // fit; or a length rewrite that disturbs another field.
    #[test]
    fn the_length_reads_back_saturates_and_rewrites_alone()
    {
        use stream_labels::{
            LENGTH_MASK, LEVEL_DEBUG, SENDER_NAMED, STREAM_BYTES, age_bits, age_of, length_bits,
            length_of, level_bits, level_of, sender_named, with_length,
        };
        let most = crate::MSG_DATA_WORDS_MAX * 8;
        assert_eq!(length_of(length_bits(most)), most);
        assert_eq!(length_of(length_bits(0)), 0);
        for past in [LENGTH_MASK as usize + 1, 0x1_0000, usize::MAX]
        {
            assert_eq!(length_of(length_bits(past)), LENGTH_MASK as usize);
            assert_eq!(level_of(length_bits(past)), level_of(0));
        }
        let label = STREAM_BYTES
            | length_bits(300)
            | level_bits(LEVEL_DEBUG)
            | SENDER_NAMED
            | age_bits(9 << 10);
        let one = with_length(label, 1);
        assert_eq!(length_of(one), 1);
        assert_eq!(one & 0xFFFF, STREAM_BYTES);
        assert_eq!(level_of(one), LEVEL_DEBUG);
        assert!(sender_named(one));
        assert_eq!(age_of(one), 9 << 10);
    }

    // Defect caught: an age field that overlaps the id, length, level or
    // named bit, which would change what a receiver reads of a line; an age
    // that reads back larger than it was sent, stamping a line before its
    // emit; or one past the field that wraps to a small age rather than
    // saturating, stamping an old line as new.
    #[test]
    fn the_age_reads_back_saturates_and_leaves_every_other_field_intact()
    {
        use stream_labels::{
            AGE_MASK, AGE_MAX_US, LENGTH_MASK, LENGTH_SHIFT, LEVEL_MASK, LEVEL_SHIFT, LEVEL_WARN,
            SENDER_NAMED, STREAM_BYTES, age_bits, age_of, length_bits, length_of, level_bits,
            level_of, sender_named, with_age,
        };
        let full =
            0xFFFF | (LENGTH_MASK << LENGTH_SHIFT) | (LEVEL_MASK << LEVEL_SHIFT) | SENDER_NAMED;
        assert_eq!(age_of(full), 0);
        assert_eq!(full & age_bits(AGE_MAX_US), 0);
        for (sent, read) in [
            (0, 0),
            (1, 0),
            (1023, 0),
            (1024, 1024),
            (5_000_000, 4_999_168),
            (AGE_MAX_US, AGE_MAX_US),
        ]
        {
            let label = STREAM_BYTES
                | length_bits(40)
                | level_bits(LEVEL_WARN)
                | SENDER_NAMED
                | age_bits(sent);
            assert_eq!(age_of(label), read);
            assert!(age_of(label) <= sent);
            assert_eq!(label & 0xFFFF, STREAM_BYTES);
            assert_eq!(length_of(label), 40);
            assert_eq!(level_of(label), LEVEL_WARN);
            assert!(sender_named(label));
            assert_eq!(age_of(with_age(label, 0)), 0);
            assert_eq!(
                with_age(label, 0),
                label & !(AGE_MASK << stream_labels::AGE_SHIFT)
            );
        }
        assert_eq!(age_of(age_bits(AGE_MAX_US + 1024)), AGE_MAX_US);
        assert_eq!(age_of(age_bits(u64::MAX)), AGE_MAX_US);
    }

    // Defect caught: a label of any field values that sets a bit of the
    // gate's shared labels, which a gate row for the stream labels then
    // cannot mask (#1916): the oldest age above all.
    #[test]
    fn no_stream_label_reaches_the_shared_labels()
    {
        use stream_labels::{
            AGE_MAX_US, LEVEL_EMERGENCY, SENDER_NAMED, STREAM_REGISTER_NAME, age_bits, length_bits,
            level_bits,
        };
        let label = STREAM_REGISTER_NAME
            | length_bits(usize::MAX)
            | level_bits(LEVEL_EMERGENCY)
            | SENDER_NAMED
            | age_bits(u64::MAX);
        assert_eq!(label & crate::gate::SHARED_LABELS, 0);
        assert_eq!(label >> 48, 0);
        assert_eq!(age_bits(AGE_MAX_US) >> 48, 0);
    }
}
