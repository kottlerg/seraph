// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fixtures/service-modes/src/initflood.rs

//! The log-flood test fixture: a service that floods init-logd through its
//! log endpoint while real-logd takes the log service over
//! (services/fixtures/service-modes/README.md#initflood).
//!
//! Its [`BLANK_THREADS`] threads send messages of blank lines, and its
//! [`ESCAPE_THREADS`] threads messages of one line of control characters,
//! each the next one as soon as the last is answered, a refusal included. The
//! fixture registers no display name and says in every message that it did
//! (`ipc::stream_labels::SENDER_NAMED`): init-logd takes such a message, and
//! real-logd answers it `NAME_UNKNOWN`, which is how a thread learns that
//! real-logd serves the endpoint, and stops. The fixture then logs what
//! init-logd answered and in what time, which svctest's `logd_handover` phase
//! reads, and exits.

use std::time::{Duration, Instant};

use ipc::IpcMessage;
use ipc::stream_labels::{
    LEVEL_INFO, NAME_UNKNOWN, SENDER_NAMED, STREAM_BYTES, WINDOW_FULL, length_bits, level_bits,
};

/// Threads that send blank lines, which cost init-logd's history nothing.
const BLANK_THREADS: usize = 12;

/// Threads that send a line of control characters, which the console shows
/// escaped, at several bytes each.
const ESCAPE_THREADS: usize = 4;

/// Bytes of one message: as many as a `STREAM_BYTES` message carries.
const MESSAGE_BYTES: usize = syscall_abi::MSG_DATA_WORDS_MAX * 8;

/// How long the fixture floods for real-logd to serve the endpoint. A handover
/// takes well under a second; one that has not come by then has failed, and
/// the flood would slow the rest of the run.
const FLOOD_MS: u64 = 60_000;

/// What one thread's messages were answered.
#[derive(Clone, Copy, Default)]
struct Answers
{
    /// Messages init-logd took.
    taken: u64,
    /// Those of them that are a line of control characters.
    escapes: u64,
    /// Messages it refused `WINDOW_FULL`.
    refused: u64,
    /// Whether real-logd answered the last one.
    handed_over: bool,
}

impl Answers
{
    /// The answers of both together.
    fn and(self, other: Self) -> Self
    {
        Self {
            taken: self.taken.saturating_add(other.taken),
            escapes: self.escapes.saturating_add(other.escapes),
            refused: self.refused.saturating_add(other.refused),
            handed_over: self.handed_over && other.handed_over,
        }
    }
}

pub fn main()
{
    take_round();
    let mut blank = [b'\n'; MESSAGE_BYTES];
    let mut escapes = [1u8; MESSAGE_BYTES];
    if let (Some(first), Some(last)) = (blank.first_mut(), escapes.last_mut())
    {
        // The blank lines follow one character, so the message is no empty one.
        *first = b'.';
        *last = b'\n';
    }
    let (blank, escapes) = (&blank, &escapes);
    let start = Instant::now();
    let all = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..BLANK_THREADS)
            .map(|_| scope.spawn(move || flood(blank)))
            .chain((0..ESCAPE_THREADS).map(|_| {
                scope.spawn(move || {
                    let seen = flood(escapes);
                    Answers {
                        escapes: seen.taken,
                        ..seen
                    }
                })
            }))
            .collect();
        threads
            .into_iter()
            .map(|t| t.join().unwrap_or_default())
            .fold(
                Answers {
                    handed_over: true,
                    ..Answers::default()
                },
                Answers::and,
            )
    });
    // From before the first message to after the last answer, so no message was
    // taken outside it.
    let us = start.elapsed().as_micros();
    std::os::seraph::log::register_name(b"initflood");
    if all.handed_over
    {
        std::os::seraph::log!(
            "flooded init-logd until the handover: taken={} escapes={} refused={} us={us}",
            all.taken,
            all.escapes,
            all.refused
        );
    }
    else
    {
        std::os::seraph::log!(
            error: "no handover within {FLOOD_MS} ms: taken={} escapes={} refused={} us={us}",
            all.taken,
            all.escapes,
            all.refused
        );
    }
}

/// Take the bootstrap round svcmgr serves a recipe that provides a name, and
/// drop the service endpoint it carries, on which nothing calls.
fn take_round()
{
    let info = std::os::seraph::startup_info();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is this thread's registered IPC buffer page.
    let round = unsafe { ipc::bootstrap::request_slots::<1>(info.creator_endpoint, ipc_buf) };
    if let Ok([endpoint]) = round
    {
        let _ = syscall::cap_delete(endpoint);
    }
}

/// Send `text` again and again until real-logd answers, a call fails, or
/// [`FLOOD_MS`] has passed.
fn flood(text: &[u8; MESSAGE_BYTES]) -> Answers
{
    let cap = std::os::seraph::log::acquire();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let label = STREAM_BYTES | SENDER_NAMED | length_bits(text.len()) | level_bits(LEVEL_INFO);
    let msg = IpcMessage::builder(label).bytes(0, text).build();
    let mut seen = Answers::default();
    let start = Instant::now();
    loop
    {
        let left = Duration::from_millis(FLOOD_MS).saturating_sub(start.elapsed());
        let Ok(bound @ 1..) = u32::try_from(left.as_millis())
        else
        {
            return seen;
        };
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        match unsafe { ipc::ipc_call_timeout(cap, &msg, ipc_buf, bound) }
        {
            Ok(reply) if reply.label == 0 => seen.taken = seen.taken.saturating_add(1),
            Ok(reply) if reply.label == WINDOW_FULL =>
            {
                seen.refused = seen.refused.saturating_add(1);
            }
            Ok(reply) if reply.label == NAME_UNKNOWN =>
            {
                seen.handed_over = true;
                return seen;
            }
            _ => return seen,
        }
    }
}
