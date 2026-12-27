// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/fs.rs

//! An fs driver's per-session endpoint requests and replies, and its replies to
//! a client's reads, as they are read (`fs_labels`). The table that admits the
//! requests a driver serves is `namespace_protocol::driver::TABLE`, which that
//! crate's property checks.

use super::Input;
use crate::{IpcMessage, fs_labels};

/// The checks of an fs driver's per-session endpoint and of its replies to
/// reads on `input`.
pub(super) fn holds(input: &Input<'_>)
{
    fs_endpoint_requests_hold(input.message());
    fs_unmount_reply_reads_what_it_carries(input.message());
    fs_read_reply_reads_what_it_carries(input.message(), usize::from(input.shape_pair(2)));
    for cookie in [input.shape(), input.datum(1)]
    {
        fs_read_memory_reply_reads_what_it_carries(input.message(), cookie);
    }
}

/// An fs driver's per-session endpoint requests and replies
/// (`services/fs/docs/fs-driver-protocol.md` § Per-session endpoints), on
/// `msg`: a request is read by [`fs_labels::decode_endpoint`] with its
/// nonzero first word as the key and, for an add, its two caps, or refused
/// `INVALID_ARGUMENT`; what it reads, sent again as
/// [`fs_labels::endpoint_message`] builds it, is read back the same; and
/// [`fs_labels::endpoint_reply`] reads a reply as done exactly when it is
/// `SUCCESS` with no data word and no cap, and as refused exactly when its
/// label is one of [`fs_labels::ENDPOINT_REFUSALS`] with neither.
pub(crate) fn fs_endpoint_requests_hold(msg: &IpcMessage)
{
    fs_endpoint_request_reads_back(msg);
    fs_endpoint_reply_reads_what_it_carries(msg);
}

/// [`fs_endpoint_requests_hold`]'s first part: a request is read as it was
/// sent, or refused, and is read back as it was built.
pub(crate) fn fs_endpoint_request_reads_back(msg: &IpcMessage)
{
    use fs_labels::{EndpointOp, EndpointRequest, decode_endpoint, endpoint_message};
    for op in [EndpointOp::Add, EndpointOp::End]
    {
        let key = super::word_of(msg, 0);
        let expected = match (op, msg.caps())
        {
            _ if key == 0 => None,
            (EndpointOp::Add, &[receive, send]) =>
            {
                Some(EndpointRequest::Add { key, receive, send })
            }
            (EndpointOp::Add, _) => None,
            (EndpointOp::End, _) => Some(EndpointRequest::End { key }),
        };
        let got = decode_endpoint(op, msg.words(), msg.caps());
        assert!(
            got == expected.ok_or(crate::fs_errors::INVALID_ARGUMENT),
            "a per-session endpoint request was misread"
        );
        let Ok(request) = got
        else
        {
            continue;
        };
        let sent = endpoint_message(&request);
        let label = match op
        {
            EndpointOp::Add => fs_labels::FS_ADD_SESSION_ENDPOINT,
            EndpointOp::End => fs_labels::FS_END_SESSION_ENDPOINT,
        };
        assert!(
            sent.label == label
                && sent.word_count() == 1
                && decode_endpoint(op, sent.words(), sent.caps()) == Ok(request),
            "a per-session endpoint request was not read back as it was built"
        );
    }
}

/// [`fs_endpoint_requests_hold`]'s second part: `msg` read as a driver's
/// reply to a per-session endpoint request is done, refused or failed by its
/// label, its data words and its caps alone.
pub(crate) fn fs_endpoint_reply_reads_what_it_carries(msg: &IpcMessage)
{
    use fs_labels::{ENDPOINT_REFUSALS, EndpointReply, endpoint_reply};
    let bare = msg.word_count() == 0 && msg.caps().is_empty();
    let expected = if !bare
    {
        None
    }
    else if msg.label == crate::fs_errors::SUCCESS
    {
        Some(EndpointReply::Done)
    }
    else if ENDPOINT_REFUSALS.contains(&msg.label)
    {
        Some(EndpointReply::Refused(msg.label))
    }
    else
    {
        None
    };
    assert!(
        endpoint_reply(msg) == expected,
        "a driver's per-session endpoint reply was read as other than it carries"
    );
}

/// `msg` read as a driver's reply to an unmount is done exactly when it is
/// `SUCCESS` with no data word and no cap, busy with its one data word
/// exactly when it is `BUSY` with one and no cap, and nothing else otherwise.
pub(crate) fn fs_unmount_reply_reads_what_it_carries(msg: &IpcMessage)
{
    use fs_labels::{UnmountReply, unmount_reply};
    let shape = (msg.word_count(), msg.caps().len());
    let expected = if msg.label == crate::fs_errors::SUCCESS && shape == (0, 0)
    {
        Some(UnmountReply::Done)
    }
    else if msg.label == crate::fs_errors::BUSY && shape == (1, 0)
    {
        Some(UnmountReply::Busy(msg.word(0)))
    }
    else
    {
        None
    };
    assert!(
        unmount_reply(msg) == expected,
        "a driver's unmount reply was read as other than it carries"
    );
}

/// `msg` read as a driver's reply to an `FS_READ` of `asked` bytes gives the
/// bytes after its first word, as many as that word counts, exactly when it is
/// `SUCCESS` with no cap, counts at most `asked`, and has just the words they
/// fill after it; nothing otherwise.
pub(crate) fn fs_read_reply_reads_what_it_carries(msg: &IpcMessage, asked: usize)
{
    let count = super::word_of(msg, 0);
    let filled = (msg.word_count() as u64)
        .saturating_sub(1)
        .saturating_mul(8);
    let whole = msg.label == crate::fs_errors::SUCCESS
        && msg.caps().is_empty()
        && msg.word_count() != 0
        && count <= asked as u64
        && filled.checked_sub(count).is_some_and(|padding| padding < 8);
    match fs_labels::read_reply(msg, asked)
    {
        Some(bytes) => assert!(
            whole
                && bytes.len() as u64 == count
                && msg.data_bytes().get(8..bytes.len().saturating_add(8)) == Some(bytes),
            "a read reply was read as other than it carries"
        ),
        None => assert!(!whole, "a whole read reply was refused"),
    }
}

/// `msg` read as a driver's reply to an `FS_READ_MEMORY` under `cookie` is an
/// end exactly when it is `SUCCESS` with the words 0 and `cookie` and no cap, a
/// page with its cap, offset and count exactly when it is `SUCCESS` with a
/// count of at least 1, `cookie`, an offset the count reaches from to the
/// page's end at most, and one cap, and nothing otherwise.
pub(crate) fn fs_read_memory_reply_reads_what_it_carries(msg: &IpcMessage, cookie: u64)
{
    use fs_labels::{MemoryRead, read_memory_reply};
    let shape = (msg.word_count(), msg.caps().len());
    let word = |at| super::word_of(msg, at);
    let (count, offset) = (word(0), word(2));
    let taken = msg.label == crate::fs_errors::SUCCESS && word(1) == cookie;
    let in_page = count != 0 && offset.checked_add(count).is_some_and(|end| end <= 4096);
    match read_memory_reply(msg, cookie)
    {
        Some(MemoryRead::End) => assert!(
            taken && shape == (2, 0) && count == 0,
            "a memory read's reply was read as an end it is not"
        ),
        Some(MemoryRead::Page { cap, at, len }) => assert!(
            taken
                && shape == (3, 1)
                && in_page
                && msg.caps().first() == Some(&cap)
                && at as u64 == offset
                && len as u64 == count,
            "a memory read's page was read as other than it carries"
        ),
        None => assert!(
            !(taken && (shape == (2, 0) && count == 0 || shape == (3, 1) && in_page)),
            "a whole memory read's reply was refused"
        ),
    }
}

#[cfg(test)]
mod tests
{
    use super::super::seeds::seed_messages;
    use crate::fs_labels::{
        EndpointOp, FS_ADD_SESSION_ENDPOINT, FS_END_SESSION_ENDPOINT, decode_endpoint,
    };

    // Defect caught: seeds that no longer reach a whole add and a whole end, so
    // the search starts from neither request past the decoder's refusal.
    #[test]
    fn the_seeds_reach_an_add_and_an_end()
    {
        for (op, label) in [
            (EndpointOp::Add, FS_ADD_SESSION_ENDPOINT),
            (EndpointOp::End, FS_END_SESSION_ENDPOINT),
        ]
        {
            assert!(
                seed_messages().iter().any(|(msg, _)| msg.label == label
                    && msg.word_count() == 1
                    && decode_endpoint(op, msg.words(), msg.caps()).is_ok()),
                "no seed is a whole {op:?}"
            );
        }
    }
}
