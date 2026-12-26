// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/fs.rs

//! An fs driver's per-session endpoint requests and replies as they are read
//! (`fs_labels`), and the gate of the release endpoint a process serves a
//! driver on (`fs_release::TABLE`). The table that admits the requests a driver
//! serves is `namespace_protocol::driver::TABLE`, which that crate's property
//! checks.

use super::Input;
use crate::{IpcMessage, fs_labels, fs_release};

/// The checks of an fs driver's per-session endpoint and of a process's
/// release endpoint on `input`.
pub(super) fn holds(input: &Input<'_>)
{
    input.gate_holds(&fs_release::TABLE);
    fs_endpoint_requests_hold(input.message());
    fs_unmount_reply_reads_what_it_carries(input.message());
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

#[cfg(test)]
mod tests
{
    use super::super::seeds::{reach, seed_messages};
    use crate::fs_labels::{
        EndpointOp, FS_ADD_SESSION_ENDPOINT, FS_END_SESSION_ENDPOINT, decode_endpoint,
    };

    // Defect caught: no seed that reaches the release endpoint's row, so the
    // search starts from no input its gate admits.
    #[test]
    fn a_seed_reaches_the_release_row()
    {
        assert!(reach(&crate::fs_release::TABLE));
    }

    // Defect caught: seeds that no longer reach a whole add and a whole end,
    // so the search starts from neither request past the decoder's refusal.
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
