// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/fs.rs

//! An fs driver's per-session endpoint: its request table, and its requests
//! and replies as they are read (`fs_labels`).

use super::Input;
use crate::gate;
use crate::{IpcMessage, fs_labels};

/// The checks of an fs driver's per-session endpoint on `input`.
pub(super) fn holds(input: &Input<'_>)
{
    input.gate_holds(&fs_labels::ENDPOINT_TABLE);
    fs_endpoint_requests_hold(input.message());
}

/// An fs driver's per-session endpoint requests and replies
/// (`services/fs/docs/fs-driver-protocol.md` § Per-session endpoints), on
/// `msg`: an un-badged request [`fs_labels::ENDPOINT_TABLE`] admits is read
/// by [`fs_labels::decode_endpoint`] with a nonzero key, or refused with one
/// of its two codes; what it reads, sent again as
/// [`fs_labels::endpoint_message`] builds it, is read back the same; and
/// [`fs_labels::endpoint_reply`] reads a reply as done exactly when it is
/// `SUCCESS` with no data word and no cap, and as refused exactly when its
/// label is one of [`fs_labels::ENDPOINT_REFUSALS`] with neither.
pub(crate) fn fs_endpoint_requests_hold(msg: &IpcMessage)
{
    fs_endpoint_request_reads_back(msg);
    fs_endpoint_reply_reads_what_it_carries(msg);
}

/// [`fs_endpoint_requests_hold`]'s first part: a request the table admits
/// is read back as it was built, or refused with one of the decoder's codes.
pub(crate) fn fs_endpoint_request_reads_back(msg: &IpcMessage)
{
    use fs_labels::{ENDPOINT_TABLE, decode_endpoint, endpoint_message};
    let Some(request) = fs_endpoint_request_decodes(msg)
    else
    {
        return;
    };
    let sent = endpoint_message(&request);
    assert!(
        sent.label == msg.label && sent.caps() == msg.caps(),
        "a per-session endpoint request was built with another label or other caps"
    );
    let again = gate::gate_with(&ENDPOINT_TABLE, &sent, |_| {})
        .ok()
        .and_then(|admitted| decode_endpoint(&admitted).ok());
    assert!(
        again == Some(request),
        "a per-session endpoint request was not read back as it was built"
    );
}

/// An un-badged request on `msg` that the per-session endpoint table admits
/// is read with a nonzero key, or refused with one of the decoder's codes:
/// the read, when there is one.
pub(crate) fn fs_endpoint_request_decodes(msg: &IpcMessage) -> Option<fs_labels::EndpointRequest>
{
    use fs_labels::{ENDPOINT_TABLE, EndpointRequest, decode_endpoint};
    let msg = IpcMessage { badge: 0, ..*msg };
    let admitted = gate::gate_with(&ENDPOINT_TABLE, &msg, |_| {}).ok()?;
    match decode_endpoint(&admitted)
    {
        Ok(request) =>
        {
            let (EndpointRequest::Add { key, .. } | EndpointRequest::End { key }) = request;
            assert!(
                key != 0 && key == msg.word(1),
                "a per-session endpoint request was read with another key"
            );
            assert!(
                msg.word(0) == u64::from(crate::FS_LABELS_VERSION),
                "a per-session endpoint request of another version was read"
            );
            Some(request)
        }
        Err(code) =>
        {
            assert!(
                matches!(
                    code,
                    crate::fs_errors::LABEL_VERSION_MISMATCH | crate::fs_errors::INVALID_ARGUMENT
                ),
                "a per-session endpoint request was refused with another code"
            );
            None
        }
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
