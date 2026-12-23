// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/session/src/refusal.rs

//! The reply label of a request on an anchor that vfsd refuses itself,
//! rather than relay the driver's answer.

use ipc::{fs_errors, ns_labels};
use namespace_protocol::NsError;

/// The reply label that tells the sender of a request labelled `request`
/// of `error`: a namespace request (`NS_*`) is answered in `NsError`'s codes,
/// and any other, a filesystem request, in `fs_errors`, since each client
/// reads the codes of the protocol it spoke and the two number spaces differ.
/// An `OutOfResources` is a bound, so a filesystem request reads it as
/// `TOO_MANY_OPEN`, and an error vfsd refuses no filesystem request with as
/// `IO_ERROR`.
#[must_use]
pub const fn refusal_label(request: u64, error: NsError) -> u64
{
    if matches!(
        request & 0xFFFF,
        ns_labels::NS_LOOKUP | ns_labels::NS_FORWARD | ns_labels::NS_STAT | ns_labels::NS_READDIR
    )
    {
        return error.as_label();
    }
    match error
    {
        NsError::NotFound => fs_errors::NOT_FOUND,
        NsError::PermissionDenied => fs_errors::PERMISSION_DENIED,
        NsError::OutOfResources => fs_errors::TOO_MANY_OPEN,
        NsError::IoError
        | NsError::NotADirectory
        | NsError::IsADirectory
        | NsError::InvalidName
        | NsError::InvalidOffset
        | NsError::InvalidMemoryCap
        | NsError::InvalidCookie
        | NsError::Evicted
        | NsError::NotSupported
        | NsError::Busy => fs_errors::IO_ERROR,
    }
}

#[cfg(test)]
mod tests
{
    use ipc::fs_labels;

    use super::*;

    // Defect caught: a filesystem request refused in the namespace codes,
    // which its client reads as another failure (`PermissionDenied` as an I/O
    // error, `IoError` as a full volume).
    #[test]
    fn a_refusal_is_in_the_codes_of_the_request_s_protocol()
    {
        // The name length lies above the opcode.
        let lookup = ns_labels::NS_LOOKUP | (5 << 16);
        let create = fs_labels::FS_CREATE | (5 << 16);
        for (error, code) in [
            (NsError::NotFound, fs_errors::NOT_FOUND),
            (NsError::PermissionDenied, fs_errors::PERMISSION_DENIED),
            (NsError::OutOfResources, fs_errors::TOO_MANY_OPEN),
            (NsError::IoError, fs_errors::IO_ERROR),
            (NsError::Busy, fs_errors::IO_ERROR),
        ]
        {
            assert_eq!(refusal_label(lookup, error), error.as_label());
            assert_eq!(refusal_label(create, error), code);
        }
        for label in [
            ns_labels::NS_FORWARD,
            ns_labels::NS_STAT,
            ns_labels::NS_READDIR,
        ]
        {
            assert_eq!(
                refusal_label(label, NsError::IoError),
                NsError::IoError.as_label()
            );
        }
    }
}
