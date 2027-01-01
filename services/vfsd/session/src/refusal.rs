// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/session/src/refusal.rs

//! The reply label of a request on an anchor that vfsd refuses itself,
//! rather than relay the driver's answer, and of an `OWNER_ROOT` whose
//! directory was not reached.

use ipc::{fs_errors, ns_labels, vfsd_errors};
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
        | NsError::Busy
        | NsError::Held => fs_errors::IO_ERROR,
    }
}

/// The error vfsd takes a driver's answer `error` for. `Held` is vfsd's own word,
/// for a request it gives up to keep a thread free, which a session minter reads
/// as `BUSY` and sends again ([`directory_refusal`]), so a driver that answers it
/// has answered as the protocol does not allow: `IoError`.
#[must_use]
pub const fn driver_error(error: NsError) -> NsError
{
    if matches!(error, NsError::Held)
    {
        NsError::IoError
    }
    else
    {
        error
    }
}

/// The code of an `OWNER_ROOT` for which a step in the owner's directories
/// ended with `error`: `BUSY`, on which the minter sends it again, for one given
/// up to keep a thread free while a sleep holds the disks, and `IO_ERROR` for
/// any other.
#[must_use]
pub const fn directory_refusal(error: NsError) -> u64
{
    match error
    {
        NsError::Held => vfsd_errors::BUSY,
        NsError::NotFound
        | NsError::PermissionDenied
        | NsError::OutOfResources
        | NsError::IoError
        | NsError::NotADirectory
        | NsError::IsADirectory
        | NsError::InvalidName
        | NsError::InvalidOffset
        | NsError::InvalidMemoryCap
        | NsError::InvalidCookie
        | NsError::Evicted
        | NsError::NotSupported
        | NsError::Busy => vfsd_errors::IO_ERROR,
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
            (NsError::Held, fs_errors::IO_ERROR),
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

    // Defect caught: a driver whose own `Held` reaches the minter as `BUSY`, so
    // that the open of an owner's session waits on it as on a sleep.
    #[test]
    fn a_driver_s_held_is_a_failure_and_not_a_sleep()
    {
        assert_eq!(driver_error(NsError::Held), NsError::IoError);
        assert_eq!(
            directory_refusal(driver_error(NsError::Held)),
            vfsd_errors::IO_ERROR
        );
        for error in [NsError::NotFound, NsError::Busy, NsError::OutOfResources]
        {
            assert_eq!(driver_error(error), error);
        }
    }

    // Defect caught: an owner's root given up for a sleep that reads as a failed
    // driver, which ends the open of the owner's session, or a failed driver that
    // reads as a sleep, which the minter asks again without end.
    #[test]
    fn only_a_request_given_up_for_a_sleep_is_to_be_sent_again()
    {
        assert_eq!(directory_refusal(NsError::Held), vfsd_errors::BUSY);
        for error in [NsError::IoError, NsError::Busy, NsError::OutOfResources]
        {
            assert_eq!(directory_refusal(error), vfsd_errors::IO_ERROR);
        }
    }
}
