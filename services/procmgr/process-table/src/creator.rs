// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/creator.rs

//! The checks of a `CONFIGURE_CREATOR` request
//! (`services/procmgr/docs/ipc-interface.md` § Label 37), which installs a
//! creator endpoint on a created, not yet started child whose create carried
//! none. A child takes its creator endpoint from the create's cap[1] or from
//! this request, never both, so the handler refuses a child that holds one.
//! And the protocol a create's own cap[1] serves ([`create_rounds`]).

use ipc::{procmgr_errors, procmgr_labels};
use process_abi::{CREATOR_ROUNDS_NAMED, CREATOR_ROUNDS_OWN};

/// What the request carries: `cap` its cap[0] (0 when absent), `send`
/// whether that cap is an endpoint capability with the `SEND` right, and
/// `protocol` its `data[0]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreatorRequest
{
    /// cap[0]; 0 when the request carries no cap.
    pub cap: u64,
    /// Whether cap[0] is an endpoint capability holding `SEND`.
    pub send: bool,
    /// data[0]: the rounds protocol the creator serves.
    pub protocol: u64,
}

/// The child the request names, when one does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreatorTarget
{
    /// Whether `START_PROCESS` started it.
    pub started: bool,
    /// Whether its `ProcessInfo` already names a creator endpoint, from its
    /// create or an earlier `CONFIGURE_CREATOR`.
    pub has_creator: bool,
    /// Whether a `procmgr_labels::CREATE_RESTORE` create made it: it resumes
    /// past the startup that reads `ProcessInfo.creator_rounds`, on the
    /// protocol its checkpoint records.
    pub restored: bool,
}

/// The value `ProcessInfo.creator_rounds` takes for a well-formed request.
///
/// # Errors
/// `INVALID_ARGUMENT` when the request carries no cap, a cap that is not an
/// endpoint SEND, or a protocol other than `CREATOR_ROUNDS_OWN` and
/// `CREATOR_ROUNDS_NAMED`.
pub fn check_request(request: CreatorRequest) -> Result<u32, u64>
{
    if request.cap == 0 || !request.send
    {
        return Err(procmgr_errors::INVALID_ARGUMENT);
    }
    match u32::try_from(request.protocol)
    {
        Ok(rounds @ (CREATOR_ROUNDS_OWN | CREATOR_ROUNDS_NAMED)) => Ok(rounds),
        _ => Err(procmgr_errors::INVALID_ARGUMENT),
    }
}

/// Whether an endpoint that serves the protocol `rounds`
/// ([`check_request`]) may be installed on `target`.
///
/// # Errors
/// `INVALID_BADGE` when no child is named, `ALREADY_STARTED` once it
/// runs, and `INVALID_ARGUMENT` when it holds a creator endpoint, or when
/// `rounds` is `CREATOR_ROUNDS_NAMED` and it is a restore, which a create
/// is refused too ([`create_rounds`]).
pub fn check_target(target: Option<CreatorTarget>, rounds: u32) -> Result<(), u64>
{
    let target = target.ok_or(procmgr_errors::INVALID_BADGE)?;
    if target.started
    {
        return Err(procmgr_errors::ALREADY_STARTED);
    }
    if target.has_creator || (target.restored && rounds == CREATOR_ROUNDS_NAMED)
    {
        return Err(procmgr_errors::INVALID_ARGUMENT);
    }
    Ok(())
}

/// The value `ProcessInfo.creator_rounds` takes for a create labelled
/// `label` whose request carries the creator endpoint `endpoint`, `0` for
/// none:
/// `CREATOR_ROUNDS_NAMED` under `procmgr_labels::CREATE_CREATOR_NAMED`,
/// `CREATOR_ROUNDS_OWN` otherwise.
///
/// # Errors
/// `INVALID_ARGUMENT` for the flag on a create without a creator endpoint,
/// whose child would wait for rounds on nothing, or with
/// `procmgr_labels::CREATE_RESTORE`, whose child resumes past the startup
/// that reads its rounds.
pub fn create_rounds(label: u64, endpoint: u64) -> Result<u32, u64>
{
    if label & procmgr_labels::CREATE_CREATOR_NAMED == 0
    {
        return Ok(CREATOR_ROUNDS_OWN);
    }
    if endpoint == 0 || label & procmgr_labels::CREATE_RESTORE != 0
    {
        return Err(procmgr_errors::INVALID_ARGUMENT);
    }
    Ok(CREATOR_ROUNDS_NAMED)
}

/// Proves the protocols a request and a create's label give a creator
/// endpoint (`property::creator_rounds_hold`).
#[cfg(kani)]
mod proofs
{
    /// Every protocol word, cap and label, with or without the send right. The
    /// one loop takes the two values of the right, so no unwind bound is
    /// needed.
    #[kani::proof]
    fn every_creator_endpoint_takes_the_rounds_its_request_gives()
    {
        crate::property::creator_rounds_hold(kani::any(), kani::any(), kani::any());
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    const GOOD: CreatorRequest = CreatorRequest {
        cap: 9,
        send: true,
        protocol: CREATOR_ROUNDS_NAMED as u64,
    };

    const FRESH: CreatorTarget = CreatorTarget {
        started: false,
        has_creator: false,
        restored: false,
    };

    // Defect guarded: a creator endpoint installed from a missing cap, from a
    // cap a child cannot send its bootstrap request on, or under a protocol
    // its runtime does not know, so it asks on nothing or reads rounds it
    // cannot decode.
    #[test]
    fn a_request_needs_an_endpoint_send_and_a_known_protocol()
    {
        assert_eq!(check_request(GOOD), Ok(CREATOR_ROUNDS_NAMED));
        assert_eq!(
            check_request(CreatorRequest {
                protocol: u64::from(CREATOR_ROUNDS_OWN),
                ..GOOD
            }),
            Ok(CREATOR_ROUNDS_OWN)
        );
        for bad in [
            CreatorRequest { cap: 0, ..GOOD },
            CreatorRequest {
                send: false,
                ..GOOD
            },
            CreatorRequest {
                protocol: 2,
                ..GOOD
            },
            CreatorRequest {
                protocol: u64::from(CREATOR_ROUNDS_NAMED) | (1 << 32),
                ..GOOD
            },
        ]
        {
            assert_eq!(
                check_request(bad),
                Err(procmgr_errors::INVALID_ARGUMENT),
                "{bad:?}"
            );
        }
    }

    // Defect guarded: a create's endpoint read under the protocol its label
    // did not name, or the named flag honoured on a create whose child takes
    // no rounds from it: one with no endpoint, or a restore.
    #[test]
    fn a_create_names_its_endpoint_rounds_only_with_an_endpoint_and_no_restore()
    {
        use procmgr_labels::{CREATE_CREATOR_NAMED, CREATE_FROM_FILE, CREATE_RESTORE};
        assert_eq!(create_rounds(CREATE_FROM_FILE, 9), Ok(CREATOR_ROUNDS_OWN));
        assert_eq!(create_rounds(CREATE_FROM_FILE, 0), Ok(CREATOR_ROUNDS_OWN));
        assert_eq!(
            create_rounds(CREATE_FROM_FILE | CREATE_CREATOR_NAMED, 9),
            Ok(CREATOR_ROUNDS_NAMED)
        );
        for bad in [
            (CREATE_FROM_FILE | CREATE_CREATOR_NAMED, 0),
            (CREATE_FROM_FILE | CREATE_CREATOR_NAMED | CREATE_RESTORE, 9),
        ]
        {
            assert_eq!(
                create_rounds(bad.0, bad.1),
                Err(procmgr_errors::INVALID_ARGUMENT),
                "{bad:?}"
            );
        }
    }

    // Defect guarded: an endpoint installed on a process the handle does not
    // name, on a running child whose runtime has read its `ProcessInfo`, or
    // over the creator endpoint its create carried, so the child holds two; or
    // the named protocol recorded for a restored child, which never reads it,
    // so its creator waits to serve rounds nothing asks for.
    #[test]
    fn a_target_is_a_named_unstarted_child_without_a_creator()
    {
        let restored = CreatorTarget {
            restored: true,
            ..FRESH
        };
        for rounds in [CREATOR_ROUNDS_OWN, CREATOR_ROUNDS_NAMED]
        {
            assert_eq!(check_target(Some(FRESH), rounds), Ok(()));
            assert_eq!(
                check_target(None, rounds),
                Err(procmgr_errors::INVALID_BADGE)
            );
            assert_eq!(
                check_target(
                    Some(CreatorTarget {
                        started: true,
                        ..restored
                    }),
                    rounds
                ),
                Err(procmgr_errors::ALREADY_STARTED)
            );
            assert_eq!(
                check_target(
                    Some(CreatorTarget {
                        has_creator: true,
                        ..FRESH
                    }),
                    rounds
                ),
                Err(procmgr_errors::INVALID_ARGUMENT)
            );
        }
        assert_eq!(check_target(Some(restored), CREATOR_ROUNDS_OWN), Ok(()));
        assert_eq!(
            check_target(Some(restored), CREATOR_ROUNDS_NAMED),
            Err(procmgr_errors::INVALID_ARGUMENT)
        );
    }
}
