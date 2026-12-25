// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/apps/src/serve.rs

//! What the app-tree endpoint does with each request the fs-driver request
//! gate admits (`namespace_protocol::driver::TABLE`): an app tree is
//! read-only, so every operation that would change a tree or mount one is
//! refused `PERMISSION_DENIED` whatever cap carries it, before any handler
//! sees it ([`action`]).
//!
//! The node caps the endpoint mints carry no right a change needs
//! (services/viewd/docs/apps.md § Rights), so the gate refuses such a request
//! first; the refusal here holds whatever rights a cap carries.

use ipc::fs_errors;
#[cfg(any(test, kani))]
use ipc::fs_labels::EndpointOp;
use namespace_protocol::NodeOp;
use namespace_protocol::driver::{DriverOp, Holder};

/// The cap an admitted request came on (`namespace_protocol::driver::Holder`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held
{
    /// A node cap.
    Node,
    /// An open cap.
    Open,
    /// The un-badged SEND, which no copy of the endpoint carries.
    Service,
}

impl Held
{
    /// The cap `holder` names.
    #[must_use]
    pub const fn of(holder: &Holder) -> Self
    {
        match holder
        {
            Holder::Node(..) => Self::Node,
            Holder::Open(..) => Self::Open,
            Holder::Service => Self::Service,
        }
    }
}

/// What the endpoint does with an admitted request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action
{
    /// `NS_LOOKUP`, `NS_STAT`, `NS_READDIR` or `NS_FORWARD`, through
    /// `namespace_protocol::dispatch_request`.
    Namespace(NodeOp),
    /// `FS_SESSION` on a node cap.
    Session,
    /// `FS_OPEN` on a node cap.
    Open,
    /// `FS_READ` on a node cap or an open cap.
    Read,
    /// `FS_READ_MEMORY` on an open cap.
    ReadMemory,
    /// `FS_RELEASE_MEMORY` on an open cap.
    ReleaseMemory,
    /// `FS_CLOSE` on an open cap.
    Close,
    /// Refused with this `fs_errors` code, nothing changed.
    Refuse(u64),
}

/// Whether `op` would change a tree or the mounts, or reach a socket or a
/// FIFO: a create, a directory made, a remove, a rename, a write, a
/// truncate, a mount or an unmount, a socket bound or connected to, a FIFO
/// made or opened, a session endpoint added or ended. An app tree holds no node for a socket or a FIFO, so
/// [`action`] refuses each such operation on every cap, whatever rights the
/// cap carries: the gate admits some on an app cap (`FS_OPEN_FIFO_READ`
/// needs only `READ`).
#[must_use]
pub const fn mutates(op: DriverOp) -> bool
{
    match op
    {
        DriverOp::Create
        | DriverOp::Mkdir
        | DriverOp::Remove
        | DriverOp::Rename
        | DriverOp::Write
        | DriverOp::WriteMemory
        | DriverOp::Truncate
        | DriverOp::Mount
        | DriverOp::Unmount
        | DriverOp::Endpoint(_)
        | DriverOp::Bind
        | DriverOp::Connect
        | DriverOp::Mkfifo
        | DriverOp::OpenFifoRead
        | DriverOp::OpenFifoWrite => true,
        DriverOp::Node(_)
        | DriverOp::Session
        | DriverOp::Open
        | DriverOp::Close
        | DriverOp::Read
        | DriverOp::ReadMemory
        | DriverOp::ReleaseMemory => false,
    }
}

/// What the endpoint does with `op` admitted on `held`: an operation that
/// [`mutates`] is refused `PERMISSION_DENIED`; nothing is served on the
/// un-badged SEND (`UNKNOWN_OPCODE`); an open's operations only on an open
/// cap and a session's or an open's start only on a node cap, else
/// `INVALID_BADGE`.
#[must_use]
pub const fn action(op: DriverOp, held: Held) -> Action
{
    if mutates(op)
    {
        return Action::Refuse(fs_errors::PERMISSION_DENIED);
    }
    match (op, held)
    {
        (_, Held::Service) => Action::Refuse(fs_errors::UNKNOWN_OPCODE),
        (DriverOp::Node(op), _) => Action::Namespace(op),
        (DriverOp::Session, Held::Node) => Action::Session,
        (DriverOp::Open, Held::Node) => Action::Open,
        (DriverOp::Read, _) => Action::Read,
        (DriverOp::ReadMemory, Held::Open) => Action::ReadMemory,
        (DriverOp::ReleaseMemory, Held::Open) => Action::ReleaseMemory,
        (DriverOp::Close, Held::Open) => Action::Close,
        (DriverOp::Session | DriverOp::Open, Held::Open)
        | (DriverOp::ReadMemory | DriverOp::ReleaseMemory | DriverOp::Close, Held::Node)
        | (
            DriverOp::Create
            | DriverOp::Mkdir
            | DriverOp::Remove
            | DriverOp::Rename
            | DriverOp::Write
            | DriverOp::WriteMemory
            | DriverOp::Truncate
            | DriverOp::Mount
            | DriverOp::Unmount
            | DriverOp::Endpoint(_)
            | DriverOp::Bind
            | DriverOp::Connect
            | DriverOp::Mkfifo
            | DriverOp::OpenFifoRead
            | DriverOp::OpenFifoWrite,
            _,
        ) => Action::Refuse(fs_errors::INVALID_BADGE),
    }
}

/// Every operation, for the tests and proofs that range over them.
#[cfg(any(test, kani))]
pub(crate) const OPS: [DriverOp; 26] = [
    DriverOp::Node(NodeOp::Lookup),
    DriverOp::Node(NodeOp::Stat),
    DriverOp::Node(NodeOp::Readdir),
    DriverOp::Node(NodeOp::Forward),
    DriverOp::Mount,
    DriverOp::Unmount,
    DriverOp::Endpoint(EndpointOp::Add),
    DriverOp::Endpoint(EndpointOp::End),
    DriverOp::Session,
    DriverOp::Open,
    DriverOp::Close,
    DriverOp::Read,
    DriverOp::ReadMemory,
    DriverOp::ReleaseMemory,
    DriverOp::Write,
    DriverOp::WriteMemory,
    DriverOp::Truncate,
    DriverOp::Create,
    DriverOp::Remove,
    DriverOp::Mkdir,
    DriverOp::Rename,
    DriverOp::Bind,
    DriverOp::Connect,
    DriverOp::Mkfifo,
    DriverOp::OpenFifoRead,
    DriverOp::OpenFifoWrite,
];

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a write, a create, a mount, or a socket or FIFO
    // operation reaching a handler on any cap, so an app tree is changed or a store file written through it.
    #[test]
    fn every_change_is_refused_on_every_cap()
    {
        for op in OPS.into_iter().filter(|&op| mutates(op))
        {
            for held in [Held::Node, Held::Open, Held::Service]
            {
                assert_eq!(
                    action(op, held),
                    Action::Refuse(fs_errors::PERMISSION_DENIED),
                    "{op:?} on {held:?}"
                );
            }
        }
        assert_eq!(OPS.into_iter().filter(|&op| mutates(op)).count(), 16);
    }

    // Defect caught: a read served on the un-badged SEND, or an open's
    // operation served on a node cap, which names no open.
    #[test]
    fn a_read_is_served_only_on_the_cap_it_takes()
    {
        assert_eq!(action(DriverOp::Open, Held::Node), Action::Open);
        assert_eq!(action(DriverOp::Session, Held::Node), Action::Session);
        assert_eq!(action(DriverOp::Read, Held::Open), Action::Read);
        assert_eq!(action(DriverOp::Read, Held::Node), Action::Read);
        assert_eq!(action(DriverOp::ReadMemory, Held::Open), Action::ReadMemory);
        assert_eq!(
            action(DriverOp::Node(NodeOp::Lookup), Held::Node),
            Action::Namespace(NodeOp::Lookup)
        );
        for op in [
            DriverOp::ReadMemory,
            DriverOp::ReleaseMemory,
            DriverOp::Close,
        ]
        {
            assert_eq!(
                action(op, Held::Node),
                Action::Refuse(fs_errors::INVALID_BADGE)
            );
        }
        assert_eq!(
            action(DriverOp::Open, Held::Open),
            Action::Refuse(fs_errors::INVALID_BADGE)
        );
        assert_eq!(
            action(DriverOp::Read, Held::Service),
            Action::Refuse(fs_errors::UNKNOWN_OPCODE)
        );
    }
}

#[cfg(kani)]
mod proofs
{
    use super::*;

    /// The read-only refusals: on every cap, an operation that changes a tree
    /// is refused `PERMISSION_DENIED`, and no operation is served on the
    /// un-badged SEND; an open's own operations are served only on an open
    /// cap, and a session's or an open's start only on a node cap. Unwind 27:
    /// the operations are picked from [`OPS`]'s 26.
    #[kani::proof]
    #[kani::unwind(27)]
    fn every_change_is_refused_and_every_read_takes_its_cap()
    {
        let at: usize = kani::any();
        kani::assume(at < OPS.len());
        let op = OPS[at];
        let held = match kani::any::<u8>() % 3
        {
            0 => Held::Node,
            1 => Held::Open,
            _ => Held::Service,
        };
        let act = action(op, held);
        if mutates(op)
        {
            assert!(act == Action::Refuse(fs_errors::PERMISSION_DENIED));
        }
        else if held == Held::Service
        {
            assert!(act == Action::Refuse(fs_errors::UNKNOWN_OPCODE));
        }
        match act
        {
            Action::Session | Action::Open => assert!(held == Held::Node),
            Action::ReadMemory | Action::ReleaseMemory | Action::Close =>
            {
                assert!(held == Held::Open);
            }
            Action::Namespace(_) | Action::Read => assert!(held != Held::Service && !mutates(op)),
            Action::Refuse(_) =>
            {}
        }
    }
}
