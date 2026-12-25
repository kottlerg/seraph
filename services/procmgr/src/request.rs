// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/src/request.rs

//! A request procmgr's request gate admitted, as its handlers read it.

use ipc::IpcMessage;
use ipc::badge::Badge;
use ipc::gate::Refused;
use ipc::procmgr_labels::{self, ProcmgrOp};

/// A request on procmgr's service endpoint that its row of
/// [`procmgr_labels::TABLE`] admitted: the label is served on the kind of
/// badge it came on, the badge carries the row's rights, and the word and cap
/// counts are within the row's. No handler checks these again. A cap slot
/// that is counted may still be null, and what a word or a cap holds is the
/// handler's to check.
#[derive(Clone, Copy)]
pub struct Request<'m>
{
    op: ProcmgrOp,
    msg: &'m IpcMessage,
    badge: u64,
    sender: Badge,
    tree_set: Option<u64>,
}

impl<'m> Request<'m>
{
    /// Check `msg` against its row.
    ///
    /// # Errors
    /// The refusal of the first check that failed, whose reply the sender is
    /// sent; every cap `msg` delivered is deleted.
    pub fn admit(msg: &'m IpcMessage) -> Result<Self, Refused>
    {
        let admitted = ipc::gate::gate(&procmgr_labels::TABLE, msg)?;
        Ok(Self {
            op: admitted.op(),
            msg,
            badge: process_table::request_badge(msg.badge),
            sender: Badge::from_raw(msg.badge),
            tree_set: None,
        })
    }

    /// The request, a create on a tree creator, as one sent on `creator`,
    /// the session creator that tree creator was minted on, by its holder
    /// `minter`, whose child is recorded with the tree creator's set `set`
    /// (`crate::trust::serve_tree_creator`).
    pub const fn on_session_creator(self, creator: Badge, minter: u64, set: u64) -> Self
    {
        Self {
            badge: minter,
            sender: creator,
            tree_set: Some(set),
            ..self
        }
    }

    /// The operation of the row that admitted the request.
    pub const fn op(&self) -> ProcmgrOp
    {
        self.op
    }

    /// The whole label, whose bits past the opcode hold a create's flags and
    /// fields and are clear on every other request.
    pub const fn label(&self) -> u64
    {
        self.msg.label
    }

    /// The badge the request is served under
    /// (`process_table::request_badge`): the sender's own, the process its
    /// handle names, or the record its handle names.
    pub const fn badge(&self) -> u64
    {
        self.badge
    }

    /// The badge the request came on, whose kind and rights a handler of
    /// several kinds tells apart; for a create on a tree creator, the session
    /// creator's ([`Request::on_session_creator`]).
    pub const fn sender(&self) -> Badge
    {
        self.sender
    }

    /// The anchor set of the tree creator a create came on; `None` for every
    /// other request.
    pub const fn tree_set(&self) -> Option<u64>
    {
        self.tree_set
    }

    /// Data word `idx`; `0` past the words the request carries.
    pub fn word(&self, idx: usize) -> u64
    {
        self.msg.word(idx)
    }

    /// The data words.
    pub fn words(&self) -> &'m [u64]
    {
        self.msg.words()
    }

    /// Cap `idx`; `0` for a null slot, or past the caps the request carries.
    pub fn cap(&self, idx: usize) -> u64
    {
        self.msg.caps().get(idx).copied().unwrap_or(0)
    }

    /// The caps, each procmgr's from the receive on.
    pub fn caps(&self) -> &'m [u64]
    {
        self.msg.caps()
    }

    /// The message, for the decoder of its label's payload.
    pub const fn message(&self) -> &'m IpcMessage
    {
        self.msg
    }
}
