// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/src/client_wait.rs

//! procmgr's bound on the requests that wait on servers their senders chose
//! (`CREATE_FROM_FILE`, `READ_VERIFIED`, `CREATE_UNSEALED`, `READ_APP_FILE`,
//! `CREATE_FROM_APP`,
//! `SNAPSHOT`, `CHECKPOINT`, `OPEN_INDEX`, `READ_MEMBER`, `TRUST_EXTEND`;
//! services/procmgr/docs/ipc-interface.md
//! § Requests that wait on a sender's server): one per sender and
//! `process_table::client_waits::WAITS_MAX` in all, one place of which is kept
//! for the fatal services (`process_table::client_waits::OTHERS_MAX`), so one
//! request worker never waits on such a server and no other sender holds the
//! fatal services off; the other senders hold one place per process tree, and
//! a freed place goes to the tree queued first. A request is admitted after
//! its own checks and counted until its handler is done with the servers; one
//! past the bound is refused `BUSY` before procmgr acts on it, and the
//! refusal carries back every cap the request delivered.

use crate::ProcmgrCtx;
use crate::request::Request;
use ipc::serve::Reply;
use ipc::{IpcMessage, procmgr_errors};
use process_table::app_read::Deadline;
use process_table::client_waits::{BusyReply, ClientWaits, Standing, file_deadline, refuse_busy};
use std::sync::{Mutex, PoisonError};

/// A request counted among those waiting on servers their senders chose
/// (`ClientWaits`), until it drops.
pub struct ClientWait<'c>
{
    waits: &'c Mutex<ClientWaits>,
    badge: u64,
    standing: Standing,
}

impl<'c> ClientWait<'c>
{
    /// Admit `req`, every cap it delivered still procmgr's, and count it
    /// until the returned guard drops; or, when `ClientWaits::enter` refuses
    /// its sender, refuse it `BUSY` at once through `reply`, carrying back
    /// `req.caps()` in their order, which leaves procmgr none of them
    /// (`process_table::client_waits::refuse_busy`), and return `None`.
    pub fn admit(
        req: &Request<'_>,
        ctx: &'c ProcmgrCtx,
        ipc_buf: *mut u64,
        reply: &mut Reply,
    ) -> Option<Self>
    {
        // Whether the sender is a fatal service (`ProcessEntry::fatal`), and
        // its tree when it is not, read under the table lock and before the
        // count's lock is taken; badge 0, init's and svcmgr's un-badged cap,
        // is a fatal service (`process_table::Creator::UNBADGED`).
        let standing = ctx.tables.lock().table.wait_standing(req.badge());
        let entered = ctx
            .client_waits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .enter(req.badge(), standing, crate::now_ns());
        if entered.is_ok()
        {
            return Some(Self {
                waits: &ctx.client_waits,
                badge: req.badge(),
                standing,
            });
        }
        refuse_busy(
            req.caps(),
            &mut BusyOut {
                reply,
                service_ep: ctx.self_endpoint,
                ipc_buf,
            },
        );
        None
    }
}

impl ClientWait<'_>
{
    /// The deadline of the request's read of a file of `len` bytes, started
    /// now: `FILE_REQUEST_DEADLINE_MS` from now, and more for a fatal service's,
    /// by the file's length up to a cap
    /// (`process_table::client_waits::file_deadline`).
    pub fn file_deadline(&self, len: u64) -> Deadline
    {
        file_deadline(self.standing, crate::now_ns(), len)
    }
}

impl Drop for ClientWait<'_>
{
    fn drop(&mut self)
    {
        self.waits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .leave(self.badge);
    }
}

/// The `BUSY` refusal of a request through the worker's reply slot, and the
/// delete of a cap procmgr was given.
struct BusyOut<'r>
{
    reply: &'r mut Reply,
    service_ep: u64,
    ipc_buf: *mut u64,
}

impl BusyReply for BusyOut<'_>
{
    fn reply(&mut self, caps: &[u64]) -> bool
    {
        let refusal = caps
            .iter()
            .fold(IpcMessage::builder(procmgr_errors::BUSY), |b, &cap| {
                b.cap(cap)
            })
            .build();
        crate::reply_now(self.reply, &refusal, self.service_ep, self.ipc_buf)
    }

    fn delete(&mut self, cap: u64)
    {
        let _ = syscall::cap_delete(cap);
    }
}
