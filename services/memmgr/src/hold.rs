// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/memmgr/src/hold.rs

//! The hold of the faults memmgr declines for want of memory
//! (services/memmgr/docs/ipc-interface.md § Label 41): the endpoint crashd
//! registers, and the redirect of such a fault to it in place of the forward.
//!
//! memmgr waits for nothing here: the redirect is a fault reply, and the
//! receiver decides how long the thread waits, then resumes the fault, which
//! faults again, or forwards it. The fault of the registering process itself is
//! never redirected, since the process would wait on its own reply.

use core::num::NonZeroU16;

use free_pool::NodeIdx;
use free_pool::disk::RestoreFor;
use free_pool::lock::Claim;
use ipc::badge::Badge;
use ipc::memmgr_labels::HoldFault;
use ipc::{IpcMessage, memmgr_errors};

use crate::{Answer, FaultDecline, MemLedger, Request, cap_of, disk};

/// The registration: the endpoint (`0` while none is registered) and the badge
/// of the process that registered it. Reached only by G's holder.
struct Hold
{
    endpoint: u64,
    process: u64,
}

static HOLD: Claim<Hold> = Claim::new(Hold {
    endpoint: 0,
    process: 0,
});

/// The declines for want of memory: the fault is served once memory frees.
/// [`FaultDecline::BudgetLimit`] is not one, since the process's own budget
/// refuses it, and no wait changes that.
const HELD: [FaultDecline; 4] = [
    FaultDecline::NoArenaSlot,
    FaultDecline::NoFreePage,
    FaultDecline::FrameRecord,
    FaultDecline::CommitOverrun,
];

/// The code of the reason word `word` when it is one of [`HELD`], whose detail
/// is 0.
fn held_code(word: u64) -> Option<NonZeroU16>
{
    HELD.iter()
        .map(|&reason| reason as u16)
        .find(|&code| u64::from(code) == word)
        .and_then(NonZeroU16::new)
}

/// Decline a virtual-memory fault of the process whose badge is `badge`, for
/// `reason` with `detail`: redirected to the hold's endpoint when the reason is
/// one of [`HELD`] and the redirect can be made ([`redirect`]), else as
/// [`crate::decline_fault`] declines it.
pub(crate) fn decline(answer: &mut Answer, badge: u64, reason: FaultDecline, detail: u64)
{
    let code = held_code(crate::decline_word(reason, detail));
    if !code.is_some_and(|code| redirect(answer, badge, code))
    {
        crate::decline_fault(answer, reason, detail);
    }
}

/// Redirect a virtual-memory fault of the process whose badge is `badge`,
/// declined with the code `code`, one of [`HELD`], to the hold's endpoint.
/// `false`, replying nothing, when no hold covers the process, or memmgr's
/// `CSpace` has no slot for the copy of the endpoint.
fn redirect(answer: &mut Answer, badge: u64, code: NonZeroU16) -> bool
{
    let Some(ep) = endpoint_for(badge)
    else
    {
        return false;
    };
    let word = HoldFault::of(Badge::from_raw(badge), code.get()).word();
    let reply = IpcMessage::builder(syscall_abi::FAULT_REPLY_REDIRECT)
        .word(0, word)
        .cap(ep)
        .build();
    // The kernel resolves the cap without moving it; the answer deletes the
    // copy once the reply is sent.
    answer.set_naming(reply, ep);
    true
}

/// A copy of the hold's endpoint for one redirect of a fault of the process
/// whose badge is `badge`; `None` with none registered, for the hold's own
/// process, and when the derivation fails. A copy for that reply alone: the
/// reply is sent with G released, when another receive thread's
/// `HOLD_REGISTER` or `PROCESS_DIED` can delete the registered slot.
fn endpoint_for(badge: u64) -> Option<u64>
{
    let hold = HOLD.claim();
    if hold.endpoint == 0 || hold.process == badge
    {
        return None;
    }
    syscall::cap_derive(hold.endpoint, syscall::RIGHTS_ALL).ok()
}

/// Whether the faults of the process whose badge is `badge` are redirected.
fn covers(badge: u64) -> bool
{
    let hold = HOLD.claim();
    hold.endpoint != 0 && hold.process != badge
}

/// Leave the decline word `declined` of a restore of the on-disk chunk the slot
/// word `slot_word` names for the chunk's next fault, which [`take_left`]
/// answers with it. The swap service holds the fault the restore is `asked`
/// for, and could only forward it: told that the restore is stale, it resumes
/// the thread, which faults again into memmgr, and memmgr redirects that fault
/// itself. `false`, nothing left, for a restore made ahead of any fault, a
/// decline not of [`HELD`] and a process no hold covers.
pub(crate) fn leave(l: &mut MemLedger, slot_word: u64, asked: RestoreFor, declined: u64) -> bool
{
    let Some(code) = held_code(declined)
    else
    {
        return false;
    };
    let badge = l
        .on_disk_named(slot_word)
        .and_then(|n| l.record(n.rec))
        .map(|r| r.badge);
    badge.is_some_and(covers) && l.leave_decline(slot_word, asked, code)
}

/// Redirect a fault of the process whose badge is `badge` on the chunk whose
/// disk node is `disk` to the hold with the code [`leave`] left on it, taking
/// the code, so the chunk's next fault goes to the swap service again.
/// `false`, replying nothing, when none was left, and when the redirect cannot
/// be made any more ([`redirect`]): the swap service then tries the restore
/// again, rather than the fault being forwarded on a code of an earlier one.
pub(crate) fn take_left(l: &mut MemLedger, badge: u64, disk: NodeIdx, answer: &mut Answer) -> bool
{
    l.take_decline(disk)
        .is_some_and(|code| redirect(answer, badge, code))
}

/// `HOLD_REGISTER` (services/memmgr/docs/ipc-interface.md § Label 41):
/// `caps[0]` a SEND on the endpoint, `caps[1]` the registering process's own
/// SEND on memmgr's endpoint `service_ep`, whose badge names its record.
/// memmgr refuses a `caps[0]` that is no Endpoint cap or names its own
/// endpoint, and a `caps[1]` that does not name a live process, whose end would
/// never drop the registration. A registration replaces the one before it,
/// whose cap is deleted; memmgr keeps neither cap of a refused one, nor
/// `caps[1]`.
pub(crate) fn handle_register(
    l: &MemLedger,
    req: &Request<'_>,
    answer: &mut Answer,
    service_ep: u64,
)
{
    let cap = cap_of(req, 0);
    let own = cap_of(req, 1);
    let ours = syscall::endpoint_badge(service_ep, cap).is_ok();
    let process = syscall::endpoint_badge(service_ep, own)
        .ok()
        .filter(|&badge| l.find(badge).is_some());
    let _ = syscall::cap_delete(own);
    let Some(process) = process.filter(|_| !ours && disk::is_endpoint_cap(cap))
    else
    {
        let _ = syscall::cap_delete(cap);
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let prior = core::mem::replace(
        &mut *HOLD.claim(),
        Hold {
            endpoint: cap,
            process,
        },
    );
    if prior.endpoint != 0
    {
        let _ = syscall::cap_delete(prior.endpoint);
    }
    answer.set_status(memmgr_errors::SUCCESS);
}

/// Drop the registration of the process whose badge is `badge`, which died, and
/// delete its cap; nothing for a process that registered none. Every later
/// decline is forwarded until another process registers.
pub(crate) fn drop_of(badge: u64)
{
    let mut hold = HOLD.claim();
    if hold.endpoint != 0 && hold.process == badge
    {
        let _ = syscall::cap_delete(hold.endpoint);
        hold.endpoint = 0;
        hold.process = 0;
    }
}
