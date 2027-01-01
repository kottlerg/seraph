// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/client_waits.rs

//! The requests procmgr has in flight on servers their senders chose: each
//! waits on a server a caller-supplied cap names, holding one of procmgr's
//! request workers while it does (docs/supervision.md § Fatal Services,
//! rule 3). These are `CREATE_FROM_FILE`, `READ_VERIFIED`, `CREATE_UNSEALED`,
//! `READ_APP_FILE`,
//! `CREATE_FROM_APP`, `SNAPSHOT`, `CHECKPOINT`, `OPEN_INDEX`, `READ_MEMBER`
//! and `TRUST_EXTEND`, counted alike whatever their label. One is admitted
//! only while its sender has none in flight already, and while the requests
//! in flight in all leave a worker that never waits on such a server; a
//! request past either bound is refused `BUSY`, which its callers wait out
//! (services/procmgr/docs/ipc-interface.md § Requests that wait on a sender's
//! server).
//!
//! One of the [`WAITS_MAX`] places is kept for the fatal services
//! (docs/supervision.md § Fatal Services), the senders procmgr records as
//! fatal at create (`ProcessEntry::fatal`, which only the un-badged creator
//! may ask) and badge 0, init's and svcmgr's un-badged cap: every other
//! sender is admitted only while fewer than [`OTHERS_MAX`] of the other
//! senders' requests are in flight. The total is reached only with a fatal
//! service's request in flight, so a fatal service is refused only by its own
//! request or by another fatal service's. The fatal services share that one
//! place, and badge 0 is one sender for init and svcmgr alike: they trust one
//! another, and each of their requests ends within its own bounds, so the
//! wait for it ends too.
//!
//! The other senders share their places by process tree
//! ([`Standing::Other`], `jobs::TreePlace::id`): a session's leader with
//! everything it creates, a session's view service, or a process one fatal
//! service started with everything it creates. A tree
//! holds one place at most, so a tree's second request is refused
//! ([`WaitRefusal::TreeBusy`]) even with a place free. A tree refused for
//! want of a free place is queued, one entry per tree, oldest first, and a
//! free place is kept for the oldest queued trees: a sender is admitted only
//! while the free places outnumber the queued trees ahead of its own, or every
//! queued tree when its own is not queued. A refused sender asks again after a
//! pause (`ipc::procmgr_busy`), each ask keeping its tree's entry; an entry
//! not asked on for [`WAITER_EXPIRY_MS`] is dropped, so a sender that stopped
//! asking (its deadline passed, or it ended) keeps no place waiting, and one
//! that asks again after that is queued last.
//!
//! So a request of a tree that holds no place, whose senders go on asking, is
//! admitted after at most one request of each tree queued before its own,
//! beside the fatal services' requests, and no tree queued after its own is
//! admitted while its own is refused: no tree, whatever its senders do, holds
//! it off for more than one of that tree's requests. While fewer than
//! [`OTHERS_MAX`] other trees hold a place, fewer than [`WAITS_MAX`]
//! requests are in flight in all, and no tree is queued, it is admitted at
//! once.
//!
//! A refusal gives the request's capabilities back ([`refuse_busy`]) and
//! keeps none of them.
//!
//! Every request in flight ends: each of its calls on a sender's server is
//! bounded, and so is the time they take in all, by the request's deadline
//! ([`file_deadline`], `app_read::APP_REQUEST_DEADLINE_MS`) or its budget
//! (`app_read::WaitBudget`).

use alloc::vec::Vec;
use syscall_abi::PAGE_SIZE;

use crate::app_read::Deadline;

/// The most requests waiting on a server a sender chose, in all: one fewer
/// than procmgr's request workers (`RECV_WORKERS`, 4), which procmgr's
/// main checks against its own constant.
pub const WAITS_MAX: usize = 3;

/// The most requests in flight of senders other than the fatal services: one
/// place of [`WAITS_MAX`] is kept for the fatal services.
pub const OTHERS_MAX: usize = WAITS_MAX - 1;

/// How long a queued tree's entry stays without an ask from one of its
/// senders: sixteen of the longest pause between two asks of
/// `ipc::procmgr_busy::call` (`PAUSE_MAX_MS`), so a sender that goes on
/// asking keeps its entry through a long scheduling delay, and a place kept
/// for a tree whose senders stopped asking is free again within this.
pub const WAITER_EXPIRY_MS: u64 = 16 * ipc::procmgr_busy::PAUSE_MAX_MS;

/// [`WAITER_EXPIRY_MS`] in nanoseconds, the unit of the times
/// [`ClientWaits::enter`] takes.
const WAITER_EXPIRY_NS: u64 = WAITER_EXPIRY_MS * 1_000_000;

/// How long the file read of a `CREATE_FROM_FILE`, a `READ_VERIFIED` or a
/// `CREATE_UNSEALED` of a sender other than the fatal services may take in all, from its start
/// ([`file_deadline`]): each call on the file's server is given what remains,
/// at most procmgr's `FILE_CAP_CALL_TIMEOUT_MS`, so a server that answers
/// each read just within that bound holds the request's place this long at
/// most, not that bound for each page. As `app_read::APP_REQUEST_DEADLINE_MS`
/// for an app's reads, it lets a slow honest server answer a whole read.
pub const FILE_REQUEST_DEADLINE_MS: u64 = 30_000;

/// What a fatal service's file read is given past
/// [`FILE_REQUEST_DEADLINE_MS`] for each page of the length it states: 40 ms,
/// a server that delivers 100 KiB a second. A fatal service's creates and
/// reads are the boot's, and one that failed on a loaded machine would cost
/// the boot a service, so its time grows with what it reads; at this rate the
/// largest image of the tree, a test program of some 4 MiB, is given 70 s.
pub const FATAL_READ_PAGE_MS: u64 = 40;

/// The most pages [`FATAL_READ_PAGE_MS`] is given for: 4096, 16 MiB. The
/// length is the sender's word for what a file's server told it, so without
/// this a server that states a large file would set its own deadline.
pub const FATAL_READ_PAGES_MAX: u64 = 4096;

/// The longest a fatal service's file read may take in all, and so the longest
/// it holds a request worker: 194 s.
pub const FATAL_READ_DEADLINE_MAX_MS: u64 =
    FILE_REQUEST_DEADLINE_MS + FATAL_READ_PAGE_MS * FATAL_READ_PAGES_MAX;

const _: () = assert!(FATAL_READ_DEADLINE_MAX_MS == 193_840);

/// The deadline of the file read, of `len` bytes, of a request whose sender
/// stands `standing`, started at `now_ns`: [`FILE_REQUEST_DEADLINE_MS`] after
/// it for a sender other than the fatal services, and for a fatal service
/// [`FATAL_READ_PAGE_MS`] more for each of its pages, at most
/// [`FATAL_READ_PAGES_MAX`] of them.
#[must_use]
pub const fn file_deadline(standing: Standing, now_ns: u64, len: u64) -> Deadline
{
    let ms = match standing
    {
        Standing::Fatal =>
        {
            let pages = len.div_ceil(PAGE_SIZE);
            let counted = if pages < FATAL_READ_PAGES_MAX
            {
                pages
            }
            else
            {
                FATAL_READ_PAGES_MAX
            };
            FILE_REQUEST_DEADLINE_MS.saturating_add(counted.saturating_mul(FATAL_READ_PAGE_MS))
        }
        Standing::Other { .. } => FILE_REQUEST_DEADLINE_MS,
    };
    Deadline::after(now_ns, ms)
}

/// Why [`ClientWaits::enter`] refused a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitRefusal
{
    /// The sender has a request in flight already.
    SenderBusy,
    /// Another sender of the sender's tree has a request in flight.
    TreeBusy,
    /// [`WAITS_MAX`] requests are in flight, or, for a sender other than
    /// the fatal services, no place is free but those kept for the trees
    /// queued before its own.
    Full,
}

/// What a sender is to the bound: a fatal service (`ProcessEntry::fatal`,
/// or badge 0) or a sender of a process tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing
{
    /// The sender is a fatal service.
    Fatal,
    /// It is not; `tree` is its tree's id (`jobs::TreePlace::id`), `0`
    /// for a badge that names no process.
    Other
    {
        /// The tree's id.
        tree: u64,
    },
}

/// The sender of a request in flight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Sender
{
    /// Its badge.
    badge: u64,
    /// What it is to the bound.
    standing: Standing,
}

/// A tree refused for want of a free place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Queued
{
    /// The tree's id.
    tree: u64,
    /// When a sender of the tree last asked, in nanoseconds.
    asked_ns: u64,
}

/// The senders of the requests in flight on servers they chose, one each,
/// and the trees waiting for a place.
#[derive(Clone, Debug, Default)]
pub struct ClientWaits
{
    /// The sender of each request, one slot per request in flight.
    senders: [Option<Sender>; WAITS_MAX],
    /// The trees refused for want of a free place, oldest first, one entry
    /// each; none of them holds a place. Its length is bounded by the trees,
    /// which only a create on a session creator or by a fatal service makes.
    queue: Vec<Queued>,
}

impl ClientWaits
{
    /// No request in flight and no tree waiting.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            senders: [None; WAITS_MAX],
            queue: Vec::new(),
        }
    }

    /// The senders with a request in flight.
    fn in_flight(&self) -> impl Iterator<Item = &Sender> + Clone
    {
        self.senders.iter().flatten()
    }

    /// Count a request of the sender `badge` in flight, until
    /// [`Self::leave`]; `standing` is what the sender is to the bound, and
    /// `now_ns` the time of the request (monotonic nanoseconds). A sender of
    /// a tree refused [`WaitRefusal::Full`] queues its tree, or keeps its
    /// tree's entry.
    ///
    /// # Errors
    ///
    /// [`WaitRefusal::SenderBusy`] when the sender has one in flight;
    /// otherwise, for a fatal service, [`WaitRefusal::Full`] when
    /// [`WAITS_MAX`] requests are; for another sender,
    /// [`WaitRefusal::TreeBusy`] when a sender of its tree has one, and
    /// [`WaitRefusal::Full`] when the free places are no more than the
    /// queued trees ahead of its own. Nothing is counted then.
    pub fn enter(&mut self, badge: u64, standing: Standing, now_ns: u64)
    -> Result<(), WaitRefusal>
    {
        if self.in_flight().any(|sender| sender.badge == badge)
        {
            return Err(WaitRefusal::SenderBusy);
        }
        let Standing::Other { tree } = standing
        else
        {
            return self.take_place(badge, standing);
        };
        if self.in_flight().any(|sender| sender.standing == standing)
        {
            return Err(WaitRefusal::TreeBusy);
        }
        self.queue
            .retain(|entry| now_ns.saturating_sub(entry.asked_ns) < WAITER_EXPIRY_NS);
        let others = self
            .in_flight()
            .filter(|sender| sender.standing != Standing::Fatal)
            .count();
        let free = OTHERS_MAX
            .saturating_sub(others)
            .min(WAITS_MAX.saturating_sub(self.in_flight().count()));
        let queued = self.queue.iter().position(|entry| entry.tree == tree);
        if queued.unwrap_or(self.queue.len()) < free
        {
            self.take_place(badge, standing)?;
            if let Some(idx) = queued
            {
                self.queue.remove(idx);
            }
            return Ok(());
        }
        if let Some(entry) = queued.and_then(|idx| self.queue.get_mut(idx))
        {
            entry.asked_ns = now_ns;
        }
        // A heap that cannot hold the entry leaves the tree unqueued: refused
        // as before, it asks again.
        else if self.queue.try_reserve(1).is_ok()
        {
            self.queue.push(Queued {
                tree,
                asked_ns: now_ns,
            });
        }
        Err(WaitRefusal::Full)
    }

    /// Count the request of `badge` in a free slot; [`WaitRefusal::Full`]
    /// when none is.
    fn take_place(&mut self, badge: u64, standing: Standing) -> Result<(), WaitRefusal>
    {
        let slot = self
            .senders
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(WaitRefusal::Full)?;
        *slot = Some(Sender { badge, standing });
        Ok(())
    }

    /// The request of the sender `badge`, which [`Self::enter`] counted, is
    /// done. A sender with none in flight changes nothing.
    pub fn leave(&mut self, badge: u64)
    {
        if let Some(slot) = self
            .senders
            .iter_mut()
            .find(|slot| slot.is_some_and(|sender| sender.badge == badge))
        {
            *slot = None;
        }
    }
}

impl crate::ProcessTable
{
    /// What the sender `badge` (as the request's handler keys it) is to the
    /// bound: [`Standing::Fatal`] for the un-badged creator and a fatal
    /// service no destroy has begun on (`ProcessTable::creator_of`), else
    /// [`Standing::Other`] of its process's tree, tree `0` for a badge that
    /// names no process.
    #[must_use]
    pub fn wait_standing(&self, badge: u64) -> Standing
    {
        if self.creator_of(badge).is_some_and(|creator| creator.fatal)
        {
            return Standing::Fatal;
        }
        Standing::Other {
            tree: self.find_by_badge(badge).map_or(0, |entry| entry.tree.id),
        }
    }
}

/// How procmgr gives back the capabilities of a request it refused `BUSY`:
/// the refusal reply and the delete of a slot of procmgr's own `CSpace`.
pub trait BusyReply
{
    /// Send the refusal carrying `caps`, in their order; whether it reached
    /// the caller. The transfer is all-or-nothing, so a reply that did not
    /// reach it left every one of `caps` in procmgr's `CSpace`.
    fn reply(&mut self, caps: &[u64]) -> bool;

    /// Delete the slot `cap` of procmgr's `CSpace`.
    fn delete(&mut self, cap: u64);
}

/// Refuse a request `BUSY`, `caps` being the capabilities it delivered:
/// reply with every one of them, in the order they came, and when the reply
/// does not reach the caller, delete each, so procmgr keeps none either way.
/// Whether the reply reached the caller.
pub fn refuse_busy(caps: &[u64], out: &mut impl BusyReply) -> bool
{
    let delivered = out.reply(caps);
    if !delivered
    {
        for &cap in caps
        {
            out.delete(cap);
        }
    }
    delivered
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::tests::entry_with_badge;

    /// A reply that reaches the caller or not, as told, recording what it
    /// sent and what was deleted.
    struct Fake
    {
        delivers: bool,
        sent: Vec<u64>,
        deleted: Vec<u64>,
    }

    impl BusyReply for Fake
    {
        fn reply(&mut self, caps: &[u64]) -> bool
        {
            if self.delivers
            {
                self.sent.extend_from_slice(caps);
            }
            self.delivers
        }

        fn delete(&mut self, cap: u64)
        {
            self.deleted.push(cap);
        }
    }

    // Defect caught: a refused request's capability left in procmgr's
    // CSpace (neither sent back nor deleted), deleted after the reply moved
    // it, or sent back out of order, so the caller's retry carries its caps
    // in the wrong places.
    #[test]
    fn a_refusal_sends_back_or_deletes_each_cap_exactly_once()
    {
        for count in 0..=4u64
        {
            let caps: Vec<u64> = (1..=count).map(|i| i * 10).collect();
            let mut out = Fake {
                delivers: true,
                sent: Vec::new(),
                deleted: Vec::new(),
            };
            assert!(refuse_busy(&caps, &mut out));
            assert_eq!(
                (&out.sent, out.deleted.len()),
                (&caps, 0),
                "{count} caps sent"
            );
            let mut out = Fake {
                delivers: false,
                sent: Vec::new(),
                deleted: Vec::new(),
            };
            assert!(!refuse_busy(&caps, &mut out));
            assert_eq!(
                (out.sent.len(), &out.deleted),
                (0, &caps),
                "{count} caps undelivered"
            );
        }
    }

    /// A sender of the tree `tree`.
    fn other(tree: u64) -> Standing
    {
        Standing::Other { tree }
    }

    /// A time [`WAITER_EXPIRY_MS`] less one nanosecond after `start`: the
    /// last at which an entry asked on at `start` is still queued.
    fn just_within(start: u64) -> u64
    {
        start + WAITER_EXPIRY_NS - 1
    }

    // Defect caught: a file read with no bound in all, so a server answering
    // each page just within its call bound holds a place for hours; or a
    // deadline that grows without end with the size its server states.
    #[test]
    fn a_file_read_has_a_deadline_that_grows_only_for_a_fatal_service_and_to_a_cap()
    {
        const PER_CALL_MS: u32 = 10_000;
        let start = 5_000_000_000;
        let end = start + FILE_REQUEST_DEADLINE_MS * 1_000_000;
        let other = file_deadline(other(3), start, u64::MAX);
        let timeout = |at| {
            other
                .call(core::time::Duration::from_nanos(at), PER_CALL_MS, None)
                .timeout_ms
        };
        assert_eq!(timeout(start), Some(PER_CALL_MS));
        assert_eq!(timeout(end - 5_000_000), Some(5));
        assert_eq!(timeout(end), None);
        let fatal = |len| file_deadline(Standing::Fatal, start, len);
        let given = |ms: u64| Deadline::after(start, ms);
        assert_eq!(fatal(1), given(FILE_REQUEST_DEADLINE_MS + 40));
        assert_eq!(fatal(4 << 20), given(FILE_REQUEST_DEADLINE_MS + 40_960));
        assert_eq!(fatal(16 << 20), given(FATAL_READ_DEADLINE_MAX_MS));
        assert_eq!(fatal(u64::MAX), given(FATAL_READ_DEADLINE_MAX_MS));
    }

    // Defect caught: a fatal service counted among the other senders, so it
    // loses its kept place, or a sender keyed under a tree other than its
    // process's, so a session's processes spread over several trees.
    #[test]
    fn a_sender_stands_as_a_fatal_service_or_under_its_processs_tree()
    {
        let mut table = crate::ProcessTable::new();
        let fatal = crate::ProcessEntry {
            fatal: true,
            ..entry_with_badge(0x10)
        };
        assert_eq!(table.insert(fatal), Ok(()));
        let mut member = entry_with_badge(0x20);
        member.tree.id = 7;
        assert_eq!(table.insert(member), Ok(()));
        assert_eq!(table.wait_standing(0), Standing::Fatal);
        assert_eq!(table.wait_standing(0x10), Standing::Fatal);
        assert_eq!(table.wait_standing(0x20), other(7));
        assert_eq!(table.wait_standing(0x99), other(0));
    }

    // Defect caught: a sender with two requests waiting at once, so one
    // client holds two workers on servers it chose.
    #[test]
    fn a_sender_has_one_request_in_flight()
    {
        for (standing, next) in [(other(1), other(2)), (Standing::Fatal, Standing::Fatal)]
        {
            let mut waits = ClientWaits::new();
            assert_eq!(waits.enter(7, standing, 0), Ok(()));
            assert_eq!(waits.enter(7, standing, 0), Err(WaitRefusal::SenderBusy));
            assert_eq!(waits.enter(8, next, 0), Ok(()));
            waits.leave(7);
            assert_eq!(waits.enter(7, standing, 0), Ok(()));
        }
    }

    // Defect caught: requests of several senders taking the last worker, so
    // procmgr serves no one while they wait.
    #[test]
    fn requests_in_flight_leave_a_worker_free()
    {
        let mut waits = ClientWaits::new();
        for badge in 1..=WAITS_MAX as u64
        {
            assert_eq!(waits.enter(badge, Standing::Fatal, 0), Ok(()));
        }
        assert_eq!(waits.enter(9, Standing::Fatal, 0), Err(WaitRefusal::Full));
        assert_eq!(waits.enter(10, other(1), 0), Err(WaitRefusal::Full));
        // The sender's own request in flight is the refusal it is given.
        assert_eq!(
            waits.enter(1, Standing::Fatal, 0),
            Err(WaitRefusal::SenderBusy)
        );
        waits.leave(2);
        assert_eq!(waits.enter(9, Standing::Fatal, 0), Ok(()));
    }

    // Defect caught: senders other than the fatal services (programs, and
    // drivers and services a crafted input compromised) that keep requests
    // stalled in flight and ask again the moment a place frees, taking every
    // place and holding off the fatal services' creates and reads (svcmgr's
    // restarts, vfsd's drivers, init's start of svcmgr) without bound.
    #[test]
    fn other_senders_never_take_the_fatal_services_place()
    {
        let mut waits = ClientWaits::new();
        for badge in 1..=OTHERS_MAX as u64
        {
            assert_eq!(waits.enter(badge, other(badge), 0), Ok(()));
        }
        assert_eq!(waits.enter(9, other(9), 0), Err(WaitRefusal::Full));
        assert_eq!(waits.enter(20, Standing::Fatal, 0), Ok(()));
        waits.leave(1);
        // A place another sender freed goes to another such sender, or to a
        // fatal service, but never leaves the fatal services none.
        assert_eq!(waits.enter(9, other(9), 0), Ok(()));
        assert_eq!(waits.enter(10, other(10), 0), Err(WaitRefusal::Full));
        waits.leave(20);
        assert_eq!(waits.enter(21, Standing::Fatal, 0), Ok(()));
    }

    // Defect caught: one tree (a session, or a service and its children)
    // whose senders each hold a place, so a tree's processes with stalled
    // requests take every place of the other senders and hold every other
    // tree off.
    #[test]
    fn a_tree_holds_one_place_even_with_a_place_free()
    {
        let mut waits = ClientWaits::new();
        assert_eq!(waits.enter(1, other(10), 0), Ok(()));
        assert_eq!(waits.enter(2, other(10), 0), Err(WaitRefusal::TreeBusy));
        assert_eq!(waits.enter(3, other(20), 0), Ok(()));
        waits.leave(1);
        assert_eq!(waits.enter(2, other(10), 0), Ok(()));
    }

    // Defect caught: a freed place that goes to whichever sender asks first,
    // so trees that resend at once hold a tree that asked earlier off
    // without bound; or a queued tree overtaken by one queued after it.
    #[test]
    fn a_freed_place_goes_to_the_oldest_queued_tree()
    {
        let mut waits = ClientWaits::new();
        assert_eq!(waits.enter(1, other(10), 0), Ok(()));
        assert_eq!(waits.enter(2, other(20), 0), Ok(()));
        assert_eq!(waits.enter(3, other(30), 1), Err(WaitRefusal::Full));
        assert_eq!(waits.enter(4, other(40), 2), Err(WaitRefusal::Full));
        waits.leave(1);
        // The place is tree 30's: tree 10, which just left it, and tree 40,
        // queued after 30, are refused and queue behind.
        assert_eq!(waits.enter(5, other(10), 3), Err(WaitRefusal::Full));
        assert_eq!(waits.enter(4, other(40), 3), Err(WaitRefusal::Full));
        assert_eq!(waits.enter(3, other(30), 4), Ok(()));
        waits.leave(2);
        assert_eq!(waits.enter(5, other(10), 5), Err(WaitRefusal::Full));
        assert_eq!(waits.enter(4, other(40), 5), Ok(()));
        waits.leave(3);
        assert_eq!(waits.enter(5, other(10), 6), Ok(()));
    }

    // Defect caught: a place kept for a queued tree that takes a place a
    // later arrival could have had beside it, so a queue admits fewer
    // requests than the free places allow.
    #[test]
    fn an_arrival_takes_a_place_the_queued_trees_leave_over()
    {
        let mut waits = ClientWaits::new();
        assert_eq!(waits.enter(1, other(10), 0), Ok(()));
        assert_eq!(waits.enter(2, other(20), 0), Ok(()));
        assert_eq!(waits.enter(3, other(30), 0), Err(WaitRefusal::Full));
        waits.leave(1);
        waits.leave(2);
        // Two places free, one kept for tree 30: an unqueued tree takes the
        // other, and a third tree waits.
        assert_eq!(waits.enter(4, other(40), 1), Ok(()));
        assert_eq!(waits.enter(5, other(50), 1), Err(WaitRefusal::Full));
        assert_eq!(waits.enter(3, other(30), 1), Ok(()));
    }

    // Defect caught: an entry whose senders stopped asking (a deadline
    // passed, the process ended) that keeps its place kept for good, so
    // every later arrival is refused; or one dropped while its sender still
    // asks within the bound.
    #[test]
    fn an_expired_entry_never_strands_a_kept_place()
    {
        let mut waits = ClientWaits::new();
        assert_eq!(waits.enter(1, other(10), 0), Ok(()));
        assert_eq!(waits.enter(2, other(20), 0), Ok(()));
        assert_eq!(waits.enter(3, other(30), 0), Err(WaitRefusal::Full));
        assert_eq!(waits.enter(4, other(40), 0), Err(WaitRefusal::Full));
        waits.leave(1);
        assert_eq!(
            waits.enter(5, other(50), just_within(0)),
            Err(WaitRefusal::Full)
        );
        // Trees 30 and 40 asked last at 0; tree 50 at just_within(0), so it
        // is the only entry left once theirs expire, and the place is its.
        let expired = just_within(0) + 1;
        assert_eq!(waits.enter(6, other(60), expired), Err(WaitRefusal::Full));
        assert_eq!(waits.enter(5, other(50), expired), Ok(()));
        waits.leave(5);
        // Every entry ahead expired: an arrival takes the place.
        let later = just_within(expired) + 1;
        assert_eq!(waits.enter(7, other(70), later), Ok(()));
    }

    // Defect caught: a sender descheduled past the expiry that is refused
    // from then on, or that keeps its order over a tree that asked on
    // meanwhile.
    #[test]
    fn a_sender_past_the_expiry_loses_its_order_and_not_its_admission()
    {
        let mut waits = ClientWaits::new();
        assert_eq!(waits.enter(1, other(10), 0), Ok(()));
        assert_eq!(waits.enter(2, other(20), 0), Ok(()));
        assert_eq!(waits.enter(3, other(30), 0), Err(WaitRefusal::Full));
        let half = WAITER_EXPIRY_NS / 2;
        assert_eq!(waits.enter(4, other(40), half), Err(WaitRefusal::Full));
        waits.leave(1);
        // Tree 30's entry expired; tree 40's did not: 30 asks again and
        // queues behind 40, which takes the place.
        let late = just_within(0) + 1;
        assert_eq!(waits.enter(3, other(30), late), Err(WaitRefusal::Full));
        assert_eq!(waits.enter(4, other(40), late), Ok(()));
        waits.leave(2);
        assert_eq!(waits.enter(3, other(30), late), Ok(()));
    }

    /// The sequence test's senders: badge 1 a fatal service, badges 2 and 3
    /// one tree, and badges 4 and 5 a tree each, so a tree holds a place
    /// beside a sender of its own, two trees fill the places, and a third
    /// queues.
    const BADGES: u64 = 5;

    /// The standing of the sequence test's sender `badge`.
    fn standing(badge: u64) -> Standing
    {
        match badge
        {
            1 => Standing::Fatal,
            2 | 3 => other(10),
            _ => other(badge * 10),
        }
    }

    /// The sequence test's length: enough to fill the places, queue a tree,
    /// free a place, refuse its last holder's tree, and admit the queued one.
    const STEPS: u32 = 6;

    /// One step of a sequence: an enter (`true`) or a leave of a badge.
    fn op(code: u64) -> (bool, u64)
    {
        (code % 2 == 0, code / 2 % BADGES + 1)
    }

    /// The rule, as the sequence test states it: the senders in flight and
    /// the queued trees, each with the trees queued before it when it was
    /// queued and those of them admitted since while it had no place kept.
    #[derive(Default)]
    struct Model
    {
        in_flight: Vec<(u64, Standing)>,
        queue: Vec<(u64, Vec<u64>, Vec<u64>)>,
    }

    impl Model
    {
        /// The places free to a sender other than the fatal services.
        fn free(&self) -> usize
        {
            let others = self
                .in_flight
                .iter()
                .filter(|(_, s)| *s != Standing::Fatal)
                .count();
            (OTHERS_MAX - others.min(OTHERS_MAX)).min(WAITS_MAX - self.in_flight.len())
        }

        fn position(&self, tree: u64) -> Option<usize>
        {
            self.queue.iter().position(|(t, _, _)| *t == tree)
        }

        fn enter(&mut self, badge: u64) -> Result<(), WaitRefusal>
        {
            let standing = standing(badge);
            if self.in_flight.iter().any(|(b, _)| *b == badge)
            {
                return Err(WaitRefusal::SenderBusy);
            }
            let Standing::Other { tree } = standing
            else
            {
                if self.in_flight.len() >= WAITS_MAX
                {
                    return Err(WaitRefusal::Full);
                }
                self.in_flight.push((badge, standing));
                return Ok(());
            };
            if self.in_flight.iter().any(|(_, s)| *s == standing)
            {
                return Err(WaitRefusal::TreeBusy);
            }
            let queued = self.position(tree);
            if queued.unwrap_or(self.queue.len()) >= self.free()
            {
                if queued.is_none()
                {
                    let ahead = self.queue.iter().map(|(t, _, _)| *t).collect();
                    self.queue.push((tree, ahead, Vec::new()));
                }
                return Err(WaitRefusal::Full);
            }
            if let Some(idx) = queued
            {
                self.queue.remove(idx);
            }
            self.in_flight.push((badge, standing));
            self.check_bound(tree);
            Ok(())
        }

        /// The bound, after the tree `admitted` took a place: each queued
        /// tree left without a place kept for it was passed only by a tree
        /// queued before it, and by each such tree once.
        fn check_bound(&mut self, admitted: u64)
        {
            let free = self.free();
            for (pos, (tree, ahead, passed)) in self.queue.iter_mut().enumerate()
            {
                if pos < free
                {
                    continue;
                }
                assert!(
                    ahead.contains(&admitted) && !passed.contains(&admitted),
                    "tree {admitted} passed queued tree {tree} again or out of order"
                );
                passed.push(admitted);
            }
        }
    }

    // Defect caught: a table whose count or queue drifts from the rule (a
    // refusal that counts, a leave that frees another sender's slot or none,
    // a tree with two places, a queued tree overtaken or a kept place given
    // away), so that the bound admits two requests of one sender or one tree,
    // a fourth in all or a third from the other senders, refuses a sender
    // once the requests that caused the refusal have ended, refuses a fatal
    // service while no other fatal service's request is in flight, or lets a
    // tree pass a queued tree more than once while it waits.
    #[test]
    fn the_table_admits_exactly_what_the_rule_admits_after_any_sequence()
    {
        let ops = 2 * BADGES;
        for sequence in 0..ops.pow(STEPS)
        {
            let mut waits = ClientWaits::new();
            let mut model = Model::default();
            let mut code = sequence;
            for _ in 0..STEPS
            {
                let (enter, badge) = op(code % ops);
                code /= ops;
                if enter
                {
                    let fatal_held = model
                        .in_flight
                        .iter()
                        .any(|&(b, s)| b != badge && s == Standing::Fatal);
                    let expected = model.enter(badge);
                    let got = waits.enter(badge, standing(badge), 0);
                    assert_eq!(got, expected, "sequence {sequence}");
                    if standing(badge) == Standing::Fatal && got == Err(WaitRefusal::Full)
                    {
                        // The total is reached only with another fatal
                        // service's request in flight.
                        assert!(
                            fatal_held,
                            "sequence {sequence}: a fatal service held off by the others alone"
                        );
                    }
                }
                else
                {
                    waits.leave(badge);
                    model.in_flight.retain(|&(b, _)| b != badge);
                }
                let mut held: Vec<u64> = waits.senders.iter().flatten().map(|s| s.badge).collect();
                held.sort_unstable();
                let mut want: Vec<u64> = model.in_flight.iter().map(|&(b, _)| b).collect();
                want.sort_unstable();
                assert_eq!(held, want, "sequence {sequence}");
                let queue: Vec<u64> = waits.queue.iter().map(|q| q.tree).collect();
                let want: Vec<u64> = model.queue.iter().map(|(t, _, _)| *t).collect();
                assert_eq!(queue, want, "sequence {sequence}");
            }
        }
    }
}
