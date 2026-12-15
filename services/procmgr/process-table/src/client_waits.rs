// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/client_waits.rs

//! The requests procmgr has in flight on servers their senders chose: each
//! waits on a server a caller-supplied cap names, holding one of procmgr's
//! request workers while it does (docs/supervision.md § Fatal Services,
//! rule 3). These are `CREATE_FROM_FILE`, `READ_VERIFIED`, `READ_APP_FILE`,
//! `CREATE_FROM_APP`, `SNAPSHOT` and `CHECKPOINT`, counted alike whatever
//! their label. One is admitted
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
//! senders' requests are in flight. A refused sender asks again after a pause,
//! and a place freed meanwhile goes to whichever sender asks first, so the
//! other senders can hold each other off; they never hold a fatal service off.
//! The total is reached only with a fatal service's request in flight, so a
//! fatal service is refused only by its own request or by another fatal
//! service's. The fatal services share that one place, and badge 0 is one
//! sender for init and svcmgr alike: they trust one another, and each of
//! their requests ends within its own bounds, so the wait for it ends too.
//!
//! A refusal gives the request's capabilities back ([`refuse_busy`]) and
//! keeps none of them.
//!
//! Every request in flight ends: each of its calls on a sender's server is
//! bounded, and it makes a bounded number of them.

/// The most requests waiting on a server a sender chose, in all: one fewer
/// than procmgr's request workers (`RECV_WORKERS`, 4), which procmgr's
/// main checks against its own constant.
pub const WAITS_MAX: usize = 3;

/// The most requests in flight of senders other than the fatal services: one
/// place of [`WAITS_MAX`] is kept for the fatal services.
pub const OTHERS_MAX: usize = WAITS_MAX - 1;

/// Why [`ClientWaits::enter`] refused a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitRefusal
{
    /// The sender has a request in flight already.
    SenderBusy,
    /// [`WAITS_MAX`] requests are in flight, or, for a sender other than
    /// the fatal services, [`OTHERS_MAX`] of such senders' are.
    Full,
}

/// What a sender is to the bound: a fatal service (`ProcessEntry::fatal`,
/// or badge 0) or another sender.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing
{
    /// The sender is a fatal service.
    Fatal,
    /// It is not.
    Other,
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

/// The senders of the requests in flight on servers they chose, one each.
#[derive(Clone, Debug, Default)]
pub struct ClientWaits
{
    /// The sender of each request, one slot per request in flight.
    senders: [Option<Sender>; WAITS_MAX],
}

impl ClientWaits
{
    /// No request in flight.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            senders: [None; WAITS_MAX],
        }
    }

    /// Count a request of the sender `badge` in flight, until
    /// [`Self::leave`]; `standing` is what the sender is to the bound.
    ///
    /// # Errors
    ///
    /// [`WaitRefusal::SenderBusy`] when the sender has one in flight, and
    /// otherwise [`WaitRefusal::Full`] when [`WAITS_MAX`] requests are, or,
    /// for a sender other than the fatal services, [`OTHERS_MAX`] of such
    /// senders' are; nothing is counted then.
    pub fn enter(&mut self, badge: u64, standing: Standing) -> Result<(), WaitRefusal>
    {
        let in_flight = self.senders.iter().flatten();
        if in_flight.clone().any(|sender| sender.badge == badge)
        {
            return Err(WaitRefusal::SenderBusy);
        }
        if standing == Standing::Other
            && in_flight
                .filter(|sender| sender.standing == Standing::Other)
                .count()
                >= OTHERS_MAX
        {
            return Err(WaitRefusal::Full);
        }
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

    // Defect caught: a sender with two requests waiting at once, so one
    // client holds two workers on servers it chose.
    #[test]
    fn a_sender_has_one_request_in_flight()
    {
        for standing in [Standing::Other, Standing::Fatal]
        {
            let mut waits = ClientWaits::new();
            assert_eq!(waits.enter(7, standing), Ok(()));
            assert_eq!(waits.enter(7, standing), Err(WaitRefusal::SenderBusy));
            assert_eq!(waits.enter(8, standing), Ok(()));
            waits.leave(7);
            assert_eq!(waits.enter(7, standing), Ok(()));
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
            assert_eq!(waits.enter(badge, Standing::Fatal), Ok(()));
        }
        assert_eq!(waits.enter(9, Standing::Fatal), Err(WaitRefusal::Full));
        assert_eq!(waits.enter(10, Standing::Other), Err(WaitRefusal::Full));
        // The sender's own request in flight is the refusal it is given.
        assert_eq!(
            waits.enter(1, Standing::Fatal),
            Err(WaitRefusal::SenderBusy)
        );
        waits.leave(2);
        assert_eq!(waits.enter(9, Standing::Fatal), Ok(()));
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
            assert_eq!(waits.enter(badge, Standing::Other), Ok(()));
        }
        assert_eq!(waits.enter(9, Standing::Other), Err(WaitRefusal::Full));
        assert_eq!(waits.enter(20, Standing::Fatal), Ok(()));
        waits.leave(1);
        // A place another sender freed goes to another such sender, or to a
        // fatal service, but never leaves the fatal services none.
        assert_eq!(waits.enter(9, Standing::Other), Ok(()));
        assert_eq!(waits.enter(10, Standing::Other), Err(WaitRefusal::Full));
        waits.leave(20);
        assert_eq!(waits.enter(21, Standing::Fatal), Ok(()));
    }

    /// The badges the sequence test draws senders from: two more than
    /// [`WAITS_MAX`], so the table fills and senders of both kinds are still
    /// left out.
    const BADGES: u64 = WAITS_MAX as u64 + 2;

    /// Whether the sequence test's sender `badge` is a fatal service: the
    /// first two, so a fatal service can be refused by another's request.
    fn fatal_badge(badge: u64) -> bool
    {
        badge <= 2
    }

    /// The standing of the sequence test's sender `badge`.
    fn standing(badge: u64) -> Standing
    {
        if fatal_badge(badge)
        {
            Standing::Fatal
        }
        else
        {
            Standing::Other
        }
    }

    /// The sequence test's length: enough to fill the table, be refused past
    /// it, free a slot and be admitted again.
    const STEPS: u32 = 6;

    /// One step of a sequence: an enter (`true`) or a leave of a badge.
    fn op(code: u64) -> (bool, u64)
    {
        (code % 2 == 0, code / 2 % BADGES + 1)
    }

    // Defect caught: a table whose count drifts from the requests in flight
    // (a refusal that counts, a leave that frees another sender's slot or
    // none, a slot never freed), so that the bound admits two requests of one
    // sender, a fourth in all or a third from the other senders, refuses a
    // sender once the requests that caused the refusal have ended, or refuses
    // a fatal service while no other fatal service's request is in flight.
    #[test]
    fn the_table_admits_exactly_what_the_bound_admits_after_any_sequence()
    {
        let ops = 2 * BADGES;
        for sequence in 0..ops.pow(STEPS)
        {
            let mut waits = ClientWaits::new();
            // The model: the senders with a request in flight.
            let mut model: Vec<u64> = Vec::new();
            let others = |model: &Vec<u64>| model.iter().filter(|&&b| !fatal_badge(b)).count();
            let mut code = sequence;
            for _ in 0..STEPS
            {
                let (enter, badge) = op(code % ops);
                code /= ops;
                if enter
                {
                    let fatal = fatal_badge(badge);
                    let expected = if model.contains(&badge)
                    {
                        Err(WaitRefusal::SenderBusy)
                    }
                    else if model.len() >= WAITS_MAX || (!fatal && others(&model) >= OTHERS_MAX)
                    {
                        Err(WaitRefusal::Full)
                    }
                    else
                    {
                        model.push(badge);
                        Ok(())
                    };
                    let got = waits.enter(badge, standing(badge));
                    assert_eq!(got, expected, "sequence {sequence}");
                    if fatal && got == Err(WaitRefusal::Full)
                    {
                        // The total is reached only with another fatal
                        // service's request in flight.
                        assert!(
                            model.iter().any(|&b| b != badge && fatal_badge(b)),
                            "sequence {sequence}: a fatal service held off by the others alone"
                        );
                    }
                }
                else
                {
                    waits.leave(badge);
                    model.retain(|&b| b != badge);
                }
                let mut held: Vec<u64> = waits.senders.iter().flatten().map(|s| s.badge).collect();
                held.sort_unstable();
                let mut want = model.clone();
                want.sort_unstable();
                assert_eq!(held, want, "sequence {sequence}");
            }
        }
    }
}
