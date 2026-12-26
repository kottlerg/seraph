// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/log-follow/src/lib.rs

//! The reader's side of logd's query interface, which every program that
//! follows the log shares (services/logd/docs/sinks.md § External sinks):
//! the slot table that names each entry's sender by its slot serial, the
//! ascending walk of the history from a cursor with the gaps it finds, and,
//! on seraph, the follower's kernel objects ([`Follower`]).
//!
//! Every exchange with logd goes through a [`Call`], the IPC call on a
//! query authority, so the table and the walk run on the host against
//! replies built with logd's own page builders ([`fake`]).

use std::collections::{BTreeMap, BTreeSet};

use ipc::IpcMessage;
use ipc::log_query::{
    HistoryEntries, HistoryEntryView, QUERY_OK, QUERY_STALE, SlotCursor, Walk, origin_entry,
    origin_request, reply_more, reply_status, slot_entry, slots_request,
};
use ipc::reply::{self, Fault};
use logd_codec::origin::OwnerKey;
use syscall_abi::SyscallError;

#[cfg(any(test, feature = "fake"))]
pub mod fake;
#[cfg(target_os = "seraph")]
mod follower;

#[cfg(target_os = "seraph")]
pub use follower::Follower;

/// The IPC call on a logd authority: the request, and the reply or the
/// kernel's error code.
pub type Call<'a> = dyn FnMut(&IpcMessage) -> Result<IpcMessage, i64> + 'a;

/// Why an exchange with logd failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error
{
    /// The IPC call, or a syscall of the follower, failed with this kernel
    /// error code.
    Call(i64),
    /// logd refused the request with this `ipc::log_query` status.
    Refused(u64),
    /// logd's reply is none the request has: a capability on the reply to a
    /// query, which carries none, or a subscription's without its token or its
    /// words. Every capability it delivered has been deleted.
    Malformed,
}

impl From<Fault> for Error
{
    fn from(fault: Fault) -> Self
    {
        match fault
        {
            Fault::Refused(status) => Self::Refused(status),
            Fault::Malformed => Self::Malformed,
        }
    }
}

impl Error
{
    /// Whether the error says the logd instance a call reached has ended: a
    /// read refused as another instance's (`QUERY_STALE`), as init-logd
    /// refuses every one before logd's handover, or a call its
    /// server's death woke (`Interrupted`, core/kernel/docs/ipc-internals.md).
    /// A stop of the calling process wakes a call the same way, which
    /// subscribing again also handles.
    #[must_use]
    pub fn ends_instance(self) -> bool
    {
        self == Self::Refused(QUERY_STALE) || self == Self::Call(SyscallError::Interrupted as i64)
    }
}

/// Make `request`, a request whose reply carries no capability, through
/// `call`; the reply when its status is [`QUERY_OK`].
///
/// # Errors
/// [`Error::Call`] for a failed call, [`Error::Malformed`] for a reply that
/// carries a capability, each one deleted ([`reply::capless`]), and
/// [`Error::Refused`] with the reply's status for any other.
pub fn ask(call: &mut Call<'_>, request: &IpcMessage) -> Result<IpcMessage, Error>
{
    let reply = call(request).map_err(Error::Call)?;
    judge(reply::capless(&reply))?;
    Ok(reply)
}

/// Whether `gated`, a reply the reply gate passed or refused for a
/// capability, answers its request: one whose status is [`QUERY_OK`]
/// ([`ask`]).
fn judge(gated: Result<&IpcMessage, Fault>) -> Result<(), Error>
{
    match reply_status(gated?.label)
    {
        QUERY_OK => Ok(()),
        status => Err(Error::Refused(status)),
    }
}

/// What a reader knows of one of logd's slots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slot
{
    /// The sender's badge.
    pub badge: u64,
    /// The display name; empty for a slot that registered none.
    pub name: Vec<u8>,
    /// The instance number of the name; 0 for a slot with no name.
    pub instance: u32,
    /// The slot's name generation when it was read.
    pub generation: u32,
    /// The slot's state when it was read: `ipc::log_query::SLOT_LIVE`, or the
    /// reason it was retired.
    pub state: u8,
    /// The profile name of the slot's session, which its label shows before
    /// its name (`[profile:name]`); `None` for a slot of the system's origin
    /// and a previous boot's slot, and [`UNKNOWN_PROFILE`] for a session
    /// origin logd no longer kept when the table was read
    /// (services/logd/docs/sinks.md § Session origin).
    pub profile: Option<Vec<u8>>,
    /// The owner the slot's entries are retained under, which the console
    /// format's `origin` field shows: the system's for a slot of the system's
    /// origin, none for a previous boot's slot of no origin, the class and
    /// owner `QUERY_ORIGIN` answers for one of a session's or a previous
    /// boot's origin; `None` for an origin logd no longer kept when the table
    /// was read (services/logd/docs/ipc-interface.md § History).
    pub owner: Option<OwnerKey>,
}

/// What a reader read of one session reference's origin.
#[derive(Clone, Debug)]
struct Known
{
    /// The session's profile name; empty for a previous boot's origin, and
    /// [`UNKNOWN_PROFILE`] for one logd no longer keeps.
    profile: Vec<u8>,
    /// The origin's owner key; `None` for one logd no longer keeps.
    owner: Option<OwnerKey>,
}

/// The profile a slot's label shows for a session origin `QUERY_ORIGIN`
/// answers `QUERY_STALE`: one logd dropped between the reads.
pub const UNKNOWN_PROFILE: &[u8] = b"?";

/// The slots logd reported, by slot serial, which a history entry names its
/// sender by. A serial the table lacks, or holds at a generation below an
/// entry's, is read again from `QUERY_SLOTS`; one that is still absent is
/// the unnamed sender `?` (services/logd/docs/sinks.md § External sinks).
#[derive(Debug, Default)]
pub struct Slots
{
    by_serial: BTreeMap<u64, Slot>,
    /// Serials the last read of the whole table found absent. Serials are
    /// never reused within a logd instance, and logd drops a slot with its
    /// entries, so none of them comes back; the next read clears them, which
    /// keeps the set to the serials of the entries one read missed.
    absent: BTreeSet<u64>,
    /// Reads of the whole table made, so a walk knows a page caused one.
    reads: u64,
    /// The origin of each session reference the slots held name. logd never
    /// reuses a reference within an instance, so an origin read once stays
    /// its reference's; each read keeps those its slots name, which holds
    /// the map within logd's bound on the origins it keeps.
    origins: BTreeMap<u32, Known>,
}

impl Slots
{
    /// Read the whole table, live and retired slots, across every page.
    ///
    /// # Errors
    /// The [`Error`] of the first page that fails.
    pub fn read(call: &mut Call<'_>) -> Result<Self, Error>
    {
        let mut slots = Self::default();
        slots.refresh(call)?;
        Ok(slots)
    }

    /// Read the whole table again in place of what is held, so the slots
    /// held are those logd holds and the table stays within logd's bound
    /// however many senders a long-running reader sees come and go; on a
    /// failure, what is held is kept. A retired slot comes after a live one of
    /// the same badge, and each carries its own serial, so every row is kept.
    /// A slot of a session's or a previous boot's origin takes the origin's
    /// profile name and owner, read with `QUERY_ORIGIN` the first time a
    /// read names the reference.
    fn refresh(&mut self, call: &mut Call<'_>) -> Result<(), Error>
    {
        self.reads = self.reads.wrapping_add(1);
        let mut by_serial = BTreeMap::new();
        let mut origins = BTreeMap::new();
        let mut after: Option<SlotCursor> = None;
        loop
        {
            let reply = ask(call, &slots_request(after))?;
            let mut index = 0;
            while let Some(entry) = slot_entry(&reply, index)
            {
                let (profile, owner) = match entry.session
                {
                    0 if entry.unowned => (None, Some(OwnerKey::NONE)),
                    0 => (None, Some(OwnerKey::SYSTEM)),
                    session =>
                    {
                        let known = self.origin(session, &mut origins, call)?;
                        (Some(known.profile).filter(|p| !p.is_empty()), known.owner)
                    }
                };
                by_serial.insert(
                    entry.serial,
                    Slot {
                        badge: entry.badge,
                        name: entry.name().to_vec(),
                        instance: entry.instance,
                        generation: entry.generation,
                        state: entry.state,
                        profile,
                        owner,
                    },
                );
                after = Some(entry.cursor());
                index = index.saturating_add(1);
            }
            if !reply_more(reply.label) || index == 0
            {
                self.by_serial = by_serial;
                self.origins = origins;
                self.absent.clear();
                return Ok(());
            }
        }
    }

    /// The origin of session reference `session`, as this read (`fresh`) or
    /// an earlier one holds it, or as `QUERY_ORIGIN` answers it
    /// ([`UNKNOWN_PROFILE`] and no owner for an origin logd no longer
    /// keeps), kept in `fresh`.
    fn origin(
        &self,
        session: u32,
        fresh: &mut BTreeMap<u32, Known>,
        call: &mut Call<'_>,
    ) -> Result<Known, Error>
    {
        if let Some(known) = fresh.get(&session).or_else(|| self.origins.get(&session))
        {
            let known = known.clone();
            fresh.insert(session, known.clone());
            return Ok(known);
        }
        let unknown = || Known {
            profile: UNKNOWN_PROFILE.to_vec(),
            owner: None,
        };
        let known = match ask(call, &origin_request(session))
        {
            Ok(reply) => origin_entry(&reply).map_or_else(unknown, |origin| Known {
                profile: origin.profile().to_vec(),
                owner: Some(OwnerKey::of_session(origin.class, origin.owner)),
            }),
            Err(Error::Refused(QUERY_STALE)) => unknown(),
            Err(e) => return Err(e),
        };
        fresh.insert(session, known.clone());
        Ok(known)
    }

    /// The slot of serial `serial` for an entry retained at name generation
    /// `generation`, reading the table again when it lacks the serial or holds
    /// an older generation; `None` for a serial logd no longer holds.
    ///
    /// # Errors
    /// The [`Error`] of a failed read of the table.
    pub fn resolve(
        &mut self,
        serial: u64,
        generation: u32,
        call: &mut Call<'_>,
    ) -> Result<Option<&Slot>, Error>
    {
        let stale = match self.by_serial.get(&serial)
        {
            Some(slot) => slot.generation < generation,
            None => !self.absent.contains(&serial),
        };
        if stale
        {
            self.refresh(call)?;
            if !self.by_serial.contains_key(&serial)
            {
                self.absent.insert(serial);
            }
        }
        Ok(self.by_serial.get(&serial))
    }

    /// Every slot held, in ascending serial.
    pub fn iter(&self) -> impl Iterator<Item = &Slot>
    {
        self.by_serial.values()
    }

    /// Every slot held with its serial, in ascending serial.
    pub fn by_serial(&self) -> impl Iterator<Item = (u64, &Slot)>
    {
        self.by_serial.iter().map(|(&serial, slot)| (serial, slot))
    }
}

/// What a reader makes of one page of an ascending walk ([`read_up`]).
pub trait Page
{
    /// Drop what the page holds: a page that was not written.
    fn clear(&mut self);

    /// Take `entry`, of the slot `slot` (`None`: logd no longer holds it),
    /// with `missing` entries between it and the entry before it, or the
    /// walk's cursor for the first. On an unfiltered walk on an authority
    /// that reads the whole history (`logd.query`, `logd.follow`) they are
    /// entries the history evicted before the reader reached them; on a
    /// session's `logd.read` they are also the entries its read scope hides,
    /// so such a reader must not report them as lost.
    fn add(&mut self, entry: &HistoryEntryView<'_>, slot: Option<&Slot>, missing: u64);

    /// Write what the page holds: its entries are the instance's.
    fn write(&mut self);
}

/// An oldest-first walk from the `seq` `*cursor` (0: the oldest) of the
/// instance `epoch` (0: no check), each page's request made by `request`
/// from its walk, handing each entry to `page` and writing it page by page.
/// `*cursor` is moved past each page once it is written, so a walk that
/// fails resumes after the last entry it wrote. `QUERY_SLOTS` carries no
/// epoch, so a page whose senders read the table again is written only once
/// the page's request, asked again, confirms the instance is still
/// `epoch`'s: a logd that ended before the read leaves a table of its
/// successor's names.
///
/// # Errors
/// The [`Error`] of the first page or table read that fails,
/// `Refused(QUERY_STALE)` when logd is another instance than `epoch`'s.
pub fn read_up(
    cursor: &mut u64,
    epoch: u64,
    request: &dyn Fn(Walk) -> IpcMessage,
    slots: &mut Slots,
    call: &mut Call<'_>,
    page: &mut dyn Page,
) -> Result<(), Error>
{
    loop
    {
        let walk = request(Walk::Up {
            from: *cursor,
            epoch,
        });
        let reply = ask(call, &walk)?;
        let reads = slots.reads;
        page.clear();
        let mut next = *cursor;
        let mut any = false;
        for entry in HistoryEntries::new(&reply)
        {
            let missing = entry.seq.saturating_sub(next);
            next = entry.seq.saturating_add(1);
            any = true;
            let slot = slots.resolve(entry.serial, entry.generation, call)?;
            page.add(&entry, slot, missing);
        }
        if epoch != 0 && slots.reads != reads
        {
            ask(call, &walk)?;
        }
        if !any
        {
            return Ok(());
        }
        page.write();
        *cursor = next;
        if !reply_more(reply.label)
        {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests
{
    use ipc::log_labels::{Class, OwnerId, QUERY_HISTORY, QUERY_SLOTS};
    use ipc::log_query::{HistoryRequest, QUERY_DENIED, SLOT_LIVE};

    use super::*;
    use crate::fake::{Logd, kept, kept_at, table};

    /// One entry as a page took it: its `seq`, its slot's name, and the
    /// entries missing before it.
    type Taken = (u64, Option<Vec<u8>>, u64);

    /// A page that keeps what it is written.
    #[derive(Default)]
    struct Collect
    {
        page: Vec<Taken>,
        out: Vec<Taken>,
    }

    impl Page for Collect
    {
        fn clear(&mut self)
        {
            self.page.clear();
        }

        fn add(&mut self, entry: &HistoryEntryView<'_>, slot: Option<&Slot>, missing: u64)
        {
            self.page
                .push((entry.seq, slot.map(|s| s.name.clone()), missing));
        }

        fn write(&mut self)
        {
            self.out.append(&mut self.page);
        }
    }

    impl Collect
    {
        fn seqs(&self) -> Vec<u64>
        {
            self.out.iter().map(|t| t.0).collect()
        }
    }

    fn unfiltered(walk: Walk) -> IpcMessage
    {
        HistoryRequest {
            badge: None,
            walk,
            least: None,
        }
        .message()
    }

    // Defect caught: an ascending walk that skips or repeats an entry at a
    // page boundary, resumes from the wrong `seq`, writes when nothing is
    // new, or reads another logd instance's entries as its own.
    #[test]
    fn an_ascending_walk_reads_every_entry_from_its_cursor()
    {
        let mut logd = Logd::new(table(), kept(40));
        let mut call = |m: &IpcMessage| Ok(logd.reply(m));
        let mut slots = Slots::read(&mut call).unwrap();
        let mut page = Collect::default();
        let mut next = 0;
        read_up(&mut next, 77, &unfiltered, &mut slots, &mut call, &mut page).unwrap();
        assert_eq!(next, 41);
        assert_eq!(page.seqs(), (1..=40).collect::<Vec<_>>());
        assert_eq!(page.out[0].1.as_deref(), Some(&b"vfsd"[..]));
        page.out.clear();
        read_up(&mut next, 77, &unfiltered, &mut slots, &mut call, &mut page).unwrap();
        assert_eq!(next, 41);
        assert_eq!(page.out, Vec::new());
        assert_eq!(
            read_up(&mut next, 78, &unfiltered, &mut slots, &mut call, &mut page),
            Err(Error::Refused(QUERY_STALE))
        );
        assert_eq!(next, 41);
        assert_eq!(page.out, Vec::new());
    }

    // Defect caught: a gap not counted, counted twice, or counted against
    // the wrong entry, at the walk's start, inside a page or across a page
    // boundary.
    #[test]
    fn each_entry_carries_the_entries_missing_before_it()
    {
        let held: Vec<u64> = (3..=90).filter(|s| s % 7 != 0 && s % 11 != 0).collect();
        let mut logd = Logd::new(table(), kept_at(held.iter().copied()));
        let mut call = |m: &IpcMessage| Ok(logd.reply(m));
        let mut slots = Slots::read(&mut call).unwrap();
        let mut page = Collect::default();
        let mut next = 0;
        read_up(&mut next, 77, &unfiltered, &mut slots, &mut call, &mut page).unwrap();
        assert_eq!(page.seqs(), held);
        let mut before = 0;
        for &(seq, _, missing) in &page.out
        {
            assert_eq!(missing, seq - before, "seq {seq}");
            before = seq + 1;
        }
        assert_eq!(page.out[0].2, 3);
        let total: u64 = page.out.iter().map(|t| t.2).sum();
        assert_eq!(total, 91 - held.len() as u64);
        assert_eq!(next, 91);
        // A walk resumed past a gap counts only what it has not counted.
        logd.entries = kept_at([95, 96]);
        page.out.clear();
        let mut call = |m: &IpcMessage| Ok(logd.reply(m));
        read_up(&mut next, 77, &unfiltered, &mut slots, &mut call, &mut page).unwrap();
        assert_eq!(
            page.out,
            vec![
                (95, Some(b"vfsd".to_vec()), 4),
                (96, Some(b"vfsd".to_vec()), 0)
            ]
        );
    }

    // Defect caught: a page of one logd instance written under the names of
    // the next, when the instance ends between the page and the table read
    // its senders cause, which carries no epoch.
    #[test]
    fn a_page_is_written_only_once_its_instance_outlives_the_table_read()
    {
        for restart in [false, true]
        {
            let mut logd = Logd::new(table(), kept(10));
            let mut empty = Logd::new(Vec::new(), Vec::new());
            let mut slots = Slots::read(&mut |m: &IpcMessage| Ok(empty.reply(m))).unwrap();
            let mut history_calls = 0;
            let mut call = |m: &IpcMessage| {
                if m.label == QUERY_SLOTS && restart
                {
                    logd.epoch = 78;
                }
                if m.label == QUERY_HISTORY
                {
                    history_calls += 1;
                }
                Ok(logd.reply(m))
            };
            let mut page = Collect::default();
            let mut cursor = 0;
            let walked = read_up(
                &mut cursor,
                77,
                &unfiltered,
                &mut slots,
                &mut call,
                &mut page,
            );
            if restart
            {
                assert_eq!(walked, Err(Error::Refused(QUERY_STALE)));
                assert_eq!(page.out, Vec::new());
                assert_eq!(cursor, 0);
            }
            else
            {
                assert_eq!(walked, Ok(()));
                assert_eq!(page.out.len(), 10);
                // The pages a known table walks, and one confirmation of the
                // page that read the table.
                let mut known = Logd::new(table(), kept(10));
                let mut pages = 0;
                let mut call = |m: &IpcMessage| {
                    pages += usize::from(m.label == QUERY_HISTORY);
                    Ok(known.reply(m))
                };
                let mut table = Slots::read(&mut call).unwrap();
                read_up(
                    &mut 0,
                    77,
                    &unfiltered,
                    &mut table,
                    &mut call,
                    &mut Collect::default(),
                )
                .unwrap();
                assert_eq!(history_calls, pages + 1);
            }
        }
    }

    // Defect caught: a follower that, when a call fails mid-walk, loses the
    // entries it wrote and writes them again, or skips the page it failed
    // on, once it resumes.
    #[test]
    fn a_failed_walk_resumes_after_the_last_entry_it_wrote()
    {
        let mut logd = Logd::new(table(), kept(400));
        let mut slots = Slots::read(&mut |m: &IpcMessage| Ok(logd.reply(m))).unwrap();
        let mut calls = 0;
        let mut failing = |m: &IpcMessage| {
            calls += 1;
            if calls == 2
            {
                Err(-16)
            }
            else
            {
                Ok(logd.reply(m))
            }
        };
        let mut page = Collect::default();
        let mut cursor = 0;
        let failed = read_up(
            &mut cursor,
            77,
            &unfiltered,
            &mut slots,
            &mut failing,
            &mut page,
        );
        assert_eq!(failed, Err(Error::Call(-16)));
        assert!(cursor > 1);
        assert_eq!(page.seqs(), (1..cursor).collect::<Vec<_>>());
        read_up(
            &mut cursor,
            77,
            &unfiltered,
            &mut slots,
            &mut failing,
            &mut page,
        )
        .unwrap();
        assert_eq!(page.seqs(), (1..=400).collect::<Vec<_>>());
        assert_eq!(cursor, 401);
    }

    // Defect caught: an entry of a slot created after the table was read
    // left unresolved, an entry of a renamed slot resolved to its old name,
    // or the table read again for every entry of a slot logd no longer
    // holds.
    #[test]
    fn a_sender_is_resolved_by_reading_the_table_again_once()
    {
        let mut logd = Logd::new(vec![(5, SLOT_LIVE, 1, 1, 1, "vfsd")], Vec::new());
        let mut slots = Slots::read(&mut |m: &IpcMessage| Ok(logd.reply(m))).unwrap();
        logd.slots.push((9, SLOT_LIVE, 2, 1, 1, "late"));
        let late = slots
            .resolve(2, 1, &mut |m: &IpcMessage| Ok(logd.reply(m)))
            .unwrap()
            .cloned();
        assert_eq!(late.map(|s| s.name), Some(b"late".to_vec()));
        logd.slots[0].3 = 2;
        logd.slots[0].5 = "renamed";
        let mut call = |m: &IpcMessage| Ok(logd.reply(m));
        let renamed = slots.resolve(1, 2, &mut call).unwrap().cloned();
        assert_eq!(renamed.map(|s| s.name), Some(b"renamed".to_vec()));
        assert!(slots.resolve(3, 1, &mut call).unwrap().is_none());
        assert!(slots.resolve(3, 1, &mut call).unwrap().is_none());
        assert!(slots.resolve(1, 2, &mut call).unwrap().is_some());
        assert_eq!(
            slots.iter().map(|s| s.badge).collect::<Vec<_>>(),
            vec![5, 9]
        );
        // The first read, then one each for serial 2, serial 1's new
        // generation and serial 3, which is then known absent.
        assert_eq!(logd.slot_reads, 4);
    }

    // Defect caught: a long-running reader's table growing with every slot
    // logd has since dropped, or with every serial it once found absent.
    #[test]
    fn the_table_held_is_the_one_the_last_read_found()
    {
        let mut logd = Logd::new(
            vec![
                (5, SLOT_LIVE, 1, 1, 1, "vfsd"),
                (6, SLOT_LIVE, 2, 1, 1, "gone"),
            ],
            Vec::new(),
        );
        let mut slots = Slots::read(&mut |m: &IpcMessage| Ok(logd.reply(m))).unwrap();
        logd.slots.remove(1);
        logd.slots.push((7, SLOT_LIVE, 3, 1, 1, "next"));
        let mut call = |m: &IpcMessage| Ok(logd.reply(m));
        assert!(slots.resolve(4, 1, &mut call).unwrap().is_none());
        assert_eq!(
            slots.iter().map(|s| s.badge).collect::<Vec<_>>(),
            vec![5, 7]
        );
        assert_eq!(slots.absent.iter().copied().collect::<Vec<_>>(), vec![4]);
        drop(call);
        logd.slots.push((8, SLOT_LIVE, 5, 1, 1, "last"));
        let mut call = |m: &IpcMessage| Ok(logd.reply(m));
        assert!(slots.resolve(5, 1, &mut call).unwrap().is_some());
        assert!(slots.absent.is_empty());
        assert_eq!(
            slots.iter().map(|s| s.badge).collect::<Vec<_>>(),
            vec![5, 7, 8]
        );
    }

    // Defect caught: a capability on logd's reply to a query left in the
    // reader's CSpace, one more for each page it reads.
    #[test]
    fn a_reply_to_a_query_leaves_no_capability()
    {
        let page = IpcMessage::builder(ipc::log_query::reply_label(QUERY_OK, 0, false));
        let stale = IpcMessage::builder(QUERY_STALE);
        for (reply, caps) in [(page.cap(8), &[8][..]), (stale.cap(8).cap(9), &[8, 9])]
        {
            let mut deleted = Vec::new();
            let got = judge(reply::capless_with(&reply.build(), |cap| deleted.push(cap)));
            assert_eq!(got, Err(Error::Malformed));
            assert_eq!(deleted, caps);
        }
        assert!(!Error::Malformed.ends_instance());
        let refused = IpcMessage::new(QUERY_STALE);
        assert_eq!(
            judge(reply::capless(&refused)),
            Err(Error::Refused(QUERY_STALE))
        );
    }

    // Defect caught: a follower that ends on a restarted logd's refusal or
    // on the interrupted call of its death, or subscribes again on another
    // error.
    #[test]
    fn only_a_stale_read_or_an_interrupted_call_ends_the_instance()
    {
        assert!(Error::Refused(QUERY_STALE).ends_instance());
        assert!(Error::Call(SyscallError::Interrupted as i64).ends_instance());
        assert!(!Error::Refused(ipc::log_query::QUERY_DENIED).ends_instance());
        assert!(!Error::Call(SyscallError::OutOfMemory as i64).ends_instance());
    }

    // Defect caught: a previous boot's slot labelled with its origin's empty
    // profile, its owner lost, or one of no origin read as the system's.
    #[test]
    fn a_previous_slot_takes_its_origins_owner_and_no_profile()
    {
        let mut logd = Logd::new(table(), Vec::new());
        logd.sessions = vec![(1, 6)];
        logd.origins = vec![(6, "")];
        logd.unowned = vec![2];
        let mut call = |m: &IpcMessage| Ok(logd.reply(m));
        let slots = Slots::read(&mut call).unwrap();
        let slot = |serial: u64| slots.by_serial[&serial].clone();
        assert_eq!(slot(1).profile, None);
        assert_eq!(
            slot(1).owner,
            Some(OwnerKey::of_session(Class::Server, OwnerId([2; 16])))
        );
        assert_eq!(
            (slot(2).profile, slot(2).owner),
            (None, Some(OwnerKey::NONE))
        );
        assert_eq!(slot(3).owner, Some(OwnerKey::SYSTEM));
    }

    // Defect caught: a session sender's slot without its session's profile,
    // a system sender's slot given one, an origin logd no longer keeps taken
    // for a failed read, or a profile asked again on every read, or once per
    // slot of the session.
    #[test]
    fn a_session_slot_carries_its_profile_read_once()
    {
        let mut logd = Logd::new(table(), Vec::new());
        logd.sessions = vec![(1, 4), (2, 4), (3, 9)];
        logd.origins = vec![(4, "svc-test.1")];
        let mut call = |m: &IpcMessage| Ok(logd.reply(m));
        let mut slots = Slots::read(&mut call).unwrap();
        let profile = |slots: &Slots, serial: u64| slots.by_serial[&serial].profile.clone();
        assert_eq!(profile(&slots, 1).as_deref(), Some(&b"svc-test.1"[..]));
        assert_eq!(profile(&slots, 2).as_deref(), Some(&b"svc-test.1"[..]));
        assert_eq!(profile(&slots, 3).as_deref(), Some(UNKNOWN_PROFILE));
        assert_eq!(profile(&slots, 4), None);
        let owner = |slots: &Slots, serial: u64| slots.by_serial[&serial].owner;
        let session = OwnerKey::of_session(Class::Interactive, OwnerId([1; 16]));
        assert_eq!(owner(&slots, 1), Some(session));
        assert_eq!(owner(&slots, 3), None);
        assert_eq!(owner(&slots, 4), Some(OwnerKey::SYSTEM));
        slots.refresh(&mut call).unwrap();
        assert_eq!(profile(&slots, 1).as_deref(), Some(&b"svc-test.1"[..]));
        drop(call);
        assert_eq!(logd.origin_reads, 2);
        let mut call = |m: &IpcMessage| {
            Ok(
                if m.label == ipc::log_labels::QUERY_ORIGIN
                {
                    ipc::log_query::refusal(QUERY_DENIED)
                }
                else
                {
                    logd.reply(m)
                },
            )
        };
        assert_eq!(
            Slots::read(&mut call).map(|_| ()),
            Err(Error::Refused(QUERY_DENIED))
        );
    }
}
