// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/log-follow/src/fake.rs

//! logd's side of the query and sink-control labels for host tests, answered
//! with logd's own page builders (`logd_codec::query`), so a reader's walks
//! are checked against the pages logd sends. A request that does not decode
//! is refused `QUERY_INVALID`.

use ipc::IpcMessage;
use ipc::gate::{REQUEST_REFUSED, Refusal};
use ipc::log_control::{SINK_SERVED, SINK_UNSERVED, SetRequest, SinkView, list_end, list_index};
use ipc::log_labels::{
    Class, OwnerId, ProfileName, QUERY_HISTORY, QUERY_ORIGIN, QUERY_SLOT_IDENTITY, QUERY_SLOTS,
    SINK_LIST, SINK_SET, SessionId,
};
use ipc::log_query::{
    ENTRY_TEXT, HistoryEntryView, HistoryRequest, ORIGIN_LIVE, OriginEntry, OriginSession,
    QUERY_INVALID, QUERY_NO_SINK, QUERY_OK, QUERY_STALE, SLOT_EVICTED_DEATH, SLOT_LIVE, SlotFields,
    SlotIdentity, Walk, decode_origin_request, decode_slot_identity_request, decode_slots_request,
    origin_reply, refusal, reply_label,
};
use ipc::stream_labels::{LEVEL_INFO, LEVEL_WARN};
use logd_codec::origin::OwnerKey;
use logd_codec::query::{HistoryRow, history_page, slot_page};

/// A slot row: badge, state, serial, generation, instance, name.
pub type Row = (u64, u8, u64, u32, u32, &'static str);

/// A history entry: seq, serial, generation, level, text. Its timestamp is
/// its `seq` in milliseconds.
pub type Kept = (u64, u64, u32, u64, String);

/// A fake logd: its slot table, its history, its instance and its sinks.
pub struct Logd
{
    pub slots: Vec<Row>,
    pub entries: Vec<Kept>,
    /// The instance's epoch, which an ascending walk names.
    pub epoch: u64,
    /// Each sink's name and settings; the first is served.
    pub sinks: Vec<(&'static str, String)>,
    /// Reads of the whole slot table: requests from the first page.
    pub slot_reads: usize,
    /// Refuse every request as logd's request gate refuses one on a badge
    /// without the right it needs.
    pub deny: bool,
    /// The session reference of each slot serial listed; 0, the system's
    /// origin, for any other.
    pub sessions: Vec<(u64, u32)>,
    /// The profile name of each session origin kept, by reference, of class
    /// interactive and owner `[1; 16]`; an empty name is a previous boot's
    /// origin of class server and owner `[2; 16]`. Any other reference is
    /// refused `QUERY_STALE`.
    pub origins: Vec<(u32, &'static str)>,
    /// The slot serials listed as previous boot's slots of no origin
    /// (`unowned`).
    pub unowned: Vec<u64>,
    /// `QUERY_ORIGIN` requests answered.
    pub origin_reads: usize,
    /// The app identity of each slot serial listed; any other slot of the
    /// table answers [`SlotIdentity::Unknown`], and a serial the table does
    /// not hold is refused `QUERY_STALE`.
    pub identities: Vec<(u64, SlotIdentity<'static>)>,
}

impl Logd
{
    /// A logd of epoch 77 holding `slots` and `entries`, with the sinks
    /// `serial` and `framebuffer`.
    #[must_use]
    pub fn new(slots: Vec<Row>, entries: Vec<Kept>) -> Self
    {
        Self {
            slots,
            entries,
            epoch: 77,
            sinks: vec![
                ("serial", "level=info,pace=hold".into()),
                ("framebuffer", "level=warn".into()),
            ],
            slot_reads: 0,
            deny: false,
            sessions: Vec::new(),
            origins: Vec::new(),
            unowned: Vec::new(),
            origin_reads: 0,
            identities: Vec::new(),
        }
    }

    /// logd's reply to `msg`.
    pub fn reply(&mut self, msg: &IpcMessage) -> IpcMessage
    {
        if self.deny
        {
            return IpcMessage::builder(REQUEST_REFUSED)
                .word(0, Refusal::MissingRight.code())
                .build();
        }
        match msg.label
        {
            QUERY_SLOTS => self.slots(msg),
            QUERY_HISTORY => self.history(msg),
            QUERY_ORIGIN => self.origin(msg),
            QUERY_SLOT_IDENTITY => self.identity(msg),
            SINK_LIST => self.list(msg),
            SINK_SET => self.set(msg),
            _ => refusal(QUERY_INVALID),
        }
    }

    fn slots(&mut self, msg: &IpcMessage) -> IpcMessage
    {
        let Ok(after) = decode_slots_request(msg)
        else
        {
            return refusal(QUERY_INVALID);
        };
        if after.is_none()
        {
            self.slot_reads = self.slot_reads.saturating_add(1);
        }
        let session_of = |serial: u64| {
            self.sessions
                .iter()
                .find(|&&(s, _)| s == serial)
                .map_or(0, |&(_, session)| session)
        };
        let rows = || {
            self.slots
                .iter()
                .map(
                    |&(badge, state, serial, generation, instance, name)| SlotFields {
                        badge,
                        state,
                        exit_reason: 0,
                        serial,
                        generation,
                        instance,
                        session: session_of(serial),
                        service: false,
                        unowned: self.unowned.contains(&serial),
                        crash_report: false,
                        name: name.as_bytes(),
                    },
                )
        };
        let (page, more) = slot_page(rows, after);
        page.reply(more)
    }

    fn origin(&mut self, msg: &IpcMessage) -> IpcMessage
    {
        let session = match decode_origin_request(msg)
        {
            Ok(session) => session,
            Err(status) => return refusal(status),
        };
        self.origin_reads = self.origin_reads.saturating_add(1);
        let name = self
            .origins
            .iter()
            .find(|&&(s, _)| s == session)
            .map(|&(_, name)| name);
        if name == Some("")
        {
            return origin_reply(&OriginEntry {
                class: Class::Server,
                ended: true,
                owner: OwnerId([2; 16]),
                session: None,
            });
        }
        match name.and_then(|name| ProfileName::new(name.as_bytes()))
        {
            Some(profile) => origin_reply(&OriginEntry {
                class: Class::Interactive,
                ended: false,
                owner: OwnerId([1; 16]),
                session: Some(OriginSession {
                    id: SessionId {
                        slot: u16::try_from(session).unwrap_or(u16::MAX),
                        generation: 1,
                    },
                    profile,
                }),
            }),
            None => refusal(QUERY_STALE),
        }
    }

    fn identity(&self, msg: &IpcMessage) -> IpcMessage
    {
        let serial = match decode_slot_identity_request(msg)
        {
            Ok(serial) => serial,
            Err(status) => return refusal(status),
        };
        if !self.slots.iter().any(|r| r.2 == serial)
        {
            return refusal(QUERY_STALE);
        }
        self.identities
            .iter()
            .find(|&&(s, _)| s == serial)
            .map_or(SlotIdentity::Unknown, |&(_, identity)| identity)
            .reply()
            .unwrap_or_else(|| refusal(QUERY_INVALID))
    }

    fn badge_of(&self, serial: u64) -> u64
    {
        self.slots.iter().find(|r| r.2 == serial).map_or(0, |r| r.0)
    }

    fn row<'a>(&self, e: &'a Kept) -> HistoryRow<'a>
    {
        HistoryRow {
            badge: self.badge_of(e.1),
            owner: OwnerKey::SYSTEM,
            entry: HistoryEntryView {
                seq: e.0,
                us: e.0.saturating_mul(1000),
                serial: e.1,
                generation: e.2,
                level: u8::try_from(e.3).unwrap_or(u8::MAX),
                kind: ENTRY_TEXT,
                origin: ORIGIN_LIVE,
                bytes: e.4.as_bytes(),
            },
        }
    }

    fn history(&self, msg: &IpcMessage) -> IpcMessage
    {
        let Ok(req) = HistoryRequest::decode(msg)
        else
        {
            return refusal(QUERY_INVALID);
        };
        let row = |e| self.row(e);
        let (page, more) = match req.walk
        {
            Walk::Down { before } => history_page(
                self.entries
                    .iter()
                    .rev()
                    .filter(|e| before.is_none_or(|b| e.0 < b))
                    .map(row),
                &req,
            ),
            Walk::Up { from, epoch } =>
            {
                if epoch != 0 && epoch != self.epoch
                {
                    return refusal(QUERY_STALE);
                }
                history_page(self.entries.iter().filter(|e| e.0 >= from).map(row), &req)
            }
        };
        page.reply(more)
    }

    fn list(&self, msg: &IpcMessage) -> IpcMessage
    {
        let Ok(index) = usize::try_from(list_index(msg))
        else
        {
            return refusal(QUERY_INVALID);
        };
        let Some((name, settings)) = self.sinks.get(index)
        else
        {
            return list_end();
        };
        let at = u64::try_from(index).unwrap_or(u64::MAX);
        SinkView {
            state: if index == 0
            {
                SINK_SERVED
            }
            else
            {
                SINK_UNSERVED
            },
            cursor: at.saturating_add(10),
            drops: at,
            name: name.as_bytes(),
            settings: settings.as_bytes(),
        }
        .reply(index.saturating_add(1) < self.sinks.len())
        .unwrap_or_else(|| refusal(QUERY_INVALID))
    }

    fn set(&mut self, msg: &IpcMessage) -> IpcMessage
    {
        let Ok(req) = SetRequest::decode(msg)
        else
        {
            return refusal(QUERY_INVALID);
        };
        let settings = String::from_utf8_lossy(req.settings).into_owned();
        match self
            .sinks
            .iter_mut()
            .find(|(n, _)| n.as_bytes() == req.name)
        {
            Some((_, held)) =>
            {
                *held = settings;
                IpcMessage::new(reply_label(QUERY_OK, 0, false))
            }
            None => refusal(QUERY_NO_SINK),
        }
    }
}

/// Twelve slots, more than two `QUERY_SLOTS` pages: vfsd's first instance
/// live and retired under one badge, a second vfsd, and fillers.
#[must_use]
pub fn table() -> Vec<Row>
{
    let mut rows: Vec<Row> = vec![
        (5, SLOT_LIVE, 1, 1, 1, "vfsd"),
        (5, SLOT_EVICTED_DEATH, 2, 1, 1, "vfsd"),
        (6, SLOT_LIVE, 3, 1, 2, "vfsd"),
        (8, SLOT_LIVE, 4, 1, 1, "fatfs"),
    ];
    for i in 0..8
    {
        rows.push((i + 100, SLOT_LIVE, i + 10, 1, 1, "filler"));
    }
    rows
}

/// The entries `seqs` in order: the `seq` `s` of the slot of [`table`]
/// with serial 1, 2, 3, 4 or 10 as `s % 5` is 0 to 4, long enough that a reply holds
/// only a few, at warn every third `seq` and info otherwise; each entry's
/// text is `entry <seq> ` and padding.
#[must_use]
pub fn kept_at(seqs: impl IntoIterator<Item = u64>) -> Vec<Kept>
{
    const SERIALS: [u64; 5] = [1, 2, 3, 4, 10];
    seqs.into_iter()
        .map(|seq| {
            let turn = usize::try_from(seq % 5).unwrap_or(0);
            let serial = SERIALS.get(turn).copied().unwrap_or(1);
            let level = if seq % 3 == 0 { LEVEL_WARN } else { LEVEL_INFO };
            (
                seq,
                serial,
                1,
                level,
                format!("entry {seq} {}", "x".repeat(100)),
            )
        })
        .collect()
}

/// [`kept_at`] of the `seq`s 1 to `n`.
#[must_use]
pub fn kept(n: u64) -> Vec<Kept>
{
    kept_at(1..=n)
}
