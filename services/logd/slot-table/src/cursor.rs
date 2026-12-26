// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/logd/slot-table/src/cursor.rs

//! A device sink's place in the journal ([`Cursor`]): the entry its writer
//! takes next, and the entries it dropped, counted until its output names them
//! (`services/logd/docs/sinks.md` § Drops). The owner steps it for the sink's
//! writer ([`Cursor::step`]) and settles it by what became of the write
//! ([`Cursor::settle`], [`Cursor::release`]); the copy of an entry, its
//! rendering and the driver's calls are the binary's.

use ipc::log_badges::LOG_BADGE_LOGD;
use ipc::stream_labels::{LEVEL_EMERGENCY, LEVEL_NOTICE, level_or_info};
use logd_codec::settings::{Pace, SinkSettings};

use crate::{Mark, SlotTable};

/// What a sink's writer does next ([`Cursor::step`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step
{
    /// Nothing the sink shows is left above the cursor.
    Idle,
    /// Write the line naming this many dropped entries to the sink's own
    /// output: a `hold` sink's drops, before the next entry it writes.
    Drops(u64),
    /// Write the entry of this `seq`, which the history holds.
    Entry(u64),
}

/// What a writer wrote, for [`Cursor::settle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Written
{
    /// The line of [`Step::Drops`].
    Drops,
    /// The entry of [`Step::Entry`], by its `seq`.
    Entry(u64),
}

/// What became of a write, for [`Cursor::settle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome
{
    /// The driver took it whole.
    Whole,
    /// It did not.
    Lost,
}

/// A sink's place in the journal.
#[derive(Clone, Copy, Debug, Default)]
pub struct Cursor
{
    /// The `seq` of the next entry the sink writes or passes: every entry
    /// before it is written, passed, or dropped.
    next: u64,
    /// The entry the sink's writer has copied and is writing, whose eviction
    /// is no drop of the sink's ([`Mark::taken`]).
    taken: Option<u64>,
    /// The `seq` after the last emergency entry the sink moved past: its next
    /// emergency walk looks back no further, so no entry is walked twice.
    walked: u64,
    /// The [`Self::walked`] the emergency entry being written sets once the
    /// sink moves past it ([`Self::settle`]); an entry a driver lost with
    /// its endpoint is taken, and walked, again for the next driver.
    walk_end: Option<u64>,
    /// Entries the sink has dropped that no notice of its names and no line
    /// its driver took has named.
    owed: u64,
    /// The part of [`Self::owed`] the line being written names, which is owed
    /// until the driver took the line whole.
    naming: u64,
    /// Whether the driver did not take the sink's last report of its drops:
    /// the next one waits until the sink has taken another entry, so a driver
    /// that refuses every write is not sent reports without end.
    deferred: bool,
    /// Entries the sink has dropped since logd started, which `SINK_LIST`
    /// reports.
    drops: u64,
    /// A `skip` sink's drop notice the journal holds and the sink has not
    /// moved past: its `seq` and the count it names, which later drops are
    /// added to, so the notices do not multiply.
    notice: Option<(u64, u64)>,
}

impl Cursor
{
    /// The `seq` of the next entry the sink writes or passes.
    #[must_use]
    pub const fn next(&self) -> u64
    {
        self.next
    }

    /// Entries the sink has dropped since logd started.
    #[must_use]
    pub const fn drops(&self) -> u64
    {
        self.drops
    }

    /// The `seq` the sink's emergency walk looks back to at most.
    #[must_use]
    pub const fn walked(&self) -> u64
    {
        self.walked
    }

    /// The mark of a running sink at this cursor in `settings`; `None` while
    /// its level is `off`.
    #[must_use]
    pub fn mark(&self, settings: &SinkSettings) -> Option<Mark>
    {
        settings.level.map(|least| Mark {
            from: self.next,
            taken: self.taken,
            least,
            relayed: settings.relayed,
            previous: settings.previous,
            pace: settings.pace,
        })
    }

    /// Start at `next`, owing nothing before it: no drop to report, and no
    /// notice to add to. An entry the writer has taken, and its walk, stay
    /// the writer's to settle ([`Self::settle`], [`Self::release`]), so a
    /// walk written meanwhile still moves [`Self::walked`].
    pub const fn start_at(&mut self, next: u64)
    {
        self.next = next;
        self.owed = 0;
        self.naming = 0;
        self.deferred = false;
        self.notice = None;
    }

    /// Pass every entry before `next`, none of which the sink owes.
    pub fn pass_to(&mut self, next: u64)
    {
        self.next = self.next.max(next);
    }

    /// Count `count` more entries the sink dropped, to report and in its
    /// total.
    const fn drop_entries(&mut self, count: u64)
    {
        self.owed = self.owed.saturating_add(count);
        self.drops = self.drops.saturating_add(count);
    }

    /// The next step of the writer of sink `sink`, named `what`, in
    /// `settings`: take the drops `table`'s history counted for the sink,
    /// report them, and take the next entry the sink shows, passing those it
    /// does not. A `hold` sink reports them as [`Step::Drops`] before the
    /// next entry, a `skip` sink as its notice in the journal
    /// ([`Self::retain_notice`]), stamped by `now_us`, before it looks for
    /// the next entry: so a notice it takes names every drop counted by then,
    /// and one it has just retained is above the cursor for this same step.
    /// An `off` sink's cursor follows the newest entry, and it counts no
    /// drops.
    ///
    /// The caller moves the sink's mark with the cursor, and wakes the other
    /// writers and the subscribers when an entry was retained.
    pub fn step(
        &mut self,
        sink: usize,
        what: &str,
        settings: &SinkSettings,
        now_us: impl Fn() -> u64,
        table: &mut SlotTable,
    ) -> Step
    {
        if settings.level.is_none()
        {
            self.start_at(table.history().next_seq());
            self.release();
            return Step::Idle;
        }
        // A notice retained, or one grown, can evict an entry the sink owes,
        // which the notice then names too. Each turn past the first follows
        // such an eviction, and a notice merged into evicts only as its count
        // gains a digit, so the turns end.
        loop
        {
            self.drop_entries(table.history_mut().take_evicted(sink));
            if settings.pace != Pace::Skip
                || self.owed == 0
                || self.deferred
                || !self.retain_notice(what, now_us(), table)
            {
                break;
            }
        }
        while let Some((seq, entry)) = table.history().entry_from(self.next)
        {
            self.next = seq;
            if settings.pace == Pace::Hold && self.owed > 0 && !self.deferred
            {
                self.naming = self.owed;
                return Step::Drops(self.owed);
            }
            if !settings.shows(entry.level, entry.origin)
            {
                self.next = seq.saturating_add(1);
                continue;
            }
            self.taken = Some(seq);
            self.deferred = false;
            if level_or_info(entry.level) == LEVEL_EMERGENCY
            {
                self.walk_end = Some(seq.saturating_add(1));
            }
            return Step::Entry(seq);
        }
        Step::Idle
    }

    /// Settle the write of `written`, by its `outcome`. An entry is passed,
    /// and counted as dropped when lost; one that was the sink's own notice
    /// then leaves the count it named owed. The count a line of
    /// [`Step::Drops`] named is owed until the driver took the line whole.
    pub fn settle(&mut self, written: Written, outcome: Outcome)
    {
        match written
        {
            Written::Entry(seq) =>
            {
                self.next = self.next.max(seq.saturating_add(1));
                self.taken = None;
                if let Some(end) = self.walk_end.take()
                {
                    self.walked = self.walked.max(end);
                }
                if outcome == Outcome::Whole
                {
                    return;
                }
                self.drop_entries(1);
                if let Some((at, count)) = self.notice
                    && at == seq
                {
                    self.notice = None;
                    self.owed = self.owed.saturating_add(count);
                    self.deferred = true;
                }
            }
            Written::Drops =>
            {
                let named = core::mem::take(&mut self.naming);
                if outcome == Outcome::Whole
                {
                    self.owed = self.owed.saturating_sub(named);
                }
                else
                {
                    self.deferred = named > 0;
                }
            }
        }
    }

    /// Give up what the writer was writing, which a driver lost with its
    /// endpoint: the writer takes it again from the journal for the next
    /// driver, an entry evicted meanwhile being the sink's drop.
    pub const fn release(&mut self)
    {
        self.taken = None;
        self.walk_end = None;
        self.naming = 0;
    }

    /// A driver came up, with the history of `table`: it is sent the report
    /// the last one did not take, and a `skip` sink in `settings` starts at
    /// most its `backlog` entries before the newest
    /// ([`logd_codec::sink::attach_cursor`]), the entries passed that it shows
    /// counted as dropped.
    pub fn attach(&mut self, settings: &SinkSettings, table: &SlotTable)
    {
        self.deferred = false;
        if settings.pace != Pace::Skip || settings.level.is_none()
        {
            return;
        }
        let history = table.history();
        let start = logd_codec::sink::attach_cursor(
            self.next,
            history.next_seq(),
            u64::from(settings.backlog),
        );
        let passed = history
            .between(self.next, start)
            .filter(|(_, entry)| settings.shows(entry.level, entry.origin))
            .count();
        self.drop_entries(passed as u64);
        self.pass_to(start);
    }

    /// Retain the drops of the `skip` sink named `what` as a notice line of
    /// logd's in the journal of `table`, stamped `now_us`, so every sink and
    /// the history carry the count: add the count owed to the sink's notice
    /// while the journal still holds it ahead of the cursor, and otherwise
    /// retain a new one, carrying the count of a notice evicted before the
    /// sink reached it (`services/logd/docs/sinks.md` § Drops). `false` when
    /// logd's own slot cannot be had, and the count stays owed.
    fn retain_notice(&mut self, what: &str, now_us: u64, table: &mut SlotTable) -> bool
    {
        let ahead = self.notice.filter(|&(seq, _)| seq >= self.next);
        let pending = ahead.map(|(seq, _)| seq).filter(|&seq| {
            table
                .history()
                .entry_from(seq)
                .is_some_and(|(at, _)| at == seq)
        });
        let total = ahead
            .map_or(0, |(_, count)| count)
            .saturating_add(self.owed);
        let text = logd_codec::sink::drop_text(what, total);
        let text = text.as_str().as_bytes();
        let seq = if let Some(seq) = pending
        {
            table.history_mut().replace_text(seq, text);
            seq
        }
        else
        {
            let Some((slot, history)) = table.sender_slot(LOG_BADGE_LOGD)
            else
            {
                return false;
            };
            history.push_text(slot, LOG_BADGE_LOGD, now_us, LEVEL_NOTICE, text)
        };
        self.owed = 0;
        self.notice = Some((seq, total));
        true
    }
}

#[cfg(test)]
mod tests
{
    use ipc::stream_labels::LEVEL_INFO;
    use logd_codec::settings::SinkKind;

    use super::*;

    const SINK: usize = 1;
    const SENDER: u64 = 0x1234;

    /// A sink over a table of its own, stepped as the owner steps one: its
    /// mark follows its cursor.
    struct Sink
    {
        cursor: Cursor,
        settings: SinkSettings,
        table: SlotTable,
    }

    impl Sink
    {
        /// A sink of `pace` that shows every entry at info and above.
        fn new(pace: Pace) -> Self
        {
            let mut settings = SinkKind::Serial.defaults();
            settings.pace = pace;
            settings.level = Some(LEVEL_INFO);
            let mut sink = Self {
                cursor: Cursor::default(),
                settings,
                table: SlotTable::default(),
            };
            sink.sync();
            sink
        }

        fn sync(&mut self)
        {
            let mark = self.cursor.mark(&self.settings);
            self.table.history_mut().set_mark(SINK, mark);
        }

        fn step(&mut self) -> Step
        {
            let step = self
                .cursor
                .step(SINK, "test", &self.settings, || 7, &mut self.table);
            self.sync();
            step
        }

        fn settle(&mut self, written: Written, outcome: Outcome)
        {
            self.cursor.settle(written, outcome);
            self.sync();
        }

        /// Retain a line of [`SENDER`]'s; its `seq`.
        fn push(&mut self) -> u64
        {
            let (slot, history) = self.table.sender_slot(SENDER).unwrap();
            history.push_text(slot, SENDER, 0, LEVEL_INFO, b"line")
        }

        /// Count `count` more drops of the sink's, as the next step takes them
        /// from the history.
        fn lose(&mut self, count: u64)
        {
            self.cursor.drop_entries(count);
        }

        fn text(&self, seq: u64) -> &str
        {
            let (at, entry) = self.table.history().entry_from(seq).unwrap();
            assert_eq!(at, seq);
            core::str::from_utf8(&entry.bytes).unwrap()
        }

        /// Step, expecting an entry; its `seq`.
        fn entry(&mut self) -> u64
        {
            let Step::Entry(seq) = self.step()
            else
            {
                panic!("the step takes no entry");
            };
            seq
        }
    }

    // Defect caught: a skip sink's drops counted once more after its notice is
    // the next entry it takes, and the notice copied before they are added.
    #[test]
    fn a_notice_is_taken_with_every_drop_counted_by_then()
    {
        let mut sink = Sink::new(Pace::Skip);
        let line = sink.push();
        sink.lose(3);
        assert_eq!(sink.step(), Step::Entry(line));
        sink.settle(Written::Entry(line), Outcome::Whole);
        sink.lose(4);
        let notice = sink.entry();
        assert_eq!(sink.text(notice), "test: 7 lines dropped");
        sink.settle(Written::Entry(notice), Outcome::Whole);
        assert_eq!(sink.step(), Step::Idle);
        assert_eq!(sink.cursor.drops(), 7);
    }

    // Defect caught: a skip sink with nothing else to write told it is idle in
    // the step that retained its own notice, which it then never writes.
    #[test]
    fn a_sink_with_only_its_own_notice_to_write_takes_it()
    {
        let mut sink = Sink::new(Pace::Skip);
        sink.lose(2);
        let notice = sink.entry();
        assert_eq!(sink.text(notice), "test: 2 lines dropped");
    }

    // Defect caught: an entry the notice's own retention evicts missing from
    // its count; the history's evictions reach the count through the mark.
    #[test]
    fn evictions_reach_the_notice()
    {
        let mut sink = Sink::new(Pace::Skip);
        for _ in 0..crate::PER_SLOT_HISTORY_MIN + 5
        {
            sink.push();
        }
        let mut shown = Vec::new();
        loop
        {
            match sink.step()
            {
                Step::Entry(seq) =>
                {
                    shown.push(sink.text(seq).to_owned());
                    sink.settle(Written::Entry(seq), Outcome::Whole);
                }
                Step::Idle => break,
                Step::Drops(_) => panic!("a skip sink writes no line of its own"),
            }
        }
        assert_eq!(shown.len(), crate::PER_SLOT_HISTORY_MIN + 1);
        assert_eq!(shown.last().unwrap(), "test: 5 lines dropped");
    }

    // Defect caught: a driver that refuses every write sent a notice of the
    // lost notice, and so on, with no other entry retained.
    #[test]
    fn a_lost_notice_is_reported_only_after_another_entry()
    {
        let mut sink = Sink::new(Pace::Skip);
        sink.lose(2);
        let notice = sink.entry();
        sink.settle(Written::Entry(notice), Outcome::Lost);
        let retained = sink.table.history().next_seq();
        assert_eq!(sink.step(), Step::Idle);
        assert_eq!(sink.table.history().next_seq(), retained);

        let line = sink.push();
        assert_eq!(sink.step(), Step::Entry(line));
        sink.settle(Written::Entry(line), Outcome::Whole);
        let notice = sink.entry();
        assert_eq!(sink.text(notice), "test: 3 lines dropped");
    }

    // Defect caught: a hold sink's count given up when the write of its line
    // fails, so its output has a gap no line names.
    #[test]
    fn a_hold_sinks_count_is_owed_until_its_line_is_taken()
    {
        let mut sink = Sink::new(Pace::Hold);
        let first = sink.push();
        sink.lose(3);
        assert_eq!(sink.step(), Step::Drops(3));
        sink.settle(Written::Drops, Outcome::Lost);
        // The next entry goes before the line is sent again.
        assert_eq!(sink.step(), Step::Entry(first));
        sink.settle(Written::Entry(first), Outcome::Whole);
        assert_eq!(sink.step(), Step::Idle);
        let second = sink.push();
        assert_eq!(sink.step(), Step::Drops(3));
        // Drops counted while the line is written are not in it.
        sink.lose(2);
        sink.settle(Written::Drops, Outcome::Whole);
        assert_eq!(sink.step(), Step::Drops(2));
        sink.settle(Written::Drops, Outcome::Whole);
        assert_eq!(sink.step(), Step::Entry(second));
        assert_eq!(sink.cursor.drops(), 5);
    }

    // Defect caught: the line lost with the driver's endpoint not written to
    // the driver that follows, or written after an entry it goes before.
    #[test]
    fn a_line_lost_with_its_driver_is_written_first_to_the_next()
    {
        let mut sink = Sink::new(Pace::Hold);
        let line = sink.push();
        sink.lose(3);
        assert_eq!(sink.step(), Step::Drops(3));
        sink.cursor.release();
        assert_eq!(sink.step(), Step::Drops(3));
        sink.settle(Written::Drops, Outcome::Lost);
        let (settings, table) = (&sink.settings, &sink.table);
        sink.cursor.attach(settings, table);
        assert_eq!(sink.step(), Step::Drops(3));
        sink.settle(Written::Drops, Outcome::Whole);
        assert_eq!(sink.step(), Step::Entry(line));
    }

    // Defect caught: a settle of a line begun before the sink was turned off
    // and on again taking its count from the drops counted since.
    #[test]
    fn a_sink_started_anew_owes_nothing_of_the_line_in_flight()
    {
        let mut sink = Sink::new(Pace::Hold);
        sink.push();
        sink.lose(3);
        assert_eq!(sink.step(), Step::Drops(3));
        let next = sink.table.history().next_seq();
        sink.cursor.start_at(next);
        sink.sync();
        sink.lose(2);
        sink.settle(Written::Drops, Outcome::Whole);
        sink.push();
        assert_eq!(sink.step(), Step::Drops(2));
    }

    // Defect caught: a skip sink that attaches far behind passing entries it
    // shows without counting them.
    #[test]
    fn an_attach_counts_the_entries_it_passes()
    {
        let mut sink = Sink::new(Pace::Skip);
        sink.settings.backlog = 2;
        for _ in 0..5
        {
            sink.push();
        }
        let (settings, table) = (&sink.settings, &sink.table);
        sink.cursor.attach(settings, table);
        assert_eq!((sink.cursor.next(), sink.cursor.drops()), (3, 3));
    }
}
