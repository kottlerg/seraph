// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/logdisk/src/lib.rs

//! Host-testable part of logdisk, logd's disk sink (services/logdisk/README.md):
//! the sink's settings, the numbered files it appends to and rotates, the
//! rendering of each entry in the sink's format, and the accounting of the
//! entries it could not write, which it reports as drop lines
//! (services/logd/docs/sinks.md § External sinks).

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use ipc::log_query::{ENTRY_RECORD, HistoryEntryView, ORIGIN_PREVIOUS};
use ipc::log_record::Record;
use ipc::stream_labels::LEVEL_NOTICE;
use log_follow::{Page, Slot};
use logd_codec::console::{self, Entry};
use logd_codec::origin::OwnerKey;
use logd_codec::settings::{Format, HostName, Origin, SettingsError, SinkKind, SinkSettings};
use logd_codec::wall::WallClock;

/// The sink's name, which its settings entry and its drop lines carry
/// (services/logd/docs/sinks.md § Settings, § Drops).
pub const SINK_NAME: &str = "disk";

/// The recipe's `env` key of the sink's settings, in the syntax of logd's
/// own sinks.
pub const SETTINGS_ENV: &str = "LOGD_SINK_DISK";

/// The recipe's `env` key of the number of files kept.
pub const FILES_ENV: &str = "LOGDISK_FILES";

/// The recipe's `env` key of the size a file is rotated at, in bytes.
pub const FILE_BYTES_ENV: &str = "LOGDISK_FILE_BYTES";

/// Files kept when the recipe names no count.
pub const FILES_DEFAULT: u64 = 4;

/// The fewest files the sink keeps: the one it writes and the one before.
pub const FILES_MIN: u64 = 2;

/// The most files the sink keeps.
pub const FILES_MAX: u64 = 64;

/// The size a file is rotated at when the recipe names none: 1 MiB.
pub const FILE_BYTES_DEFAULT: u64 = 1024 * 1024;

/// The smallest rotation size: one page of the file system.
pub const FILE_BYTES_MIN: u64 = 4096;

/// The largest rotation size: 16 MiB.
pub const FILE_BYTES_MAX: u64 = 16 * 1024 * 1024;

/// The name the sink's own lines carry.
const OWN_NAME: &[u8] = b"logdisk";

/// The sink's settings before its recipe's entry: every entry, `relayed`
/// and `previous` ones included, in the console format with every field and the wall
/// time; `skip`, with no backlog and no colour, which the sink does not
/// take from its recipe.
const DEFAULTS: &str = "level=debug,format=console,fields=time:host:level:name:procid:origin:msg,\
                        time=wall,relayed=yes,previous=yes,facility=3,pace=skip,\
                        backlog=0,colour=no";

/// The keys of logd's sink settings the disk sink does not take: an
/// external sink is always `skip` and starts from the oldest entry, and a
/// file has no colour.
const REFUSED_KEYS: [&str; 3] = ["pace", "backlog", "colour"];

/// The sink's settings: [`DEFAULTS`] with `text`, the recipe's
/// [`SETTINGS_ENV`] entry, applied over them by logd's own parser.
///
/// # Errors
/// [`SettingsError::UnknownKey`] for a key of [`REFUSED_KEYS`], else the
/// parser's error; the caller keeps the defaults.
pub fn settings(text: Option<&str>) -> Result<SinkSettings, SettingsError<'_>>
{
    let defaults = default_settings();
    let Some(text) = text
    else
    {
        return Ok(defaults);
    };
    for item in text.split(',')
    {
        let key = item.split_once('=').map_or(item, |(key, _)| key);
        if REFUSED_KEYS.contains(&key)
        {
            return Err(SettingsError::UnknownKey(key));
        }
    }
    defaults.parse_over(SinkKind::Serial, text)
}

/// [`DEFAULTS`] over logd's serial defaults, which they name every key of.
#[must_use]
pub fn default_settings() -> SinkSettings
{
    let serial = SinkKind::Serial.defaults();
    serial
        .parse_over(SinkKind::Serial, DEFAULTS)
        .unwrap_or(serial)
}

/// How many files the sink keeps and the size it rotates one at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rotation
{
    /// Files kept, the one written included.
    pub files: u64,
    /// The size past which a line goes to a new file.
    pub file_bytes: u64,
}

impl Default for Rotation
{
    fn default() -> Self
    {
        Self {
            files: FILES_DEFAULT,
            file_bytes: FILE_BYTES_DEFAULT,
        }
    }
}

impl Rotation
{
    /// The rotation the recipe's [`FILES_ENV`] and [`FILE_BYTES_ENV`]
    /// entries name, each within its bounds; an absent one takes its
    /// default. The keys of the entries refused, whose defaults are kept.
    #[must_use]
    pub fn parse(files: Option<&str>, file_bytes: Option<&str>) -> (Self, Vec<&'static str>)
    {
        let mut rotation = Self::default();
        let mut refused = Vec::new();
        match files.map(|t| bounded(t, FILES_MIN, FILES_MAX))
        {
            Some(Some(n)) => rotation.files = n,
            Some(None) => refused.push(FILES_ENV),
            None => (),
        }
        match file_bytes.map(|t| bounded(t, FILE_BYTES_MIN, FILE_BYTES_MAX))
        {
            Some(Some(n)) => rotation.file_bytes = n,
            Some(None) => refused.push(FILE_BYTES_ENV),
            None => (),
        }
        (rotation, refused)
    }
}

/// The decimal `text`, when it is within `min` to `max`.
fn bounded(text: &str, min: u64, max: u64) -> Option<u64>
{
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    text.parse::<u64>().ok().filter(|n| (min..=max).contains(n))
}

/// The number of the sink's file `name`: `<n>.log`, `n` from 1 in decimal
/// with no leading zero; `None` for any other name, which the sink leaves
/// alone. The suffix is matched in any case: FAT names match without regard
/// to case, and a FAT writer other than fatfs may store `1.log` as the
/// upper-case short name `1.LOG`, which is still the sink's file 1.
#[must_use]
pub fn file_number(name: &str) -> Option<u64>
{
    let split = name.len().checked_sub(SUFFIX.len())?;
    let (digits, suffix) = (name.get(..split)?, name.get(split..)?);
    if !suffix.eq_ignore_ascii_case(SUFFIX)
        || digits.starts_with('0')
        || digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    digits.parse().ok()
}

/// The suffix of the sink's file names.
const SUFFIX: &str = ".log";

/// The line each file of the console format starts with: the layout of the
/// lines after it, 2 for the lines of the console format that can carry the
/// `origin` field. A file that starts with no such line holds the lines of
/// layout 1, which carried no origin (services/logdisk/README.md § Files).
pub const LAYOUT_LINE: &[u8] = b"# logdisk layout 2\n";

/// The line each new file starts with in `settings`' format: [`LAYOUT_LINE`]
/// for the console format; none for rfc5424, each of whose lines is a
/// syslog message a collector reads alone.
#[must_use]
pub fn layout_line(settings: &SinkSettings) -> &'static [u8]
{
    match settings.format
    {
        Format::Console => LAYOUT_LINE,
        Format::Rfc5424 => &[],
    }
}

/// What the sink writes its lines to.
pub trait Output
{
    /// Append `lines`, whole lines each ending in `\n`.
    ///
    /// # Errors
    /// The error of a write that failed; the lines may be partly written.
    fn append(&mut self, lines: &[u8]) -> io::Result<()>;
}

/// The sink's files in one directory, `1.log`, `2.log` and on, each new
/// one starting with the journal's first line ([`layout_line`]). Each start
/// writes a new file after the highest-numbered one ([`Journal::open`]);
/// lines are appended to it until the next would take it past
/// [`Rotation::file_bytes`], or until a write to it fails, and then to a
/// new file numbered one more, after which every file but the newest
/// [`Rotation::files`] is deleted. A file is created before the oldest is
/// deleted, its number taken only once it exists, and none is renamed, so
/// the numbers kept are always consecutive, whenever the sink stops; and a
/// line a failed write cut is the last of its file.
pub struct Journal
{
    dir: PathBuf,
    rotation: Rotation,
    /// The line each new file starts with; empty for none.
    first: &'static [u8],
    /// The number of the file written.
    number: u64,
    /// Its size as last written.
    size: u64,
    /// The file, while open; a failed rotation leaves it closed, and the
    /// next write opens it again at its size then.
    file: Option<File>,
    /// A write to the file failed, and may have cut a line: the next write
    /// goes to a new file.
    cut: bool,
}

impl Journal
{
    /// Start a new file in `dir`, numbered one more than the highest the
    /// directory holds (`1.log` in an empty one), each new file starting with
    /// `first`, and delete the files past the count kept once it exists. A
    /// start never appends to a file an earlier start wrote: the sink's
    /// namespace grants no `READ`, so it cannot tell whether that file ends
    /// in a whole line, and a writer killed within a write may have left it
    /// torn.
    ///
    /// # Errors
    /// The error of the directory's listing, of the file's creation, or of a
    /// deletion. A first line that cannot be written, on a full partition for
    /// one, is no error: nothing logged is lost, and the next write goes to a
    /// new file as after any failed write.
    pub fn open(dir: &Path, rotation: Rotation, first: &'static [u8]) -> io::Result<Self>
    {
        let newest = numbers(dir)?.into_iter().max().unwrap_or(0);
        Self::start(dir, rotation, first, newest.saturating_add(1))
    }

    /// Start at the file numbered `number` in `dir` ([`Journal::open`]).
    fn start(dir: &Path, rotation: Rotation, first: &'static [u8], number: u64)
    -> io::Result<Self>
    {
        let mut journal = Self {
            dir: dir.to_path_buf(),
            rotation,
            first,
            number,
            size: 0,
            file: None,
            cut: false,
        };
        journal.file()?;
        // The deletions come first: on a full partition they free the space
        // the first line takes.
        journal.prune()?;
        // A failure sets `cut`, which is all it asks for.
        let _ = journal.begin();
        Ok(journal)
    }

    /// Write the first line to the file written while it is empty.
    fn begin(&mut self) -> io::Result<()>
    {
        if self.size == 0
        {
            self.write(self.first)?;
        }
        Ok(())
    }

    /// The number of the file written.
    #[must_use]
    pub const fn number(&self) -> u64
    {
        self.number
    }

    fn path(&self, number: u64) -> PathBuf
    {
        self.dir.join(format!("{number}.log"))
    }

    /// The file written, opened for append at its size on disk.
    fn file(&mut self) -> io::Result<&mut File>
    {
        if self.file.is_none()
        {
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.path(self.number))?;
            self.size = file.metadata()?.len();
            self.file = Some(file);
        }
        self.file
            .as_mut()
            .ok_or_else(|| io::Error::other("the log file is not open"))
    }

    /// Write `bytes` to the file written; a failure closes the file and
    /// leaves it to the cut it may hold, and the next page goes to a new file.
    fn write(&mut self, bytes: &[u8]) -> io::Result<()>
    {
        if bytes.is_empty()
        {
            return Ok(());
        }
        let written = self.file()?.write_all(bytes);
        match written
        {
            Ok(()) =>
            {
                self.size = self.size.saturating_add(len_u64(bytes));
                Ok(())
            }
            Err(e) =>
            {
                self.file = None;
                self.cut = true;
                Err(e)
            }
        }
    }

    /// Go on in a new file, numbered one more, and delete the files past
    /// the count kept. The number is taken only once the file exists, so a
    /// creation that fails leaves no gap in the numbers. The deletions come
    /// before the first line, so a full partition gains the space it takes,
    /// and no failed write keeps files past the count.
    fn rotate(&mut self) -> io::Result<()>
    {
        self.file = None;
        let next = self.number.saturating_add(1);
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.path(next))?;
        self.number = next;
        self.size = file.metadata()?.len();
        self.file = Some(file);
        self.cut = false;
        // The first line is written whether or not a deletion failed: the
        // next page goes on in this file.
        let pruned = self.prune();
        self.begin()?;
        pruned
    }

    /// Delete each of the sink's files numbered at or below the file
    /// written less the count kept.
    fn prune(&self) -> io::Result<()>
    {
        let oldest_kept = self
            .number
            .saturating_sub(self.rotation.files.saturating_sub(1));
        for n in numbers(&self.dir)?
        {
            if n < oldest_kept
            {
                fs::remove_file(self.path(n))?;
            }
        }
        Ok(())
    }
}

impl Output for Journal
{
    /// Each line goes to the file written while it fits the rotation size,
    /// or while the file holds no line but its first, else to a new file: a
    /// file holds whole lines, and a line longer than the rotation size has a
    /// file to itself.
    fn append(&mut self, lines: &[u8]) -> io::Result<()>
    {
        // After a failed write the page starts a new file, and its sizes count
        // from that file's.
        if self.cut && !lines.is_empty()
        {
            self.rotate()?;
        }
        let mut start = 0;
        let mut size = self.size;
        let mut at = 0;
        let first = len_u64(self.first);
        for line in lines.split_inclusive(|&b| b == b'\n')
        {
            let len = len_u64(line);
            if size > first && size.saturating_add(len) > self.rotation.file_bytes
            {
                self.write(lines.get(start..at).unwrap_or_default())?;
                self.rotate()?;
                start = at;
                size = self.size;
            }
            size = size.saturating_add(len);
            at = at.saturating_add(line.len());
        }
        self.write(lines.get(start..).unwrap_or_default())
    }
}

/// The numbers of the sink's files in `dir` ([`file_number`]).
fn numbers(dir: &Path) -> io::Result<Vec<u64>>
{
    let mut out = Vec::new();
    for item in fs::read_dir(dir)?
    {
        if let Some(n) = item?.file_name().to_str().and_then(file_number)
        {
            out.push(n);
        }
    }
    Ok(out)
}

/// A length as a `u64`.
fn len_u64(bytes: &[u8]) -> u64
{
    u64::try_from(bytes.len()).unwrap_or(u64::MAX)
}

/// How the sink renders a line: its settings, the wall clock, and the host
/// name.
#[derive(Clone, Copy)]
pub struct Render
{
    pub settings: SinkSettings,
    /// What the sink knows of the wall clock. A line whose wall time it does
    /// not know shows the uptime (console) or `-` (rfc5424) for its time
    /// (services/logd/docs/sinks.md § Wall time).
    pub wall: WallClock,
    /// The host name, `LOGD_HOSTNAME` as logd reads it.
    pub host: Option<HostName>,
}

impl Render
{
    /// Render `entry` of the slot `slot` (`None`: unresolved, named `?`
    /// with no badge) as one line in the sink's format, and its end, into
    /// `out`. A `previous` entry's `us` is the previous boot's clock, so
    /// it takes no wall time (services/logd/docs/sinks.md § Persistent store).
    pub fn entry(&self, entry: &HistoryEntryView<'_>, slot: Option<&Slot>, out: &mut Vec<u8>)
    {
        let line = Entry {
            us: entry.us,
            wall: if entry.origin == ORIGIN_PREVIOUS
            {
                None
            }
            else
            {
                self.wall.wall_of(entry.us)
            },
            level: u64::from(entry.level),
            badge: slot.map(|s| s.badge),
            name: slot.map_or(&[][..], |s| s.name.as_slice()),
            instance: slot.map_or(0, |s| s.instance),
            host: self.host.as_ref().map(HostName::as_bytes),
            profile: slot.and_then(|s| s.profile.as_deref()),
            origin: slot.and_then(|s| s.owner),
        };
        let record = entry.kind == ENTRY_RECORD;
        self.line(&line, out, |w| {
            if !record
            {
                entry.bytes.iter().for_each(|&b| w(b));
            }
            // logd retains a record only once it decodes.
            else if let Ok(record) = Record::decode(entry.bytes)
            {
                logd_codec::record::render(&record, w);
            }
        });
    }

    /// Render the sink's own line `text` at notice, at the uptime `us`,
    /// named `logdisk` with no badge, and its end, into `out`.
    pub fn own(&self, us: u64, text: &[u8], out: &mut Vec<u8>)
    {
        let line = Entry {
            us,
            wall: self.wall.wall_of(us),
            level: LEVEL_NOTICE,
            badge: None,
            name: OWN_NAME,
            instance: 1,
            host: self.host.as_ref().map(HostName::as_bytes),
            profile: None,
            origin: Some(OwnerKey::SYSTEM),
        };
        self.line(&line, out, |w| text.iter().for_each(|&b| w(b)));
    }

    fn line(&self, line: &Entry<'_>, out: &mut Vec<u8>, msg: impl FnOnce(&mut dyn FnMut(u8)))
    {
        let s = &self.settings;
        match s.format
        {
            Format::Console =>
            {
                console::write(&s.fields, s.time, line, &mut |b| out.push(b), msg);
            }
            Format::Rfc5424 =>
            {
                logd_codec::rfc5424::write(line, s.facility, &mut |b| out.push(b), msg);
            }
        }
        out.push(b'\n');
    }
}

/// The sink: what it renders a page of the walk into, and the entries it
/// has not written and not yet reported. A count of missing entries, from
/// the gaps the walk finds and from a page whose write failed, is written
/// as one drop line, `disk: <n> lines dropped`, before the next entry of
/// this boot the sink shows (services/logd/docs/sinks.md § Drops), at that
/// entry's time.
pub struct Sink<O>
{
    pub render: Render,
    /// The uptime at which the machine last woke, 0 for never
    /// (`SystemInfoType::WokeAtUs`): read at each line, since a sleep can come
    /// while a page is rendered.
    woke_at: fn() -> u64,
    out: O,
    /// The lines of the page being read.
    page: Vec<u8>,
    /// The lines the page holds, its drop lines' counts included: what a
    /// failed write of it loses.
    page_lines: u64,
    /// Entries not written and not yet reported, the page's gaps included.
    pending: u64,
    /// [`Self::pending`] as the last page written or cleared left it.
    committed: u64,
    /// Whether the last write failed.
    failing: bool,
    /// The error of a write that failed after one that did not, until
    /// taken.
    failed: Option<io::Error>,
}

impl<O: Output> Sink<O>
{
    /// A sink writing to `out` in `render`'s format, on a machine that last
    /// woke at `woke_at`.
    pub const fn new(render: Render, woke_at: fn() -> u64, out: O) -> Self
    {
        Self {
            render,
            woke_at,
            out,
            page: Vec::new(),
            page_lines: 0,
            pending: 0,
            committed: 0,
            failing: false,
            failed: None,
        }
    }

    /// Write the sink's own line `text` at the uptime `us`, after a drop
    /// line for what is not yet reported.
    pub fn note(&mut self, us: u64, text: &[u8])
    {
        self.clear();
        self.render.wall.note_wake((self.woke_at)());
        self.drop_line(us);
        self.render.own(us, text, &mut self.page);
        self.page_lines = self.page_lines.saturating_add(1);
        self.write();
    }

    /// The error of a write that failed after one that did not, once: a
    /// failure is reported where it starts, not at each page, since the
    /// report is itself a line the sink is woken to write.
    pub const fn take_error(&mut self) -> Option<io::Error>
    {
        self.failed.take()
    }

    /// The output.
    pub const fn output(&self) -> &O
    {
        &self.out
    }

    /// Render the drop line of what is not yet reported into the page.
    fn drop_line(&mut self, us: u64)
    {
        if self.pending == 0
        {
            return;
        }
        let text = logd_codec::sink::drop_text(SINK_NAME, self.pending);
        self.render
            .own(us, text.as_str().as_bytes(), &mut self.page);
        self.page_lines = self.page_lines.saturating_add(self.pending);
        self.pending = 0;
    }
}

impl<O: Output> Page for Sink<O>
{
    /// The page's lines go, and its gaps with them: the walk reads it again.
    fn clear(&mut self)
    {
        self.page.clear();
        self.page_lines = 0;
        self.pending = self.committed;
    }

    /// Count the entries missing before `entry`, and render it when the
    /// sink's level and its `relayed` and `previous` settings show it,
    /// after the drop line of what is not yet reported. An origin code logd
    /// does not send reads as a live entry's. A `previous` entry's `us` is
    /// the previous boot's clock, which no line of this boot's takes: the drop
    /// line waits for the next entry of this boot, or the sink's own next
    /// line.
    fn add(&mut self, entry: &HistoryEntryView<'_>, slot: Option<&Slot>, missing: u64)
    {
        self.pending = self.pending.saturating_add(missing);
        let origin = Origin::of_wire(entry.origin).unwrap_or(Origin::Live);
        if !self.render.settings.shows(u64::from(entry.level), origin)
        {
            return;
        }
        self.render.wall.note_wake((self.woke_at)());
        if origin != Origin::Previous
        {
            self.drop_line(entry.us);
        }
        self.render.entry(entry, slot, &mut self.page);
        self.page_lines = self.page_lines.saturating_add(1);
    }

    /// Append the page's lines; the lines of a page whose write fails are
    /// counted as dropped, and the error kept for [`Sink::take_error`].
    fn write(&mut self)
    {
        if !self.page.is_empty()
        {
            match self.out.append(&self.page)
            {
                Ok(()) => self.failing = false,
                Err(e) =>
                {
                    self.pending = self.pending.saturating_add(self.page_lines);
                    if !self.failing
                    {
                        self.failed = Some(e);
                    }
                    self.failing = true;
                }
            }
        }
        // The walk moves past the page, its gaps the sink did not report
        // included.
        self.committed = self.pending;
        self.page.clear();
        self.page_lines = 0;
    }
}

#[cfg(test)]
mod tests
{
    use std::sync::atomic::{AtomicU32, Ordering};

    use ipc::log_query::{
        ENTRY_TEXT, HistoryRequest, ORIGIN_LIVE, ORIGIN_PREVIOUS, ORIGIN_RELAYED, Walk,
    };
    use ipc::stream_labels::{LEVEL_INFO, LEVEL_WARN};
    use log_follow::fake::{Logd, kept_at, table};
    use log_follow::{Slots, read_up};
    use logd_codec::settings::{Fields, Previous, Relayed, Time};

    use super::*;

    /// A directory of its own for one test, empty.
    fn dir(name: &str) -> PathBuf
    {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("logdisk-{}-{name}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The sink's files in `dir`, by number, with their text.
    fn files(dir: &Path) -> Vec<(u64, String)>
    {
        let mut out: Vec<(u64, String)> = numbers(dir)
            .unwrap()
            .into_iter()
            .map(|n| (n, fs::read_to_string(dir.join(format!("{n}.log"))).unwrap()))
            .collect();
        out.sort();
        out
    }

    // Defect caught: a default that drops `relayed` entries or a field, a
    // recipe key not applied, or a key an external sink cannot honour (its
    // pace, a backlog, colour in a file) accepted silently.
    #[test]
    fn the_settings_are_the_defaults_with_the_recipes_keys_applied()
    {
        let defaults = settings(None).unwrap();
        assert_eq!(defaults, default_settings());
        assert_eq!(defaults.level, Some(ipc::stream_labels::LEVEL_DEBUG));
        assert_eq!(defaults.format, Format::Console);
        assert_eq!(defaults.time, Time::Wall);
        assert_eq!(defaults.relayed, Relayed::Show);
        assert_eq!(defaults.previous, Previous::Show);
        assert_eq!(defaults.facility, 3);
        let all = settings(Some("fields=time:host:level:name:procid:origin:msg"))
            .unwrap()
            .fields;
        assert_eq!(defaults.fields, all);
        assert_ne!(defaults.fields, Fields::DEFAULT);
        let set = settings(Some("level=warn,format=rfc5424,facility=16,relayed=no")).unwrap();
        assert_eq!(set.level, Some(LEVEL_WARN));
        assert_eq!(set.format, Format::Rfc5424);
        assert_eq!(set.facility, 16);
        assert_eq!(set.relayed, Relayed::Pass);
        for refused in ["pace=hold", "level=info,backlog=4", "colour=no"]
        {
            assert!(
                matches!(settings(Some(refused)), Err(SettingsError::UnknownKey(_))),
                "{refused}"
            );
        }
        assert_eq!(
            settings(Some("level=loud")),
            Err(SettingsError::BadValue {
                key: "level",
                value: "loud"
            })
        );
    }

    // Defect caught: a count or size outside its bounds taken, which could
    // fill the partition or rotate at every line, or a good entry refused.
    #[test]
    fn the_rotation_takes_each_entry_within_its_bounds()
    {
        assert_eq!(Rotation::parse(None, None), (Rotation::default(), vec![]));
        assert_eq!(
            Rotation::parse(Some("2"), Some("4096")),
            (
                Rotation {
                    files: 2,
                    file_bytes: 4096
                },
                vec![]
            )
        );
        let (rotation, refused) = Rotation::parse(Some("1"), Some("16777217"));
        assert_eq!(rotation, Rotation::default());
        assert_eq!(refused, vec![FILES_ENV, FILE_BYTES_ENV]);
        for bad in ["", "65", "+3", "3 ", "0x4"]
        {
            assert_eq!(
                Rotation::parse(Some(bad), None).1,
                vec![FILES_ENV],
                "{bad:?}"
            );
        }
    }

    // Defect caught: a file of another kind taken for one of the sink's, and
    // so deleted by its rotation, or one of its own left out because another
    // FAT writer stored its name as the upper-case short name.
    #[test]
    fn only_numbered_log_files_are_the_sinks()
    {
        assert_eq!(file_number("1.log"), Some(1));
        assert_eq!(file_number("120.log"), Some(120));
        assert_eq!(file_number("7.LOG"), Some(7));
        assert_eq!(file_number("12.Log"), Some(12));
        for other in [
            "0.log",
            "01.log",
            ".log",
            "a.log",
            "1.txt",
            "1.log.part",
            "-1.log",
            "1.LOGS",
            "é.log",
        ]
        {
            assert_eq!(file_number(other), None, "{other}");
        }
    }

    /// `n` lines of `len` bytes each, the newline included, each starting
    /// with its number.
    fn lines(from: u64, n: u64, len: usize) -> Vec<u8>
    {
        let mut out = Vec::new();
        for i in from..from + n
        {
            let mut line = format!("{i:04} ");
            line.push_str(&"x".repeat(len - line.len() - 1));
            line.push('\n');
            out.extend_from_slice(line.as_bytes());
        }
        out
    }

    // Defect caught: a file past its size bound, a line split across two
    // files, an over-long line lost, more files kept than the count, a gap
    // in the numbers kept, or another file in the directory deleted.
    #[test]
    fn lines_rotate_to_a_new_file_at_the_size_bound_and_the_oldest_go()
    {
        let dir = dir("rotate");
        fs::write(dir.join("notes.txt"), "keep").unwrap();
        let rotation = Rotation {
            files: 3,
            file_bytes: 4096,
        };
        let mut journal = Journal::open(&dir, rotation, &[]).unwrap();
        // 40 lines of 400 bytes: ten to a file, four files, of which three
        // are kept.
        journal.append(&lines(0, 25, 400)).unwrap();
        journal.append(&lines(25, 15, 400)).unwrap();
        let held = files(&dir);
        assert_eq!(held.iter().map(|f| f.0).collect::<Vec<_>>(), vec![2, 3, 4]);
        for (_, text) in &held
        {
            assert!(text.len() <= 4096);
            assert!(text.ends_with('\n'));
        }
        let all: String = held.iter().map(|f| f.1.as_str()).collect();
        assert_eq!(all.as_bytes(), &lines(10, 30, 400)[..]);
        assert_eq!(fs::read_to_string(dir.join("notes.txt")).unwrap(), "keep");
        // A line longer than the bound has a file to itself.
        journal.append(&lines(40, 1, 5000)).unwrap();
        journal.append(&lines(41, 1, 10)).unwrap();
        let held = files(&dir);
        assert_eq!(held.iter().map(|f| f.0).collect::<Vec<_>>(), vec![4, 5, 6]);
        assert_eq!(held[1].1.len(), 5000);
        assert_eq!(held[2].1.as_bytes(), &lines(41, 1, 10)[..]);
    }

    // Defect caught: a file of the console format that does not start with
    // its layout, one that names it twice, or an rfc5424 file given a line
    // that is no syslog message; or the layout line taken for a line when
    // the file is sized, so a long line after it is not alone in a new file.
    #[test]
    fn each_new_file_starts_with_its_layout_line()
    {
        let dir = dir("layout");
        let rotation = Rotation {
            files: 4,
            file_bytes: 4096,
        };
        let console = layout_line(&settings(None).unwrap());
        assert_eq!(console, LAYOUT_LINE);
        assert_eq!(layout_line(&settings(Some("format=rfc5424")).unwrap()), b"");
        let mut journal = Journal::open(&dir, rotation, console).unwrap();
        assert_eq!(files(&dir), vec![(1, "# logdisk layout 2\n".to_owned())]);
        // Ten lines of 400 bytes after the layout line fill the first file.
        journal.append(&lines(0, 12, 400)).unwrap();
        journal.append(&lines(20, 1, 5000)).unwrap();
        let held = files(&dir);
        assert_eq!(held.len(), 3);
        for (_, text) in &held
        {
            assert!(text.starts_with("# logdisk layout 2\n"));
            assert_eq!(text.matches("# logdisk").count(), 1);
        }
        assert_eq!(held[2].1.len(), LAYOUT_LINE.len() + 5000);
        // A failed write's file is left, and the next one starts again.
        journal.append(&lines(21, 1, 100)).unwrap();
        journal.file = Some(File::open(dir.join("4.log")).unwrap());
        assert!(journal.append(&lines(22, 1, 100)).is_err());
        journal.append(&lines(23, 1, 100)).unwrap();
        let text = fs::read_to_string(dir.join("5.log")).unwrap();
        assert_eq!(
            text.as_bytes(),
            [LAYOUT_LINE, &lines(23, 1, 100)[..]].concat()
        );
    }

    // Defect caught: a restart, or a boot, that writes over the last one's
    // lines, appends to a file an earlier start wrote (whose last line may be
    // torn), deletes a file before the new one exists, or leaves more files
    // than the count.
    #[test]
    fn each_start_writes_a_new_file_after_the_last()
    {
        let dir = dir("restart");
        let rotation = Rotation {
            files: 2,
            file_bytes: 4096,
        };
        let mut journal = Journal::open(&dir, rotation, &[]).unwrap();
        assert_eq!(journal.number(), 1);
        journal.append(&lines(0, 3, 100)).unwrap();
        drop(journal);
        let mut journal = Journal::open(&dir, rotation, &[]).unwrap();
        assert_eq!(journal.number(), 2);
        journal.append(&lines(3, 2, 100)).unwrap();
        assert_eq!(
            files(&dir),
            vec![
                (1, String::from_utf8(lines(0, 3, 100)).unwrap()),
                (2, String::from_utf8(lines(3, 2, 100)).unwrap())
            ]
        );
        // A torn last line stays as it is; the new start's file exists, empty,
        // before the oldest past the count is deleted.
        fs::write(dir.join("7.log"), "torn").unwrap();
        let journal = Journal::open(&dir, rotation, &[]).unwrap();
        assert_eq!(journal.number(), 8);
        assert_eq!(
            files(&dir),
            vec![(7, "torn".to_owned()), (8, String::new())]
        );
    }

    // Defect caught: a page written after a failed write appended to the file
    // the failure may have cut, which would leave a torn line inside it; such a
    // page sized against the failed file's size, which near the bound rotated
    // twice and left an empty file; or a failed rotation leaving a gap in the
    // numbers.
    #[test]
    fn a_failed_write_leaves_its_file_for_a_new_one()
    {
        let dir = dir("failed");
        let rotation = Rotation {
            files: 4,
            file_bytes: 4096,
        };
        let mut journal = Journal::open(&dir, rotation, &[]).unwrap();
        journal.append(&lines(0, 2, 100)).unwrap();
        // A handle that cannot write stands for a write the device failed.
        journal.file = Some(File::open(dir.join("1.log")).unwrap());
        assert!(journal.append(&lines(2, 2, 100)).is_err());
        journal.append(&lines(4, 1, 100)).unwrap();
        assert_eq!(
            files(&dir),
            vec![
                (1, String::from_utf8(lines(0, 2, 100)).unwrap()),
                (2, String::from_utf8(lines(4, 1, 100)).unwrap())
            ]
        );
        // A rotation whose file cannot be made takes no number.
        fs::create_dir(dir.join("3.log")).unwrap();
        journal.file = Some(File::open(dir.join("2.log")).unwrap());
        assert!(journal.append(&lines(5, 1, 100)).is_err());
        assert!(journal.append(&lines(6, 1, 100)).is_err());
        assert_eq!(journal.number(), 2);
        fs::remove_dir(dir.join("3.log")).unwrap();
        journal.append(&lines(7, 1, 100)).unwrap();
        assert_eq!(journal.number(), 3);
        assert_eq!(
            fs::read_to_string(dir.join("3.log")).unwrap().as_bytes(),
            &lines(7, 1, 100)[..]
        );
        // A failure within a page of the bound: the next page, whose last line
        // would pass the bound in the failed file but not in a new one, goes
        // whole to the next file.
        journal.append(&lines(8, 39, 100)).unwrap();
        assert_eq!(journal.number(), 3);
        journal.file = Some(File::open(dir.join("3.log")).unwrap());
        assert!(journal.append(&lines(47, 1, 50)).is_err());
        journal.append(&lines(48, 3, 40)).unwrap();
        assert_eq!(journal.number(), 4);
        assert_eq!(
            fs::read_to_string(dir.join("4.log")).unwrap().as_bytes(),
            &lines(48, 3, 40)[..]
        );
        assert!(!dir.join("5.log").exists());
    }

    // Defect caught: on a full partition, a start that fails for its layout
    // line alone, so logdisk exits and spends its restarts; or a start or a
    // rotation whose failed layout line skips the deletion of the files past
    // the count, which would free the space, so every page adds a file and the
    // sink never recovers.
    #[test]
    fn a_full_partition_neither_fails_a_start_nor_keeps_files_past_the_count()
    {
        let dir = dir("full");
        let rotation = Rotation {
            files: 2,
            file_bytes: 4096,
        };
        let full = |n: u64| {
            std::os::unix::fs::symlink("/dev/full", dir.join(format!("{n}.log"))).unwrap();
        };
        let held = || {
            let mut held = numbers(&dir).unwrap();
            held.sort_unstable();
            held
        };
        for n in 1..=3
        {
            fs::write(dir.join(format!("{n}.log")), "kept\n").unwrap();
        }
        full(4);
        let mut journal = Journal::start(&dir, rotation, LAYOUT_LINE, 4).unwrap();
        assert_eq!(held(), vec![3, 4]);
        full(5);
        assert!(journal.append(&lines(0, 1, 100)).is_err());
        assert_eq!(held(), vec![4, 5]);
        // Space again: the next page goes to a new file after its layout.
        journal.append(&lines(1, 1, 100)).unwrap();
        assert_eq!(held(), vec![5, 6]);
        assert_eq!(
            fs::read(dir.join("6.log")).unwrap(),
            [LAYOUT_LINE, &lines(1, 1, 100)[..]].concat()
        );
    }

    /// An output that keeps what it is written, or refuses it.
    #[derive(Default)]
    struct Kept
    {
        text: Vec<u8>,
        refuse: bool,
    }

    impl Output for Kept
    {
        fn append(&mut self, lines: &[u8]) -> io::Result<()>
        {
            if self.refuse
            {
                return Err(io::Error::other("refused"));
            }
            self.text.extend_from_slice(lines);
            Ok(())
        }
    }

    fn never_slept() -> u64
    {
        0
    }

    /// The clock whose wall offset is `offset`.
    fn wall(offset: Option<u64>) -> WallClock
    {
        let mut clock = WallClock::new();
        if let Some(offset) = offset
        {
            assert!(clock.learn(0, offset, 0, 0));
        }
        clock
    }

    fn render(text: &str) -> Render
    {
        Render {
            settings: settings(Some(text)).unwrap(),
            wall: WallClock::new(),
            host: None,
        }
    }

    /// The sink as a recipe with no settings has it.
    fn default_render(wall_offset: Option<u64>) -> Render
    {
        Render {
            settings: default_settings(),
            wall: wall(wall_offset),
            host: None,
        }
    }

    fn unfiltered(walk: Walk) -> ipc::IpcMessage
    {
        HistoryRequest {
            badge: None,
            walk,
            least: None,
        }
        .message()
    }

    fn text_of(sink: &Sink<Kept>) -> String
    {
        String::from_utf8(sink.output().text.clone()).unwrap()
    }

    /// The `entry <seq>` of each line of `text` that has one, and each drop
    /// line's count as `-<n>`.
    fn shape(text: &str) -> Vec<String>
    {
        text.lines()
            .filter_map(|l| {
                if let Some(rest) = l.split("disk: ").nth(1)
                {
                    return Some(format!("-{}", rest.split(' ').next().unwrap()));
                }
                let rest = l.split(" entry ").nth(1)?;
                Some(rest.split(' ').next().unwrap().to_string())
            })
            .collect()
    }

    // Defect caught: an entry written out of `seq` order, a gap not
    // reported, reported twice or at the wrong place, the entries evicted
    // before the sink started left uncounted, or an entry below the sink's
    // level written or counted as dropped.
    #[test]
    fn the_journal_is_written_in_seq_order_with_each_gap_reported_before_the_next_line()
    {
        let held: Vec<u64> = [4, 5, 6, 9, 10, 30]
            .into_iter()
            .chain(31..=60)
            .chain([64])
            .collect();
        let mut logd = Logd::new(table(), kept_at(held.iter().copied()));
        let mut call = |m: &ipc::IpcMessage| Ok(logd.reply(m));
        let mut slots = Slots::read(&mut call).unwrap();
        let mut sink = Sink::new(
            render("level=debug,time=uptime"),
            never_slept,
            Kept::default(),
        );
        let mut cursor = 0;
        read_up(
            &mut cursor,
            77,
            &unfiltered,
            &mut slots,
            &mut call,
            &mut sink,
        )
        .unwrap();
        let mut want: Vec<String> = vec!["-4".into(), "4".into(), "5".into(), "6".into()];
        want.extend(["-2", "9", "10", "-19"].map(String::from));
        want.extend((30..=60).map(|s| s.to_string()));
        want.extend(["-3", "64"].map(String::from));
        assert_eq!(shape(&text_of(&sink)), want);
        assert!(text_of(&sink).contains("NOTICE [logdisk] ? sys disk: 4 lines dropped\n"));
        // At warn, the gap before an entry the sink does not show is
        // reported before the next one it does.
        logd.entries = kept_at([67, 68, 69]);
        let mut sink = Sink::new(
            render("level=warn,time=uptime"),
            never_slept,
            Kept::default(),
        );
        let mut call = |m: &ipc::IpcMessage| Ok(logd.reply(m));
        read_up(
            &mut cursor,
            77,
            &unfiltered,
            &mut slots,
            &mut call,
            &mut sink,
        )
        .unwrap();
        assert_eq!(shape(&text_of(&sink)), vec!["-2", "69"]);
        assert_eq!(cursor, 70);
    }

    // Defect caught: the gaps of a page the walk reads again (its instance
    // not confirmed) counted twice, or the lines of a page whose write failed
    // neither written nor counted, or a failure reported at every page.
    #[test]
    fn a_page_read_again_or_lost_is_counted_once()
    {
        let entry = |seq| HistoryEntryView {
            seq,
            us: seq * 1000,
            serial: 1,
            generation: 1,
            level: u8::try_from(LEVEL_INFO).unwrap(),
            kind: ENTRY_TEXT,
            origin: ORIGIN_LIVE,
            bytes: b"x",
        };
        let mut sink = Sink::new(
            render("level=info,fields=msg"),
            never_slept,
            Kept::default(),
        );
        sink.clear();
        sink.add(&entry(3), None, 3);
        sink.clear();
        sink.add(&entry(3), None, 3);
        sink.write();
        assert_eq!(text_of(&sink), "disk: 3 lines dropped\nx\n");
        sink.out.refuse = true;
        sink.clear();
        sink.add(&entry(5), None, 1);
        sink.add(&entry(6), None, 0);
        sink.write();
        assert!(sink.take_error().is_some());
        sink.clear();
        sink.add(&entry(7), None, 0);
        sink.write();
        assert!(sink.take_error().is_none());
        sink.out.refuse = false;
        sink.clear();
        sink.add(&entry(8), None, 0);
        sink.write();
        // The first lost page's gap and two lines, the second's line.
        assert_eq!(
            text_of(&sink),
            "disk: 3 lines dropped\nx\ndisk: 4 lines dropped\nx\n"
        );
        sink.note(9000, b"disk: started");
        assert!(text_of(&sink).ends_with("x\ndisk: started\n"));
    }

    // Defect caught: a `relayed` entry written by a sink set not to show
    // those, or left out by one that does.
    #[test]
    fn relayed_entries_follow_the_relayed_setting()
    {
        let relayed = HistoryEntryView {
            seq: 0,
            us: 1,
            serial: 1,
            generation: 1,
            level: u8::try_from(LEVEL_INFO).unwrap(),
            kind: ENTRY_TEXT,
            origin: ORIGIN_RELAYED,
            bytes: b"early",
        };
        for (setting, want) in [("relayed=yes", "early\n"), ("relayed=no", "")]
        {
            let mut sink = Sink::new(
                render(&format!("fields=msg,{setting}")),
                never_slept,
                Kept::default(),
            );
            sink.add(&relayed, None, 0);
            sink.write();
            assert_eq!(text_of(&sink), want, "{setting}");
        }
    }

    // Defect caught: a `previous` entry, one of the previous boot's, written
    // by a sink set not to show those, or left out by default.
    #[test]
    fn previous_entries_follow_the_previous_setting()
    {
        let previous = HistoryEntryView {
            seq: 0,
            us: 1,
            serial: 1,
            generation: 0,
            level: u8::try_from(LEVEL_INFO).unwrap(),
            kind: ENTRY_TEXT,
            origin: ORIGIN_PREVIOUS,
            bytes: b"before",
        };
        for (setting, want) in [
            ("", "before\n"),
            (",previous=yes", "before\n"),
            (",previous=no", ""),
        ]
        {
            let mut sink = Sink::new(
                render(&format!("fields=msg{setting}")),
                never_slept,
                Kept::default(),
            );
            sink.add(&previous, None, 0);
            sink.write();
            assert_eq!(text_of(&sink), want, "{setting}");
        }
    }

    // Defect caught: a `previous` entry stamped with this boot's wall offset
    // plus the previous boot's uptime, or a drop line stamped with the
    // previous boot's clock.
    #[test]
    fn previous_entries_take_no_wall_time()
    {
        let entry = |origin, us| HistoryEntryView {
            seq: 0,
            us,
            serial: 1,
            generation: 0,
            level: u8::try_from(LEVEL_INFO).unwrap(),
            kind: ENTRY_TEXT,
            origin,
            bytes: b"line",
        };
        let lines = |wall_offset, origin| {
            let mut out = Vec::new();
            let render = Render {
                wall: wall(wall_offset),
                ..render("level=debug")
            };
            render.entry(&entry(origin, 5_000_000), None, &mut out);
            String::from_utf8(out).unwrap()
        };
        let known = Some(1_700_000_000_000_000);
        assert_eq!(
            lines(known, ORIGIN_PREVIOUS),
            lines(None, ORIGIN_PREVIOUS),
            "a previous entry took a wall time"
        );
        assert_ne!(
            lines(known, ORIGIN_LIVE),
            lines(None, ORIGIN_LIVE),
            "a live entry took no wall time"
        );

        let mut sink = Sink::new(
            render("level=debug,time=uptime"),
            never_slept,
            Kept::default(),
        );
        sink.add(&entry(ORIGIN_PREVIOUS, 9_000_000), None, 2);
        sink.write();
        assert!(
            !text_of(&sink).contains("dropped"),
            "a drop line took a previous entry's time: {}",
            text_of(&sink)
        );
        sink.add(&entry(ORIGIN_LIVE, 1_000), None, 0);
        sink.write();
        let text = text_of(&sink);
        let drop = text
            .lines()
            .find(|l| l.contains("dropped"))
            .expect("the drop line");
        assert!(drop.contains("0.001000"), "{drop}");
    }

    // Defect caught: lines written with no wall clock, as when timed answers
    // too late, that nothing in the file dates.
    #[test]
    fn the_wall_clock_notice_dates_the_lines_written_without_one()
    {
        let entry = |seq, us, level, bytes| HistoryEntryView {
            seq,
            us,
            serial: 1,
            generation: 0,
            level: u8::try_from(level).unwrap(),
            kind: ENTRY_TEXT,
            origin: ORIGIN_LIVE,
            bytes,
        };
        // 2025-11-25T09:01:11.500000Z at uptime 40.250000.
        let (wall, uptime) = (1_764_061_271_500_000, 40_250_000);
        let text = logd_codec::wall::wall_clock_text(wall, uptime);
        let mut sink = Sink::new(default_render(None), never_slept, Kept::default());
        sink.add(&entry(0, 10_250_000, LEVEL_INFO, b"early"), None, 0);
        sink.add(
            &entry(1, uptime, LEVEL_NOTICE, text.as_str().as_bytes()),
            None,
            0,
        );
        sink.write();
        let file = text_of(&sink);
        let line = |of: &str| file.lines().find(|l| l.contains(of)).unwrap().to_owned();
        assert!(line("early").starts_with("[   10.250000]"), "{file}");
        // 30 s before the notice's uptime is 30 s before its wall time.
        assert!(
            line("wall clock").ends_with("wall clock 2025-11-25T09:01:11Z at uptime 40.250000"),
            "{file}"
        );
        let mut dated = Vec::new();
        default_render(Some(wall - uptime)).entry(
            &entry(0, 10_250_000, LEVEL_INFO, b"early"),
            None,
            &mut dated,
        );
        assert!(
            String::from_utf8(dated)
                .unwrap()
                .starts_with("[2025-11-25T09:00:41.500000Z]")
        );
    }

    // Defect caught: a line from after a sleep, rendered before timed was asked
    // again, dated by the offset from before it.
    #[test]
    fn a_line_from_after_a_sleep_takes_no_time_from_before_it()
    {
        let entry = |us| HistoryEntryView {
            seq: 0,
            us,
            serial: 1,
            generation: 0,
            level: u8::try_from(LEVEL_INFO).unwrap(),
            kind: ENTRY_TEXT,
            origin: ORIGIN_LIVE,
            bytes: b"line",
        };
        let known = default_render(Some(1_764_061_271_000_000));
        let mut sink = Sink::new(known, || 8_000_000, Kept::default());
        sink.add(&entry(7_000_000), None, 0);
        sink.add(&entry(8_000_000), None, 0);
        sink.write();
        sink.note(9_000_000, b"own");
        let file = text_of(&sink);
        let starts: Vec<&str> = file
            .lines()
            .map(|line| line.split_once(']').unwrap().0)
            .collect();
        assert_eq!(
            starts,
            [
                "[2025-11-25T09:01:18.000000Z",
                "[    8.000000",
                "[    9.000000"
            ]
        );
    }

    // Defect caught: a line whose time, host, sender or procid differs from
    // logd's own rendering of the same entry, a wall time shown while
    // unknown, an unresolved sender given another's badge, or a session's
    // sender shown without its session's profile.
    #[test]
    fn an_entry_renders_in_the_sinks_format()
    {
        let entry = HistoryEntryView {
            seq: 1,
            us: 6_308_457,
            serial: 1,
            generation: 1,
            level: u8::try_from(LEVEL_WARN).unwrap(),
            kind: ENTRY_TEXT,
            origin: ORIGIN_LIVE,
            bytes: b"mount failed",
        };
        let vfsd = Slot {
            badge: 0x2a,
            name: b"vfsd".to_vec(),
            instance: 2,
            generation: 1,
            state: ipc::log_query::SLOT_LIVE,
            profile: None,
            owner: Some(OwnerKey::SYSTEM),
        };
        let line = |r: &Render, slot| {
            let mut out = Vec::new();
            r.entry(&entry, slot, &mut out);
            String::from_utf8(out).unwrap()
        };
        let mut r = render("level=debug");
        assert_eq!(
            line(&r, Some(&vfsd)),
            "[    6.308457] - WARN   [vfsd#2] 2a sys mount failed\n"
        );
        // 2025-11-25T09:01:11.000042Z less the entry's uptime.
        r.wall = wall(Some(1_764_061_271_000_042 - 6_308_457));
        r.host = HostName::parse("node-1");
        assert_eq!(
            line(&r, None),
            "[2025-11-25T09:01:11.000042Z] node-1 WARN   [?] ? ? mount failed\n"
        );
        let rfc = render("format=rfc5424");
        let text = line(&rfc, None);
        assert!(text.starts_with("<28>1 - - - - - - "), "{text}");
        assert!(text.ends_with("mount failed\n"));
        // A session's sender shows under its session's label, as logd's own
        // sinks show it (services/logd/docs/sinks.md § Session origin).
        let shell = Slot {
            name: b"shell".to_vec(),
            instance: 1,
            profile: Some(b"svc-test.1".to_vec()),
            owner: Some(OwnerKey::of_session(
                ipc::log_labels::Class::Interactive,
                ipc::log_labels::OwnerId([0xAB; 16]),
            )),
            ..vfsd.clone()
        };
        let r = render("level=debug");
        assert_eq!(
            line(&r, Some(&shell)),
            format!(
                "[    6.308457] - WARN   [svc-test.1:shell] 2a int:{} mount failed\n",
                "ab".repeat(16)
            )
        );
        // A previous boot's entry of no origin shows none, an origin logd no
        // longer kept is unresolved, and the rfc5424 format shows no owner.
        let unowned = Slot {
            owner: Some(OwnerKey::NONE),
            ..vfsd.clone()
        };
        assert!(line(&r, Some(&unowned)).contains(" 2a - mount failed"));
        let stale = Slot {
            owner: None,
            ..shell.clone()
        };
        assert!(line(&r, Some(&stale)).contains(" 2a ? mount failed"));
        assert!(!line(&rfc, Some(&shell)).contains("abab"));
        let nameless = Slot {
            name: Vec::new(),
            ..shell.clone()
        };
        assert!(line(&r, Some(&nameless)).contains(" [svc-test.1:?] "));
        let text = line(&rfc, Some(&shell));
        assert!(
            text.starts_with("<28>1 - - svc-test.1:shell 2a - - "),
            "{text}"
        );
    }
}
