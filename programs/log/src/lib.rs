// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/log/src/lib.rs

//! Host-testable part of `log`, the interactive client of logd's history and
//! sinks (programs/log/README.md): the command line, the sender a `--sender`
//! names, the slot table that names each entry's sender, the walks of the
//! history, and the lines `log` writes.
//!
//! Every exchange with logd goes through a [`Call`], the IPC call on one of
//! the two authorities, so the walks run on the host against replies built
//! with `ipc`'s own page builders. A history entry is rendered in logd's
//! console format by `logd_codec::console`, in the default fields and the
//! uptime, as serial shows it (services/logd/docs/sinks.md § The console
//! format).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use ipc::IpcMessage;
use ipc::log_control::{
    SINK_SERVED, SINK_STALLED, SINK_UNSERVED, SetRequest, SinkView, decode_list_reply, list_request,
};
use ipc::log_query::{
    ENTRY_RECORD, HistoryEntries, HistoryEntryView, HistoryRequest, QUERY_DENIED, QUERY_FULL,
    QUERY_INVALID, QUERY_NO_SINK, QUERY_OK, QUERY_STALE, QUERY_VERSION_MISMATCH, SlotCursor, Walk,
    reply_more, reply_status, slot_entry, slots_request,
};
use ipc::log_record::Record;
use logd_codec::console::{self, Entry};
use logd_codec::settings::{Fields, Time};

/// The IPC call on one of `log`'s authorities: the request, and the reply or
/// the kernel's error code.
pub type Call<'a> = dyn FnMut(&IpcMessage) -> Result<IpcMessage, i64> + 'a;

/// The usage text `log` prints for `-h` and with a usage error.
pub const USAGE: &str =
    "usage: log [--level <level>] [--sender <name|name#n|0xbadge>] [-n <count>] [-f]
       log sinks
       log sink <name> <key> <value>";

/// What one run of `log` does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command
{
    /// Show the history, and follow it with [`Show::follow`].
    Show(Show),
    /// List the sinks and their settings.
    Sinks,
    /// Set one key of one sink's settings.
    SinkSet
    {
        name: String,
        key: String,
        value: String,
    },
    /// Print the usage text.
    Help,
}

/// What `log` shows of the history.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Show
{
    /// Only entries at this level or more severe, an
    /// `ipc::stream_labels::LEVEL_*` code.
    pub least: Option<u8>,
    /// Only the entries of this sender.
    pub sender: Option<Sender>,
    /// Only the last this many entries of the history; all of it when
    /// `None`.
    pub count: Option<usize>,
    /// Whether to go on showing each entry logd retains after the history.
    pub follow: Follow,
}

/// Whether `log` ends after the history or follows it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Follow
{
    /// End after the history.
    #[default]
    No,
    /// Show each entry logd retains after it, until killed.
    Yes,
}

/// The sender a `--sender` value names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sender
{
    /// `0x<hex>`: every slot with this badge, live or retired.
    Badge(u64),
    /// `name`: every instance of the display name.
    Name(Vec<u8>),
    /// `name#n`: the n-th instance of the display name, which logd's console
    /// shows as `[name#n]` (`[name]` for the first).
    Instance(Vec<u8>, u32),
}

impl Sender
{
    /// Read a `--sender` value: a badge in hex after `0x`, else a name with an
    /// optional `#n`. A stored display name holds no `#` (logd stores one as
    /// `_`), so a `#` is always the instance's.
    fn parse(value: &str) -> Option<Self>
    {
        if let Some(hex) = value.strip_prefix("0x")
        {
            return u64::from_str_radix(hex, 16).ok().map(Self::Badge);
        }
        match value.split_once('#')
        {
            Some((name, n)) if !name.is_empty() =>
            {
                let n = n.parse::<u32>().ok().filter(|&n| n > 0)?;
                Some(Self::Instance(name.as_bytes().to_vec(), n))
            }
            Some(_) => None,
            None if value.is_empty() => None,
            None => Some(Self::Name(value.as_bytes().to_vec())),
        }
    }

    /// Whether the slot `slot` is this sender's.
    #[must_use]
    pub fn matches(&self, slot: &Slot) -> bool
    {
        match self
        {
            Self::Badge(badge) => slot.badge == *badge,
            Self::Name(name) => slot.name == *name,
            Self::Instance(name, n) => slot.name == *name && slot.instance == *n,
        }
    }

    /// The badge logd filters the history by: a badge's only.
    #[must_use]
    pub const fn badge(&self) -> Option<u64>
    {
        match self
        {
            Self::Badge(badge) => Some(*badge),
            Self::Name(_) | Self::Instance(..) => None,
        }
    }
}

impl fmt::Display for Sender
{
    /// The sender as `--sender` names it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        match self
        {
            Self::Badge(badge) => write!(f, "{badge:#x}"),
            Self::Name(name) => f.write_str(&String::from_utf8_lossy(name)),
            Self::Instance(name, n) => write!(f, "{}#{n}", String::from_utf8_lossy(name)),
        }
    }
}

/// A command line `log` refuses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UsageError
{
    /// An option or word `log` does not take.
    Unknown(String),
    /// An option given without its value.
    Missing(&'static str),
    /// A value its option does not take.
    Value(&'static str, String),
    /// An option given twice.
    Repeated(&'static str),
    /// A sink setting's key or value holding `,` or `=`, or empty, which
    /// would set another key than the one named.
    Setting(String),
}

impl fmt::Display for UsageError
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        match self
        {
            Self::Unknown(word) => write!(f, "unknown argument {word:?}"),
            Self::Missing(option) => write!(f, "{option} needs a value"),
            Self::Value(option, value) => write!(f, "{option} does not take {value:?}"),
            Self::Repeated(option) => write!(f, "{option} given twice"),
            Self::Setting(word) => write!(f, "a sink setting does not take {word:?}"),
        }
    }
}

/// Parse `log`'s arguments, without the program name.
///
/// # Errors
/// The first argument that does not hold, as [`UsageError`] says.
pub fn parse_args<I>(args: I) -> Result<Command, UsageError>
where
    I: IntoIterator<Item = String>,
{
    let mut args = args.into_iter();
    let mut show = Show::default();
    let mut first = true;
    while let Some(arg) = args.next()
    {
        match arg.as_str()
        {
            "sinks" if first => return end_of(args, Command::Sinks),
            "sink" if first => return parse_sink_set(args),
            "-h" | "--help" => return Ok(Command::Help),
            "--level" =>
            {
                let value = value_of(&mut args, "--level")?;
                let level = log::parse_level(value.as_bytes())
                    .and_then(|l| u8::try_from(l).ok())
                    .ok_or(UsageError::Value("--level", value))?;
                set_once(&mut show.least, level, "--level")?;
            }
            "--sender" =>
            {
                let value = value_of(&mut args, "--sender")?;
                let sender = Sender::parse(&value).ok_or(UsageError::Value("--sender", value))?;
                set_once(&mut show.sender, sender, "--sender")?;
            }
            "-n" =>
            {
                let value = value_of(&mut args, "-n")?;
                let count = value
                    .parse::<usize>()
                    .map_err(|_| UsageError::Value("-n", value))?;
                set_once(&mut show.count, count, "-n")?;
            }
            "-f" if show.follow == Follow::No => show.follow = Follow::Yes,
            "-f" => return Err(UsageError::Repeated("-f")),
            _ => return Err(UsageError::Unknown(arg)),
        }
        first = false;
    }
    Ok(Command::Show(show))
}

/// The next argument, the value of `option`.
fn value_of(
    args: &mut impl Iterator<Item = String>,
    option: &'static str,
) -> Result<String, UsageError>
{
    args.next().ok_or(UsageError::Missing(option))
}

/// Set `slot` to `value`, refusing an option given twice.
fn set_once<T>(slot: &mut Option<T>, value: T, option: &'static str) -> Result<(), UsageError>
{
    if slot.is_some()
    {
        return Err(UsageError::Repeated(option));
    }
    *slot = Some(value);
    Ok(())
}

/// `command`, when no argument follows.
fn end_of(mut args: impl Iterator<Item = String>, command: Command) -> Result<Command, UsageError>
{
    match args.next()
    {
        Some(extra) => Err(UsageError::Unknown(extra)),
        None => Ok(command),
    }
}

/// The words after `sink`: the sink's name, a key and its value.
fn parse_sink_set(mut args: impl Iterator<Item = String>) -> Result<Command, UsageError>
{
    let name = args.next().ok_or(UsageError::Missing("sink"))?;
    let key = args.next().ok_or(UsageError::Missing("sink <name>"))?;
    let value = args
        .next()
        .ok_or(UsageError::Missing("sink <name> <key>"))?;
    for word in [&key, &value]
    {
        if word.is_empty() || word.contains([',', '='])
        {
            return Err(UsageError::Setting(word.clone()));
        }
    }
    end_of(args, Command::SinkSet { name, key, value })
}

/// Why an exchange with logd failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error
{
    /// The IPC call failed with this kernel error code.
    Call(i64),
    /// logd refused the request with this `ipc::log_query` status.
    Refused(u64),
    /// A reply that does not decode.
    Malformed,
    /// A sink setting longer than a request carries.
    TooLong,
}

impl fmt::Display for Error
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        match *self
        {
            Self::Call(code) => write!(f, "call to logd failed ({code})"),
            Self::Refused(QUERY_DENIED) => f.write_str("logd refused the authority"),
            Self::Refused(QUERY_VERSION_MISMATCH) => f.write_str("logd speaks another version"),
            Self::Refused(QUERY_INVALID) => f.write_str("logd refused the request as invalid"),
            Self::Refused(QUERY_STALE) => f.write_str("logd restarted"),
            Self::Refused(QUERY_FULL) => f.write_str("logd has no free subscription"),
            Self::Refused(QUERY_NO_SINK) => f.write_str("logd has no sink of that name"),
            Self::Refused(status) => write!(f, "logd refused the request (status {status})"),
            Self::Malformed => f.write_str("logd's reply does not decode"),
            Self::TooLong => f.write_str("the sink name or setting is too long"),
        }
    }
}

/// Make `request` through `call`; the reply when its status is
/// [`QUERY_OK`].
fn ask(call: &mut Call<'_>, request: &IpcMessage) -> Result<IpcMessage, Error>
{
    let reply = call(request).map_err(Error::Call)?;
    match reply_status(reply.label)
    {
        QUERY_OK => Ok(reply),
        status => Err(Error::Refused(status)),
    }
}

/// What `log` knows of one of logd's slots.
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
}

/// The slots logd reported, by slot serial, which a history entry names its
/// sender by. A serial the table lacks, or holds at a generation below an
/// entry's, is read again from `QUERY_SLOTS`; one that is still absent is
/// rendered as the unnamed sender `?` (services/logd/docs/sinks.md § External
/// sinks).
#[derive(Debug, Default)]
pub struct Slots
{
    by_serial: BTreeMap<u64, Slot>,
    /// Serials a read of the whole table found absent. Serials are never
    /// reused within a logd instance, so none of them comes back.
    absent: BTreeSet<u64>,
    /// Reads of the whole table made, so a walk knows a page caused one.
    reads: u64,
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

    /// Read the whole table again over what is held. A retired slot comes
    /// after a live one of the same badge, and each carries its own serial,
    /// so every row is kept.
    fn refresh(&mut self, call: &mut Call<'_>) -> Result<(), Error>
    {
        self.reads = self.reads.wrapping_add(1);
        let mut after: Option<SlotCursor> = None;
        loop
        {
            let reply = ask(call, &slots_request(after))?;
            let mut index = 0;
            while let Some(entry) = slot_entry(&reply, index)
            {
                self.by_serial.insert(
                    entry.serial,
                    Slot {
                        badge: entry.badge,
                        name: entry.name().to_vec(),
                        instance: entry.instance,
                        generation: entry.generation,
                    },
                );
                after = Some(entry.cursor());
                index = index.saturating_add(1);
            }
            if !reply_more(reply.label) || index == 0
            {
                return Ok(());
            }
        }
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

    /// Whether any slot held is `sender`'s.
    #[must_use]
    pub fn any(&self, sender: &Sender) -> bool
    {
        self.by_serial.values().any(|slot| sender.matches(slot))
    }
}

/// Which entries `log` shows: the history's own filters, the level and a
/// badge, which logd applies, and a name, which `log` applies to each
/// entry's slot.
#[derive(Clone, Debug, Default)]
pub struct Filter
{
    pub least: Option<u8>,
    pub sender: Option<Sender>,
}

impl Filter
{
    /// The filter `show` asks for.
    #[must_use]
    pub fn of(show: &Show) -> Self
    {
        Self {
            least: show.least,
            sender: show.sender.clone(),
        }
    }

    /// The request for a page of the walk `walk`.
    fn request(&self, walk: Walk) -> IpcMessage
    {
        HistoryRequest {
            badge: self.sender.as_ref().and_then(Sender::badge),
            walk,
            least: self.least,
        }
        .message()
    }

    /// Whether an entry of the slot `slot` passes the sender filter.
    fn passes(&self, slot: Option<&Slot>) -> bool
    {
        match (&self.sender, slot)
        {
            (None, _) => true,
            (Some(sender), Some(slot)) => sender.matches(slot),
            (Some(_), None) => false,
        }
    }
}

/// Render `entry` of the slot `slot` (`None`: unresolved, shown `[?]`) as
/// one line in logd's console format, in the default fields and the uptime,
/// and its end, `\n`, into `out`.
pub fn render(entry: &HistoryEntryView<'_>, slot: Option<&Slot>, out: &mut Vec<u8>)
{
    let line = Entry {
        us: entry.us,
        wall: None,
        level: u64::from(entry.level),
        badge: slot.map_or(0, |s| s.badge),
        name: slot.map_or(&[][..], |s| s.name.as_slice()),
        instance: slot.map_or(0, |s| s.instance),
        host: None,
    };
    let record = entry.kind == ENTRY_RECORD;
    console::write(
        &Fields::DEFAULT,
        Time::Uptime,
        &line,
        &mut |b| out.push(b),
        |w| {
            if !record
            {
                entry.bytes.iter().for_each(|&b| w(b));
            }
            // logd retains a record only once it decodes.
            else if let Ok(record) = Record::decode(entry.bytes)
            {
                logd_codec::record::render(&record, w);
            }
        },
    );
    out.push(b'\n');
}

/// Render the entries of a reply that pass `filter`, in the reply's order;
/// the `seq` of the last entry of the reply, whether or not it passed.
fn render_page(
    reply: &IpcMessage,
    filter: &Filter,
    slots: &mut Slots,
    call: &mut Call<'_>,
    mut each: impl FnMut(u64, Vec<u8>),
) -> Result<Option<u64>, Error>
{
    let mut last = None;
    for entry in HistoryEntries::new(reply)
    {
        last = Some(entry.seq);
        let slot = slots.resolve(entry.serial, entry.generation, call)?;
        if filter.passes(slot)
        {
            let mut line = Vec::new();
            render(&entry, slot, &mut line);
            each(entry.seq, line);
        }
    }
    Ok(last)
}

/// The last `count` entries that pass `filter`, before the `seq` `before`
/// when it is given, rendered and oldest first: a newest-first walk that
/// stops once it holds `count`.
///
/// # Errors
/// The [`Error`] of the first page or table read that fails.
pub fn last(
    count: usize,
    before: Option<u64>,
    filter: &Filter,
    slots: &mut Slots,
    call: &mut Call<'_>,
) -> Result<Vec<Vec<u8>>, Error>
{
    let mut lines = Vec::new();
    let mut before = before;
    while lines.len() < count
    {
        let reply = ask(call, &filter.request(Walk::Down { before }))?;
        let last = render_page(&reply, filter, slots, call, |_, line| {
            if lines.len() < count
            {
                lines.push(line);
            }
        })?;
        match last
        {
            Some(seq) if reply_more(reply.label) => before = Some(seq),
            _ => break,
        }
    }
    lines.reverse();
    Ok(lines)
}

/// An oldest-first walk from the `seq` `*cursor` (0: the oldest) of the
/// instance `epoch` (0: no check), up to the `seq` `until` when it is
/// given, handing each line that passes `filter` to `write` page by page.
/// `*cursor` is moved past each page once it is written, so a walk that
/// fails resumes after the last line it wrote. `QUERY_SLOTS` carries no
/// epoch, so a page whose senders read the table again is written only once
/// the page's request, asked again, confirms the instance is still `epoch`'s:
/// a logd that ended before the read leaves a table of its successor's
/// names.
///
/// # Errors
/// The [`Error`] of the first page or table read that fails,
/// `Refused(QUERY_STALE)` when logd is another instance than `epoch`'s.
pub fn read_up(
    cursor: &mut u64,
    epoch: u64,
    until: Option<u64>,
    filter: &Filter,
    slots: &mut Slots,
    call: &mut Call<'_>,
    write: &mut dyn FnMut(&[u8]),
) -> Result<(), Error>
{
    loop
    {
        let request = filter.request(Walk::Up {
            from: *cursor,
            epoch,
        });
        let reply = ask(call, &request)?;
        let reads = slots.reads;
        let mut page = Vec::new();
        let mut reached = false;
        let last = render_page(&reply, filter, slots, call, |seq, line| {
            if until.is_some_and(|u| seq >= u)
            {
                reached = true;
            }
            else
            {
                page.extend_from_slice(&line);
            }
        })?;
        if epoch != 0 && slots.reads != reads
        {
            ask(call, &request)?;
        }
        if !page.is_empty()
        {
            write(&page);
        }
        let Some(seq) = last
        else
        {
            return Ok(());
        };
        *cursor = seq.saturating_add(1);
        if let Some(u) = until
        {
            *cursor = (*cursor).min(u);
        }
        if !reply_more(reply.label) || reached || until.is_some_and(|u| *cursor >= u)
        {
            return Ok(());
        }
    }
}

/// The line `log sinks` writes for `sink`: its name, its state, its cursor,
/// its drops and its settings in the recipe's syntax.
#[must_use]
pub fn sink_line(sink: &SinkView<'_>) -> String
{
    let state = match sink.state
    {
        SINK_SERVED => "served",
        SINK_UNSERVED => "unserved",
        SINK_STALLED => "stalled",
        _ => "unknown",
    };
    format!(
        "{} {state} cursor={} drops={} {}",
        String::from_utf8_lossy(sink.name),
        sink.cursor,
        sink.drops,
        String::from_utf8_lossy(sink.settings)
    )
}

/// Every sink's [`sink_line`], by index from 0.
///
/// # Errors
/// The [`Error`] of the first request that fails.
pub fn list_sinks(call: &mut Call<'_>) -> Result<Vec<String>, Error>
{
    let mut lines = Vec::new();
    let mut index = 0u64;
    loop
    {
        let reply = call(&list_request(index)).map_err(Error::Call)?;
        match decode_list_reply(&reply).map_err(|status| match status
        {
            QUERY_INVALID => Error::Malformed,
            status => Error::Refused(status),
        })?
        {
            Some((sink, more)) =>
            {
                lines.push(sink_line(&sink));
                if !more
                {
                    return Ok(lines);
                }
            }
            None => return Ok(lines),
        }
        index = index.saturating_add(1);
    }
}

/// Set `key` to `value` in the settings of the sink `name`: one
/// `key=value` item, which logd applies over the sink's settings.
///
/// # Errors
/// [`Error::TooLong`] for a name or item past a request's limits, else the
/// [`Error`] of the call or logd's refusal.
pub fn set_sink(name: &str, key: &str, value: &str, call: &mut Call<'_>) -> Result<(), Error>
{
    let item = format!("{key}={value}");
    let request = SetRequest {
        name: name.as_bytes(),
        settings: item.as_bytes(),
    }
    .message()
    .ok_or(Error::TooLong)?;
    ask(call, &request).map(|_| ())
}

#[cfg(test)]
mod tests
{
    use ipc::log_control::{SINK_NAME_MAX, decode_list_request, list_end};
    use ipc::log_labels::{QUERY_HISTORY, QUERY_SLOTS, SINK_LIST, SINK_SET};
    use ipc::log_query::{
        ENTRY_TEXT, HistoryEntryView, ORIGIN_LIVE, SLOT_EVICTED_DEATH, SLOT_LIVE, SlotFields,
        decode_slots_request, refusal,
    };
    use ipc::log_record::RecordWriter;
    use ipc::stream_labels::{LEVEL_INFO, LEVEL_WARN};
    use logd_codec::query::{HistoryRow, history_page, slot_page};

    use super::*;

    fn args(line: &str) -> Result<Command, UsageError>
    {
        parse_args(line.split_whitespace().map(String::from))
    }

    fn shown(f: impl FnOnce(&mut Show)) -> Command
    {
        let mut s = Show::default();
        f(&mut s);
        Command::Show(s)
    }

    // Defect caught: an option read into the wrong field, a value taken
    // from the wrong word, or a subcommand read as an option.
    #[test]
    fn the_command_line_reads_every_option_and_subcommand()
    {
        assert_eq!(args(""), Ok(shown(|_| ())));
        let all = shown(|s| {
            s.least = Some(4);
            s.sender = Some(Sender::Instance(b"vfsd".to_vec(), 2));
            s.count = Some(5);
            s.follow = Follow::Yes;
        });
        assert_eq!(args("--level warn --sender vfsd#2 -n 5 -f"), Ok(all));
        let badge = shown(|s| {
            s.count = Some(0);
            s.sender = Some(Sender::Badge(0x2a));
        });
        assert_eq!(args("-n 0 --sender 0x2a"), Ok(badge));
        let name = shown(|s| s.sender = Some(Sender::Name(b"svcmgr".to_vec())));
        assert_eq!(args("--sender svcmgr"), Ok(name));
        assert_eq!(args("sinks"), Ok(Command::Sinks));
        assert_eq!(
            args("sink serial level warn"),
            Ok(Command::SinkSet {
                name: "serial".into(),
                key: "level".into(),
                value: "warn".into(),
            })
        );
        assert_eq!(args("-f --help"), Ok(Command::Help));
    }

    // Defect caught: a malformed command line run as some other command, or
    // a sink setting that smuggles a second key past the one named.
    #[test]
    fn the_command_line_refuses_what_it_does_not_take()
    {
        let refused = [
            ("--colour", UsageError::Unknown("--colour".into())),
            ("-f sinks", UsageError::Unknown("sinks".into())),
            ("sinks serial", UsageError::Unknown("serial".into())),
            ("--level", UsageError::Missing("--level")),
            (
                "--level trace",
                UsageError::Value("--level", "trace".into()),
            ),
            ("--sender #2", UsageError::Value("--sender", "#2".into())),
            (
                "--sender vfsd#0",
                UsageError::Value("--sender", "vfsd#0".into()),
            ),
            (
                "--sender vfsd#x",
                UsageError::Value("--sender", "vfsd#x".into()),
            ),
            (
                "--sender 0xzz",
                UsageError::Value("--sender", "0xzz".into()),
            ),
            ("-n -1", UsageError::Value("-n", "-1".into())),
            ("-n 1 -n 2", UsageError::Repeated("-n")),
            ("-f -f", UsageError::Repeated("-f")),
            (
                "sink serial level",
                UsageError::Missing("sink <name> <key>"),
            ),
            (
                "sink serial level warn,format=rfc5424",
                UsageError::Setting("warn,format=rfc5424".into()),
            ),
            (
                "sink serial level=warn x",
                UsageError::Setting("level=warn".into()),
            ),
            (
                "sink serial level warn extra",
                UsageError::Unknown("extra".into()),
            ),
        ];
        for (line, error) in refused
        {
            assert_eq!(args(line), Err(error), "{line}");
        }
    }

    fn slot(badge: u64, name: &str, instance: u32) -> Slot
    {
        Slot {
            badge,
            name: name.as_bytes().to_vec(),
            instance,
            generation: 1,
        }
    }

    // Defect caught: a name matching every instance not doing so, an
    // instance matching another instance, or a badge matching by name.
    #[test]
    fn a_sender_matches_its_slots_only()
    {
        let first = slot(7, "vfsd", 1);
        let second = slot(9, "vfsd", 2);
        let other = slot(7, "fatfs", 1);
        let name = Sender::Name(b"vfsd".to_vec());
        assert!(name.matches(&first) && name.matches(&second) && !name.matches(&other));
        let instance = Sender::Instance(b"vfsd".to_vec(), 2);
        assert!(!instance.matches(&first) && instance.matches(&second));
        let badge = Sender::Badge(7);
        assert!(badge.matches(&first) && badge.matches(&other) && !badge.matches(&second));
        assert_eq!(badge.badge(), Some(7));
        assert_eq!(name.badge(), None);
        assert_eq!(
            [badge.to_string(), name.to_string(), instance.to_string()],
            ["0x7", "vfsd", "vfsd#2"]
        );
    }

    fn line_of(entry: &HistoryEntryView<'_>, slot: Option<&Slot>) -> String
    {
        let mut out = Vec::new();
        render(entry, slot, &mut out);
        String::from_utf8(out).unwrap()
    }

    fn view(level: u64, kind: u8, bytes: &[u8]) -> HistoryEntryView<'_>
    {
        HistoryEntryView {
            seq: 1,
            us: 6_308_457,
            serial: 1,
            generation: 1,
            level: u8::try_from(level).unwrap(),
            kind,
            origin: ORIGIN_LIVE,
            bytes,
        }
    }

    // Defect caught: a line that differs from logd's console line for the
    // same entry (stamp, tag padding, instance label), an unresolved sender
    // shown as another's, or a record shown as its raw payload.
    #[test]
    fn an_entry_renders_as_logds_console_line()
    {
        let text = view(LEVEL_WARN, ENTRY_TEXT, b"mount failed");
        assert_eq!(
            line_of(&text, Some(&slot(3, "vfsd", 2))),
            "[    6.308457] WARN   [vfsd#2] mount failed\n"
        );
        assert_eq!(
            line_of(&text, None),
            "[    6.308457] WARN   [?] mount failed\n"
        );
        let mut writer = RecordWriter::with_message_bytes(b"reclaimed");
        writer.field_bytes(b"badge", b"42");
        let record = view(LEVEL_INFO, ENTRY_RECORD, writer.as_bytes());
        assert_eq!(
            line_of(&record, Some(&slot(3, "logd", 1))),
            "[    6.308457] INFO   [logd] reclaimed badge=42\n"
        );
    }

    /// A slot row of the fake logd: badge, state, serial, generation,
    /// instance, name.
    type Row = (u64, u8, u64, u32, u32, &'static str);

    /// A history entry of the fake logd: seq, serial, generation, level, text.
    type Kept = (u64, u64, u32, u64, String);

    /// logd's side of the protocol, answered with logd's own page builders
    /// (`logd_codec::query`), so the walks are checked against the pages
    /// logd sends.
    struct Logd
    {
        slots: Vec<Row>,
        entries: Vec<Kept>,
        epoch: u64,
        sinks: Vec<(&'static str, String)>,
        slot_reads: usize,
        deny: bool,
    }

    impl Logd
    {
        fn new(slots: Vec<Row>, entries: Vec<Kept>) -> Self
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
            }
        }

        fn reply(&mut self, msg: &IpcMessage) -> IpcMessage
        {
            if self.deny
            {
                return refusal(QUERY_DENIED);
            }
            match msg.label
            {
                QUERY_SLOTS => self.slots(msg),
                QUERY_HISTORY => self.history(msg),
                SINK_LIST => self.list(msg),
                SINK_SET => self.set(msg),
                _ => refusal(QUERY_INVALID),
            }
        }

        fn slots(&mut self, msg: &IpcMessage) -> IpcMessage
        {
            let after = decode_slots_request(msg).unwrap();
            if after.is_none()
            {
                self.slot_reads += 1;
            }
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
                            name: name.as_bytes(),
                        },
                    )
            };
            let (page, more) = slot_page(rows, after);
            page.reply(more)
        }

        fn badge_of(&self, serial: u64) -> u64
        {
            self.slots.iter().find(|r| r.2 == serial).map_or(0, |r| r.0)
        }

        fn row<'a>(&self, e: &'a Kept) -> HistoryRow<'a>
        {
            HistoryRow {
                badge: self.badge_of(e.1),
                entry: HistoryEntryView {
                    seq: e.0,
                    us: e.0 * 1000,
                    serial: e.1,
                    generation: e.2,
                    level: u8::try_from(e.3).unwrap(),
                    kind: ENTRY_TEXT,
                    origin: ORIGIN_LIVE,
                    bytes: e.4.as_bytes(),
                },
            }
        }

        fn history(&self, msg: &IpcMessage) -> IpcMessage
        {
            let req = HistoryRequest::decode(msg).unwrap();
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
            let index = usize::try_from(decode_list_request(msg).unwrap()).unwrap();
            match self.sinks.get(index)
            {
                Some((name, settings)) => SinkView {
                    state: if index == 0
                    {
                        SINK_SERVED
                    }
                    else
                    {
                        SINK_UNSERVED
                    },
                    cursor: 10 + index as u64,
                    drops: index as u64,
                    name: name.as_bytes(),
                    settings: settings.as_bytes(),
                }
                .reply(index + 1 < self.sinks.len())
                .unwrap(),
                None => list_end(),
            }
        }

        fn set(&mut self, msg: &IpcMessage) -> IpcMessage
        {
            let req = SetRequest::decode(msg).unwrap();
            let settings = String::from_utf8(req.settings.to_vec()).unwrap();
            match self
                .sinks
                .iter_mut()
                .find(|(n, _)| n.as_bytes() == req.name)
            {
                Some((_, held)) =>
                {
                    *held = settings;
                    IpcMessage::new(ipc::log_query::reply_label(QUERY_OK, 0, false))
                }
                None => refusal(QUERY_NO_SINK),
            }
        }
    }

    /// Twelve slots, more than two `QUERY_SLOTS` pages: vfsd's first instance
    /// live and retired under one badge, a second vfsd, and fillers.
    fn table() -> Vec<Row>
    {
        let mut rows: Vec<Row> = vec![
            (5, SLOT_LIVE, 1, 1, 1, "vfsd"),
            (5, SLOT_EVICTED_DEATH, 2, 1, 1, "vfsd"),
            (6, SLOT_LIVE, 3, 1, 2, "vfsd"),
            (8, SLOT_LIVE, 4, 1, 1, "fatfs"),
        ];
        for i in 0..8
        {
            rows.push((100 + i, SLOT_LIVE, 10 + i, 1, 1, "filler"));
        }
        rows
    }

    /// Entries from seq 1: each slot's in turn, long enough that a reply
    /// holds only a few, at warn every third and info otherwise.
    fn kept(n: u64) -> Vec<Kept>
    {
        let serials = [1, 2, 3, 4, 10];
        (1..=n)
            .map(|seq| {
                let serial = serials[(seq % 5) as usize];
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

    fn seqs(lines: &[Vec<u8>]) -> Vec<u64>
    {
        lines
            .iter()
            .map(|l| {
                let text = String::from_utf8_lossy(l);
                let rest = text.split("] entry ").nth(1).unwrap();
                rest.split(' ').next().unwrap().parse().unwrap()
            })
            .collect()
    }

    // Defect caught: the last entries read across pages missing one at a
    // page boundary, returned newest first, past their count, or including
    // an entry the level or the sender name excludes or one at or after the
    // bound a follow starts from.
    #[test]
    fn the_last_entries_are_the_newest_that_pass_oldest_first()
    {
        let mut logd = Logd::new(table(), kept(60));
        let mut call = |m: &IpcMessage| Ok(logd.reply(m));
        let mut slots = Slots::read(&mut call).unwrap();
        let all = Filter::default();
        assert_eq!(
            seqs(&last(12, None, &all, &mut slots, &mut call).unwrap()),
            (49..=60).collect::<Vec<_>>()
        );
        assert_eq!(last(0, None, &all, &mut slots, &mut call).unwrap().len(), 0);
        assert_eq!(
            last(100, None, &all, &mut slots, &mut call).unwrap().len(),
            60
        );
        // vfsd's first instance has two slots, serials 1 and 2 (seq % 5 of 1
        // and 2); with a level, only those at warn too.
        let vfsd = Filter {
            least: Some(u8::try_from(LEVEL_WARN).unwrap()),
            sender: Some(Sender::Instance(b"vfsd".to_vec(), 1)),
        };
        assert_eq!(
            seqs(&last(3, Some(50), &vfsd, &mut slots, &mut call).unwrap()),
            vec![30, 36, 45]
        );
        let badge = Filter {
            least: None,
            sender: Some(Sender::Badge(6)),
        };
        assert_eq!(
            seqs(&last(2, None, &badge, &mut slots, &mut call).unwrap()),
            vec![52, 57]
        );
    }

    // Defect caught: an ascending walk that skips or repeats an entry at a
    // page boundary, passes its bound, resumes from the wrong `seq`, or
    // reads another logd instance's entries as its own.
    #[test]
    fn an_ascending_walk_reads_from_its_cursor_to_its_bound()
    {
        let mut logd = Logd::new(table(), kept(40));
        let mut call = |m: &IpcMessage| Ok(logd.reply(m));
        let mut slots = Slots::read(&mut call).unwrap();
        let mut out = Vec::new();
        let all = Filter::default();
        let mut next = 0;
        read_up(
            &mut next,
            77,
            Some(31),
            &all,
            &mut slots,
            &mut call,
            &mut |p| {
                out.extend_from_slice(p);
            },
        )
        .unwrap();
        assert_eq!(next, 31);
        let lines: Vec<Vec<u8>> = out
            .split_inclusive(|&b| b == b'\n')
            .map(<[u8]>::to_vec)
            .collect();
        assert_eq!(seqs(&lines), (1..=30).collect::<Vec<_>>());
        out.clear();
        read_up(&mut next, 77, None, &all, &mut slots, &mut call, &mut |p| {
            out.extend_from_slice(p);
        })
        .unwrap();
        assert_eq!(next, 41);
        assert_eq!(String::from_utf8_lossy(&out).lines().count(), 10);
        read_up(
            &mut next,
            77,
            None,
            &all,
            &mut slots,
            &mut call,
            &mut |_| panic!(),
        )
        .unwrap();
        assert_eq!(next, 41);
        assert_eq!(
            read_up(
                &mut next,
                78,
                None,
                &all,
                &mut slots,
                &mut call,
                &mut |_| ()
            ),
            Err(Error::Refused(QUERY_STALE))
        );
        assert_eq!(next, 41);
    }

    // Defect caught: a page of one logd instance written under the names of
    // the next, when the instance ends between the page and the table read
    // its senders cause, which carries no epoch.
    #[test]
    fn a_page_is_written_only_once_its_instance_outlives_the_table_read()
    {
        let all = Filter::default();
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
            let mut out = Vec::new();
            let mut cursor = 0;
            let walked = read_up(
                &mut cursor,
                77,
                None,
                &all,
                &mut slots,
                &mut call,
                &mut |p| {
                    out.extend_from_slice(p);
                },
            );
            if restart
            {
                assert_eq!(walked, Err(Error::Refused(QUERY_STALE)));
                assert_eq!(out.len(), 0);
                assert_eq!(cursor, 0);
            }
            else
            {
                assert_eq!(walked, Ok(()));
                assert_eq!(String::from_utf8_lossy(&out).lines().count(), 10);
                // The pages a known table walks, and one confirmation of the
                // page that read the table.
                let mut known = Logd::new(table(), kept(10));
                let mut pages = 0;
                let mut call = |m: &IpcMessage| {
                    pages += usize::from(m.label == QUERY_HISTORY);
                    Ok(known.reply(m))
                };
                let mut table = Slots::read(&mut call).unwrap();
                read_up(&mut 0, 77, None, &all, &mut table, &mut call, &mut |_| ()).unwrap();
                assert_eq!(history_calls, pages + 1);
            }
        }
    }

    // Defect caught: a follow that, when a call fails mid-walk, loses the
    // lines it wrote and writes them again, or skips the page it failed on,
    // once it resumes.
    #[test]
    fn a_failed_walk_resumes_after_the_last_line_it_wrote()
    {
        let mut logd = Logd::new(table(), kept(400));
        let mut slots = Slots::read(&mut |m: &IpcMessage| Ok(logd.reply(m))).unwrap();
        let all = Filter::default();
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
        let mut out = Vec::new();
        let mut cursor = 0;
        let failed = read_up(
            &mut cursor,
            77,
            None,
            &all,
            &mut slots,
            &mut failing,
            &mut |p| {
                out.extend_from_slice(p);
            },
        );
        assert_eq!(failed, Err(Error::Call(-16)));
        let lines: Vec<Vec<u8>> = out
            .split_inclusive(|&b| b == b'\n')
            .map(<[u8]>::to_vec)
            .collect();
        assert!(cursor > 1);
        assert_eq!(seqs(&lines), (1..cursor).collect::<Vec<_>>());
        read_up(
            &mut cursor,
            77,
            None,
            &all,
            &mut slots,
            &mut failing,
            &mut |p| {
                out.extend_from_slice(p);
            },
        )
        .unwrap();
        let lines: Vec<Vec<u8>> = out
            .split_inclusive(|&b| b == b'\n')
            .map(<[u8]>::to_vec)
            .collect();
        assert_eq!(seqs(&lines), (1..=400).collect::<Vec<_>>());
        assert_eq!(cursor, 401);
    }

    // Defect caught: an entry of a slot created after the table was read
    // shown as `?`, an entry of a renamed slot shown under its old name, or
    // the table read again for every entry of a slot logd no longer holds.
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
        assert!(slots.any(&Sender::Name(b"late".to_vec())));
        assert!(!slots.any(&Sender::Name(b"gone".to_vec())));
        // The first read, then one each for serial 2, serial 1's new
        // generation and serial 3, which is then known absent.
        assert_eq!(logd.slot_reads, 4);
    }

    // Defect caught: a sink missed or listed twice, its fields misread, or a
    // refusal shown as an empty list.
    #[test]
    fn the_sinks_are_listed_one_line_each()
    {
        let mut logd = Logd::new(Vec::new(), Vec::new());
        let lines = list_sinks(&mut |m: &IpcMessage| Ok(logd.reply(m))).unwrap();
        assert_eq!(
            lines,
            vec![
                "serial served cursor=10 drops=0 level=info,pace=hold".to_string(),
                "framebuffer unserved cursor=11 drops=1 level=warn".to_string(),
            ]
        );
        logd.deny = true;
        assert_eq!(
            list_sinks(&mut |m: &IpcMessage| Ok(logd.reply(m))),
            Err(Error::Refused(QUERY_DENIED))
        );
    }

    // Defect caught: a setting sent as other than one `key=value` item, to
    // another sink, or a refusal reported as done.
    #[test]
    fn a_sink_setting_is_sent_as_one_item()
    {
        let mut logd = Logd::new(Vec::new(), Vec::new());
        set_sink("serial", "level", "warn", &mut |m: &IpcMessage| {
            Ok(logd.reply(m))
        })
        .unwrap();
        assert_eq!(logd.sinks[0].1, "level=warn");
        assert_eq!(
            set_sink("pstore", "level", "warn", &mut |m: &IpcMessage| Ok(
                logd.reply(m)
            )),
            Err(Error::Refused(QUERY_NO_SINK))
        );
        let long = "s".repeat(SINK_NAME_MAX + 1);
        assert_eq!(
            set_sink(&long, "level", "warn", &mut |m: &IpcMessage| Ok(
                logd.reply(m)
            )),
            Err(Error::TooLong)
        );
        assert_eq!(logd.sinks[1].1, "level=warn");
    }
}
