// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/log/src/lib.rs

//! Host-testable part of `log`, the interactive client of logd's history and
//! sinks (apps/log/README.md): the command line, the sender a `--sender`
//! names, the slot table that names each entry's sender, the walks of the
//! history, and the lines `log` writes.
//!
//! Every exchange with logd goes through a [`Call`], the IPC call on one of
//! the two authorities, so the walks run on the host against replies built
//! with `ipc`'s own page builders. A history entry is rendered in logd's
//! console format by `logd_codec::console`, in the default fields and the
//! uptime, as serial shows it (services/logd/docs/sinks.md § The console
//! format).

use std::fmt;

use ipc::IpcMessage;
use ipc::log_control::{
    SINK_SERVED, SINK_STALLED, SINK_UNSERVED, SetRequest, SinkView, decode_list_reply, list_request,
};
use ipc::log_query::{
    ENTRY_RECORD, HistoryEntries, HistoryEntryView, HistoryRequest, QUERY_DENIED, QUERY_FULL,
    QUERY_INVALID, QUERY_NO_SINK, QUERY_NOT_ADMITTED, QUERY_STALE, SLOT_LIVE, SLOT_PREVIOUS,
    SlotIdentity, Walk, reply_more, slot_identity_request,
};
use ipc::log_record::Record;
use ipc::procmgr_labels::IDENTITY_AGENT;
/// The IPC call on one of `log`'s authorities, and the slot table that names
/// each entry's sender, shared with every program that follows the log.
pub use log_follow::{Call, Slot, Slots};
use log_follow::{Page, ask};
use logd_codec::console::{self, Entry};
use logd_codec::settings::{Fields, Time};
use shell_path::escaped;

/// The usage text `log` prints for `-h` and with a usage error.
pub const USAGE: &str =
    "usage: log [--level <level>] [--sender <name|name#n|0xbadge>] [-n <count>] [-f]
       log senders
       log sinks
       log sink <name> <key> <value>";

/// What one run of `log` does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command
{
    /// Show the history, and follow it with [`Show::follow`].
    Show(Show),
    /// List the senders logd keeps a slot of, with each one's app identity.
    Senders,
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
    /// `0x<hex>`: every slot of this boot with this badge, live or retired. A
    /// previous boot's slot is selected by name: its badge is that boot's,
    /// which this boot gives to another process.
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
            Self::Badge(badge) => slot.badge == *badge && slot.state != SLOT_PREVIOUS,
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

    /// Whether any slot of `slots` is this sender's.
    #[must_use]
    pub fn any_in(&self, slots: &Slots) -> bool
    {
        slots.iter().any(|slot| self.matches(slot))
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
            "senders" if first => return end_of(args, Command::Senders),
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
            Self::Refused(QUERY_NOT_ADMITTED) => f.write_str("logd refused the authority"),
            Self::Refused(QUERY_DENIED) => f.write_str("logd no longer serves the session"),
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

impl From<log_follow::Error> for Error
{
    fn from(e: log_follow::Error) -> Self
    {
        match e
        {
            log_follow::Error::Call(code) => Self::Call(code),
            log_follow::Error::Refused(status) => Self::Refused(status),
            log_follow::Error::Malformed => Self::Malformed,
        }
    }
}

impl Error
{
    /// Whether the error says the logd instance a call reached has ended
    /// ([`log_follow::Error::ends_instance`]).
    #[must_use]
    pub fn ends_instance(self) -> bool
    {
        match self
        {
            Self::Call(code) => log_follow::Error::Call(code).ends_instance(),
            Self::Refused(status) => log_follow::Error::Refused(status).ends_instance(),
            Self::Malformed | Self::TooLong => false,
        }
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
        badge: slot.map(|s| s.badge),
        name: slot.map_or(&[][..], |s| s.name.as_slice()),
        instance: slot.map_or(0, |s| s.instance),
        host: None,
        profile: slot.and_then(|s| s.profile.as_deref()),
        origin: slot.and_then(|s| s.owner),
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
    mut each: impl FnMut(Vec<u8>),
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
            each(line);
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
        let last = render_page(&reply, filter, slots, call, |line| {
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

/// The lines of one page of an ascending walk that pass a filter, which
/// it hands to its writer once the page is written.
struct Lines<'a>
{
    filter: &'a Filter,
    page: Vec<u8>,
    write: &'a mut dyn FnMut(&[u8]),
}

impl Page for Lines<'_>
{
    fn clear(&mut self)
    {
        self.page.clear();
    }

    fn add(&mut self, entry: &HistoryEntryView<'_>, slot: Option<&Slot>, _missing: u64)
    {
        if self.filter.passes(slot)
        {
            render(entry, slot, &mut self.page);
        }
    }

    fn write(&mut self)
    {
        if !self.page.is_empty()
        {
            (self.write)(&self.page);
        }
    }
}

/// An oldest-first walk from the `seq` `*cursor` (0: the oldest) of the
/// instance `epoch` (0: no check), handing each line that passes `filter` to
/// `write` page by page; `*cursor` is moved past each page once it is
/// written, as [`log_follow::read_up`] says.
///
/// # Errors
/// The [`Error`] of the first page or table read that fails,
/// `Refused(QUERY_STALE)` when logd is another instance than `epoch`'s.
pub fn read_up(
    cursor: &mut u64,
    epoch: u64,
    filter: &Filter,
    slots: &mut Slots,
    call: &mut Call<'_>,
    write: &mut dyn FnMut(&[u8]),
) -> Result<(), Error>
{
    let mut lines = Lines {
        filter,
        page: Vec::new(),
        write,
    };
    let request = |walk| filter.request(walk);
    log_follow::read_up(cursor, epoch, &request, slots, call, &mut lines)?;
    Ok(())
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

/// The line `log senders` writes for the slot `slot` whose app identity
/// `QUERY_SLOT_IDENTITY` answered `identity`: its label as a line shows it
/// (`[profile:name#n]`), its badge in hex, `live`, `retired`, or `previous`
/// for a slot of the previous boot that logd's persistent store holds, then
/// its identity: the app's identifier, the entry's name, the scope the
/// sender's tree gave the app's root and the root's label, last as it may
/// hold spaces; `none` for a sender not created from an app, `pending`
/// while logd asks procmgr, and `-` for one logd could not learn
/// (services/logd/docs/sinks.md § Sender identity). An agent's identity is its
/// creator's, so `agent of` precedes it: the agent's own program is unsealed
/// (docs/signing.md § Showing scope). The identifier, the entry and the label
/// are a signer's text, escaped as the shell writes them.
#[must_use]
pub fn sender_line(slot: &Slot, identity: Option<SlotIdentity<'_>>) -> String
{
    let mut label = Vec::new();
    logd_codec::prefix::write_name(
        slot.profile.as_deref(),
        &slot.name,
        slot.instance,
        &mut |b| label.push(b),
    );
    let state = match slot.state
    {
        SLOT_LIVE => "live",
        SLOT_PREVIOUS => "previous",
        _ => "retired",
    };
    let identity = match identity
    {
        Some(SlotIdentity::Recorded {
            flags,
            root,
            identifier,
            entry,
        }) => format!(
            "{}{} {} {} {}",
            if flags & IDENTITY_AGENT == 0
            {
                ""
            }
            else
            {
                "agent of "
            },
            escaped(identifier),
            escaped(entry),
            scope_name(root.scope),
            escaped(root.label)
        ),
        Some(SlotIdentity::NoApp) => "none".to_owned(),
        Some(SlotIdentity::Pending) => "pending".to_owned(),
        Some(SlotIdentity::Unknown) | None => "-".to_owned(),
    };
    format!(
        "{} {:x} {state} {identity}",
        String::from_utf8_lossy(&label),
        slot.badge
    )
}

/// The name of the trust scope `scope` (`procmgr_labels::RootScope`).
fn scope_name(scope: u64) -> &'static str
{
    use ipc::procmgr_labels::{TRUST_SCOPE_MACHINE, TRUST_SCOPE_OWNER, TRUST_SCOPE_SYSTEM};
    match scope
    {
        TRUST_SCOPE_SYSTEM => "system",
        TRUST_SCOPE_MACHINE => "machine",
        TRUST_SCOPE_OWNER => "owner",
        _ => "none",
    }
}

/// Every slot's [`sender_line`], live and retired, in ascending serial. A
/// slot logd dropped between the reads, which `QUERY_SLOT_IDENTITY` refuses
/// `QUERY_STALE`, or whose answer does not decode, shows `-`. `ended` says,
/// once every read is done, whether the logd instance they started on has
/// ended: neither request names an instance, and a serial of one names another
/// sender's slot in the next.
///
/// # Errors
/// The [`Error`] of the table's read, or of a call that fails or is refused
/// otherwise; `Refused(QUERY_STALE)` when the instance has ended.
pub fn list_senders(
    call: &mut Call<'_>,
    ended: &mut dyn FnMut() -> bool,
) -> Result<Vec<String>, Error>
{
    let slots = Slots::read(call)?;
    let mut lines = Vec::new();
    for (serial, slot) in slots.by_serial()
    {
        let line = match ask(call, &slot_identity_request(serial))
        {
            Ok(reply) => sender_line(slot, SlotIdentity::decode(&reply)),
            Err(log_follow::Error::Refused(QUERY_STALE)) => sender_line(slot, None),
            Err(e) => return Err(e.into()),
        };
        lines.push(line);
    }
    if ended()
    {
        return Err(Error::Refused(QUERY_STALE));
    }
    Ok(lines)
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
        let reply = ask(call, &list_request(index))?;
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
    ask(call, &request)?;
    Ok(())
}

/// The name of `log`'s authority over the log entries its session may read,
/// the session's read capability, a named capability its entry asks for.
pub const READ: &str = "logd.read";

/// The name of `log`'s authority over logd's sinks, a named capability its
/// entry asks for.
pub const CONTROL: &str = "logd.control";

/// The name of the authority `command` runs on, [`READ`] for a show and
/// [`CONTROL`] for the sinks, when `held` says the process holds it.
///
/// # Errors
///
/// The refusal `log` writes when it does not: no log authority when it
/// holds neither, and otherwise the one it lacks.
pub fn authority(command: &Command, held: impl Fn(&str) -> bool) -> Result<&'static str, String>
{
    let name = match command
    {
        Command::Show(_) | Command::Senders => READ,
        Command::Sinks | Command::SinkSet { .. } | Command::Help => CONTROL,
    };
    if held(name)
    {
        Ok(name)
    }
    else if !held(READ) && !held(CONTROL)
    {
        Err("no log authority".to_owned())
    }
    else
    {
        Err(format!("no {name} authority"))
    }
}

#[cfg(test)]
mod tests
{
    use ipc::log_control::SINK_NAME_MAX;
    use ipc::log_query::{ENTRY_TEXT, HistoryEntryView, ORIGIN_LIVE};
    use ipc::log_record::RecordWriter;
    use ipc::stream_labels::{LEVEL_INFO, LEVEL_WARN};
    use log_follow::fake::{Logd, kept, table};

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
            state: ipc::log_query::SLOT_LIVE,
            profile: None,
            owner: Some(logd_codec::origin::OwnerKey::SYSTEM),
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
        // A previous boot's slot is another process's, whatever its badge.
        let previous = Slot {
            state: SLOT_PREVIOUS,
            ..first
        };
        assert!(!badge.matches(&previous) && name.matches(&previous));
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

    // Defect caught: an ascending walk that writes a line its level or
    // sender name excludes, stops at an entry it excludes instead of moving
    // past it, or reports a sender as unmatched that the table holds.
    #[test]
    fn a_filtered_ascending_walk_writes_only_the_lines_that_pass()
    {
        let mut logd = Logd::new(table(), kept(60));
        let mut call = |m: &IpcMessage| Ok(logd.reply(m));
        let mut slots = Slots::read(&mut call).unwrap();
        let vfsd = Filter {
            least: Some(u8::try_from(LEVEL_WARN).unwrap()),
            sender: Some(Sender::Instance(b"vfsd".to_vec(), 1)),
        };
        assert!(Sender::Name(b"fatfs".to_vec()).any_in(&slots));
        assert!(!Sender::Name(b"gone".to_vec()).any_in(&slots));
        let mut out = Vec::new();
        let mut cursor = 0;
        read_up(&mut cursor, 77, &vfsd, &mut slots, &mut call, &mut |p| {
            out.extend_from_slice(p);
        })
        .unwrap();
        let lines: Vec<Vec<u8>> = out
            .split_inclusive(|&b| b == b'\n')
            .map(<[u8]>::to_vec)
            .collect();
        assert_eq!(seqs(&lines), vec![6, 15, 21, 30, 36, 45, 51, 60]);
        assert_eq!(cursor, 61);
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
            Err(Error::Refused(QUERY_NOT_ADMITTED))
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
    // Defect caught: a sender's label, badge or state misread, an identity's
    // fields shown out of order or under another scope's name, a state shown
    // as another, or a slot dropped between the reads failing the listing.
    #[test]
    fn each_sender_is_listed_with_its_identity()
    {
        use ipc::procmgr_labels::{RootScope, TRUST_SCOPE_MACHINE};
        let rows = vec![
            (5, SLOT_LIVE, 1, 1, 1, "vfsd"),
            (5, ipc::log_query::SLOT_EVICTED_DEATH, 2, 1, 2, "editor"),
            (6, SLOT_LIVE, 3, 1, 1, "fatfs"),
            (7, SLOT_LIVE, 4, 1, 1, "late"),
            (9, SLOT_LIVE, 5, 1, 0, ""),
        ];
        let mut logd = Logd::new(rows, Vec::new());
        logd.sessions = vec![(2, 4)];
        logd.origins = vec![(4, "operator")];
        logd.identities = vec![
            (1, SlotIdentity::NoApp),
            (
                2,
                SlotIdentity::Recorded {
                    flags: ipc::procmgr_labels::IDENTITY_RECORDED,
                    root: RootScope {
                        scope: TRUST_SCOPE_MACHINE,
                        label: b"site root",
                    },
                    identifier: b"org.example.editor",
                    entry: b"edit",
                },
            ),
            (3, SlotIdentity::Pending),
        ];
        let lines = list_senders(&mut |m: &IpcMessage| Ok(logd.reply(m)), &mut || false).unwrap();
        assert_eq!(
            lines,
            vec![
                "[vfsd] 5 live none".to_string(),
                "[operator:editor#2] 5 retired org.example.editor edit machine site root"
                    .to_string(),
                "[fatfs] 6 live pending".to_string(),
                "[late] 7 live -".to_string(),
                "[?] 9 live -".to_string(),
            ]
        );
        // A slot logd dropped after the table was read shows `-`.
        let slot = Slot {
            badge: 0x2a,
            name: b"gone".to_vec(),
            instance: 1,
            generation: 1,
            state: SLOT_LIVE,
            profile: None,
            owner: Some(logd_codec::origin::OwnerKey::SYSTEM),
        };
        assert_eq!(sender_line(&slot, None), "[gone] 2a live -");
        // A slot of the previous boot is no retired slot of this one.
        let previous = Slot {
            state: SLOT_PREVIOUS,
            ..slot
        };
        assert_eq!(sender_line(&previous, None), "[gone] 2a previous -");
        logd.deny = true;
        assert_eq!(
            list_senders(&mut |m: &IpcMessage| Ok(logd.reply(m)), &mut || false),
            Err(Error::Refused(QUERY_NOT_ADMITTED))
        );
    }

    // Defect caught: an unsealed agent listed as the sealed app that created
    // it, or a signer's text written with its control characters, which drive
    // the terminal of whoever lists the senders.
    #[test]
    fn an_agent_is_listed_as_its_creators_and_a_signers_text_escaped()
    {
        use ipc::procmgr_labels::{IDENTITY_RECORDED, RootScope, TRUST_SCOPE_OWNER};
        let slot = slot(0x2a, "helper", 1);
        let identity = |flags| SlotIdentity::Recorded {
            flags,
            root: RootScope {
                scope: TRUST_SCOPE_OWNER,
                label: b"my\x1b[2J \"root\"",
            },
            identifier: b"org.example\n.editor",
            entry: b"ed\\it",
        };
        let shown = "org.example\\u{a}.editor ed\\u{5c}it owner my\\u{1b}[2J \\u{22}root\\u{22}";
        assert_eq!(
            sender_line(&slot, Some(identity(IDENTITY_RECORDED))),
            format!("[helper] 2a live {shown}")
        );
        assert_eq!(
            sender_line(&slot, Some(identity(IDENTITY_RECORDED | IDENTITY_AGENT))),
            format!("[helper] 2a live agent of {shown}")
        );
    }

    // Defect caught: a listing that a logd restart cut in two printed, its
    // later identities those of the next instance's senders of the same
    // serials.
    #[test]
    fn a_listing_a_restart_cut_is_an_error()
    {
        let mut logd = Logd::new(table(), Vec::new());
        let mut asked = 0;
        let listed = list_senders(&mut |m: &IpcMessage| Ok(logd.reply(m)), &mut || {
            asked += 1;
            true
        });
        assert_eq!(listed, Err(Error::Refused(QUERY_STALE)));
        assert_eq!(asked, 1);
    }

    // Defect caught: a show run on the control authority or a sink setting on
    // the read one, or a run that lacks its authority not refused, so a
    // grant of one authority alone would act on the other.
    #[test]
    fn each_command_runs_on_its_own_authority_by_name()
    {
        let show = parse_args(["-n", "1"].map(String::from)).unwrap();
        let set = parse_args(["sink", "serial", "level", "warn"].map(String::from)).unwrap();
        let sinks = parse_args(["sinks"].map(String::from)).unwrap();
        let senders = parse_args(["senders"].map(String::from)).unwrap();
        assert_eq!(senders, Command::Senders);
        let both = |_: &str| true;
        let query = |name: &str| name == READ;
        let control = |name: &str| name == CONTROL;
        let none = |_: &str| false;
        assert_eq!(authority(&show, both), Ok(READ));
        assert_eq!(authority(&show, query), Ok(READ));
        assert_eq!(authority(&senders, query), Ok(READ));
        assert_eq!(
            parse_args(["senders", "x"].map(String::from)),
            Err(UsageError::Unknown("x".to_owned()))
        );
        assert_eq!(authority(&sinks, control), Ok(CONTROL));
        assert_eq!(authority(&set, both), Ok(CONTROL));
        assert_eq!(
            authority(&set, query),
            Err("no logd.control authority".to_owned())
        );
        assert_eq!(
            authority(&show, control),
            Err("no logd.read authority".to_owned())
        );
        assert_eq!(authority(&show, none), Err("no log authority".to_owned()));
    }
}
