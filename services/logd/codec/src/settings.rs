// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/logd/codec/src/settings.rs

//! A device sink's settings and the parser of the recipe syntax that sets
//! them ([sinks.md](../../docs/sinks.md) § Settings).
//!
//! logd keeps one [`SinkSettings`] per device sink, in its owner thread's state, and
//! renders and paces the sink from it. At start it parses the sink's
//! `LOGD_SINK_<NAME>` entry of its recipe over the sink's defaults
//! ([`SinkKind::defaults`], [`SinkSettings::parse_over`]); an entry that does
//! not parse leaves the defaults whole. A runtime change of a sink's settings
//! parses its string the same way over the settings the sink has, so the
//! recipe and a runtime change share one syntax and one representation.

use core::fmt;

use ipc::log_query::{ORIGIN_LIVE, ORIGIN_PREVIOUS, ORIGIN_RELAYED};
use ipc::stream_labels::{LEVEL_CRITICAL, LEVEL_DEBUG, LEVEL_INFO, level_or_info};

/// The largest `backlog` a sink takes.
pub const BACKLOG_MAX: u16 = 256;

/// The framebuffer's default `backlog`: the entries a screen shows when it
/// attaches, and the most its emergency walk writes before an emergency
/// entry.
pub const FRAMEBUFFER_BACKLOG: u16 = 64;

/// The largest rfc5424 `facility` (RFC 5424 §6.2.1: 0 to 23).
pub const FACILITY_MAX: u8 = 23;

/// The default rfc5424 `facility`: 3, system daemons.
pub const FACILITY_DAEMON: u8 = 3;

/// The most fields a console field list names: each of the seven at most
/// once.
pub const FIELDS_MAX: usize = 7;

/// The longest host name `LOGD_HOSTNAME` sets, in bytes (RFC 5424 §6.2.4).
pub const HOSTNAME_MAX: usize = 255;

/// The recipe's `env` key of the host name the console `host` field and the
/// rfc5424 HOSTNAME show.
pub const HOSTNAME_ENV: &str = "LOGD_HOSTNAME";

/// One of logd's device sinks, for the settings it takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SinkKind
{
    /// The serial console.
    Serial,
    /// The framebuffer.
    Framebuffer,
    /// The persistent store, a ring of records in RAM that survives a warm
    /// reset ([sinks.md](../../docs/sinks.md) § Persistent store). It takes
    /// only `level` and `relayed`.
    Pstore,
}

impl SinkKind
{
    /// The recipe's `env` key of the sink's settings.
    #[must_use]
    pub const fn env_key(self) -> &'static str
    {
        match self
        {
            Self::Serial => "LOGD_SINK_SERIAL",
            Self::Framebuffer => "LOGD_SINK_FRAMEBUFFER",
            Self::Pstore => "LOGD_SINK_PSTORE",
        }
    }

    /// The sink's settings when its recipe sets none: serial at info,
    /// `console`, `hold`, no backlog, `relayed` entries passed, `previous`
    /// entries shown, no colour; the framebuffer at critical, `console`,
    /// `skip`, a backlog of [`FRAMEBUFFER_BACKLOG`], `relayed` entries
    /// shown, `previous` entries passed, the level tag coloured; the
    /// persistent store at debug, `skip`, `relayed` entries shown, and
    /// `previous` entries passed, which it never writes.
    #[must_use]
    pub const fn defaults(self) -> SinkSettings
    {
        match self
        {
            Self::Serial => SinkSettings {
                level: Some(LEVEL_INFO),
                format: Format::Console,
                fields: Fields::DEFAULT,
                time: Time::Uptime,
                pace: Pace::Hold,
                backlog: 0,
                relayed: Relayed::Pass,
                previous: Previous::Show,
                colour: Colour::Off,
                facility: FACILITY_DAEMON,
                keys: Key::ALL_BITS,
            },
            Self::Framebuffer => SinkSettings {
                level: Some(LEVEL_CRITICAL),
                format: Format::Console,
                fields: Fields::DEFAULT,
                time: Time::Uptime,
                pace: Pace::Skip,
                backlog: FRAMEBUFFER_BACKLOG,
                relayed: Relayed::Show,
                previous: Previous::Pass,
                colour: Colour::On,
                facility: FACILITY_DAEMON,
                keys: Key::ALL_BITS,
            },
            Self::Pstore => SinkSettings {
                level: Some(LEVEL_DEBUG),
                format: Format::Console,
                fields: Fields::DEFAULT,
                time: Time::Uptime,
                pace: Pace::Skip,
                backlog: 0,
                relayed: Relayed::Show,
                previous: Previous::Pass,
                colour: Colour::Off,
                facility: FACILITY_DAEMON,
                keys: Key::Level.bit() | Key::Relayed.bit(),
            },
        }
    }

    /// Whether the sink's driver can colour the level tag: the framebuffer's.
    const fn takes_colour(self) -> bool
    {
        matches!(self, Self::Framebuffer)
    }
}

/// What the console format's `time` field shows
/// ([sinks.md](../../docs/sinks.md) § The console format).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Time
{
    /// The uptime, `[sec.usfrac]`.
    Uptime,
    /// The wall time, an RFC 3339 UTC time with microseconds, once the
    /// wall offset of its time is known; the uptime before it.
    Wall,
}

/// A sink's output format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format
{
    /// The console format, with its field list ([`Fields`]).
    Console,
    /// One RFC 5424 message per entry.
    Rfc5424,
}

/// How a sink's progress holds senders back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pace
{
    /// While it is served and not stalled, its progress holds senders back,
    /// as do a flush and the kernel reader's acknowledgement, and the entries
    /// it shows and has not written are kept from eviction while another is
    /// left to evict.
    Hold,
    /// It holds nobody, and loses the entries the history evicts before it
    /// reaches them.
    Skip,
}

/// Where a retained entry came from ([sinks.md](../../docs/sinks.md) § The
/// record).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin
{
    /// Retained by this logd instance.
    Live,
    /// Installed from init-logd's handover: init-logd wrote it to the console
    /// itself.
    Relayed,
    /// Installed from the previous boot's persistent store: no console of
    /// this boot has shown it, and its time is that boot's.
    Previous,
}

impl Origin
{
    /// The origin code a `QUERY_HISTORY` entry carries.
    #[must_use]
    pub const fn wire(self) -> u8
    {
        match self
        {
            Self::Live => ORIGIN_LIVE,
            Self::Relayed => ORIGIN_RELAYED,
            Self::Previous => ORIGIN_PREVIOUS,
        }
    }

    /// The origin a `QUERY_HISTORY` entry's code names; `None` for a code
    /// no origin has.
    #[must_use]
    pub const fn of_wire(code: u8) -> Option<Self>
    {
        match code
        {
            ORIGIN_LIVE => Some(Self::Live),
            ORIGIN_RELAYED => Some(Self::Relayed),
            ORIGIN_PREVIOUS => Some(Self::Previous),
            _ => None,
        }
    }
}

/// What a sink does with a `relayed` entry, one init-logd wrote to the
/// console before the handover.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relayed
{
    /// Shows it.
    Show,
    /// Passes it, as one it does not show.
    Pass,
}

/// What a sink does with a `previous` entry, one of the previous boot's,
/// installed from the persistent store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Previous
{
    /// Shows it.
    Show,
    /// Passes it, as one it does not show.
    Pass,
}

/// Whether a sink colours the level tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Colour
{
    /// The tag is drawn in its level's colour.
    On,
    /// No colour.
    Off,
}

/// One field of the console format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field
{
    /// The stamp: `[sec.usfrac]`, the seconds since boot.
    Time,
    /// The host name, `-` when none is set.
    Host,
    /// The level tag, padded to six columns when a field follows it.
    Level,
    /// `[name]`, `[?]` for a sender with no name, after its session's
    /// profile name and a `:` for a sender of a session's origin
    /// (`[profile:name]`).
    Name,
    /// The sender's badge in lower-case hex.
    Procid,
    /// The owner the entry was retained under: `sys` for the system's
    /// origin, `int:` or `srv:` and the owner in 32 lower-case hex digits
    /// for a session's, `-` for an entry of no origin
    /// (`crate::origin::OwnerKey::write_field`).
    Origin,
    /// The line's text, or a record's rendering.
    Msg,
}

impl Field
{
    /// Every field, in the order of the seven keys.
    const ALL: [Self; FIELDS_MAX] = [
        Self::Time,
        Self::Host,
        Self::Level,
        Self::Name,
        Self::Procid,
        Self::Origin,
        Self::Msg,
    ];

    /// The field's key in a field list.
    #[must_use]
    pub const fn key(self) -> &'static str
    {
        match self
        {
            Self::Time => "time",
            Self::Host => "host",
            Self::Level => "level",
            Self::Name => "name",
            Self::Procid => "procid",
            Self::Origin => "origin",
            Self::Msg => "msg",
        }
    }

    /// The field a key names.
    fn of_key(key: &str) -> Option<Self>
    {
        Self::ALL.into_iter().find(|field| field.key() == key)
    }
}

/// The console format's fields, in the order a line shows them: each at
/// most once, `msg` always among them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fields
{
    /// The fields, the first [`Self::len`] in use; the rest are `Msg`, so
    /// two lists of the same fields compare equal.
    list: [Field; FIELDS_MAX],
    /// The number of fields in use.
    len: usize,
}

impl Fields
{
    /// `time:level:name:msg`: `[sec.usfrac] LEVEL  [name] msg`.
    pub const DEFAULT: Self = Self {
        list: [
            Field::Time,
            Field::Level,
            Field::Name,
            Field::Msg,
            Field::Msg,
            Field::Msg,
            Field::Msg,
        ],
        len: 4,
    };

    /// The fields in order.
    #[must_use]
    pub fn as_slice(&self) -> &[Field]
    {
        self.list.get(..self.len).unwrap_or_default()
    }

    /// The list a `fields` value names: `:`-separated keys, each at most
    /// once, `msg` among them; `None` for any other value.
    fn parse(value: &str) -> Option<Self>
    {
        let mut fields = Self {
            list: [Field::Msg; FIELDS_MAX],
            len: 0,
        };
        for key in value.split(':')
        {
            let field = Field::of_key(key)?;
            if fields.as_slice().contains(&field)
            {
                return None;
            }
            *fields.list.get_mut(fields.len)? = field;
            fields.len = fields.len.saturating_add(1);
        }
        fields.as_slice().contains(&Field::Msg).then_some(fields)
    }
}

/// One device sink's settings ([sinks.md](../../docs/sinks.md) § Settings).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SinkSettings
{
    /// The least severe level the sink shows, an
    /// `ipc::stream_labels::LEVEL_*` code; `None` (`off`) while it shows
    /// none.
    pub level: Option<u64>,
    /// The output format.
    pub format: Format,
    /// The console format's fields.
    pub fields: Fields,
    /// What the console format's `time` field shows.
    pub time: Time,
    /// How the sink's progress holds senders back.
    pub pace: Pace,
    /// For a `skip` sink, how many entries before the newest its cursor
    /// starts at when it attaches further behind; for every sink, the most
    /// entries the emergency walk writes before an emergency entry.
    pub backlog: u16,
    /// What the sink does with `relayed` entries.
    pub relayed: Relayed,
    /// What the sink does with `previous` entries.
    pub previous: Previous,
    /// Whether the level tag is coloured.
    pub colour: Colour,
    /// The rfc5424 format's facility for every entry but the kernel's.
    pub facility: u8,
    /// The keys the sink takes, by their [`Key::bit`]: every key, or the
    /// persistent store's two. `parse_over` refuses another as unknown, and
    /// `Display` writes only these.
    keys: u16,
}

impl SinkSettings
{
    /// Whether the sink shows an entry at `level` of `origin`: at or above
    /// its level, and for a `relayed` or a `previous` entry, only when the
    /// sink shows those.
    #[must_use]
    pub fn shows(&self, level: u64, origin: Origin) -> bool
    {
        self.shows_level(level)
            && match origin
            {
                Origin::Live => true,
                Origin::Relayed => self.relayed == Relayed::Show,
                Origin::Previous => self.previous == Previous::Show,
            }
    }

    /// Whether the sink's level admits an entry at `level`; a code past the
    /// eight reads as info.
    #[must_use]
    pub fn shows_level(&self, level: u64) -> bool
    {
        self.level
            .is_some_and(|least| level_or_info(level) <= least)
    }

    /// Whether the emergency walk (`services/logd/docs/sinks.md` § Device
    /// sinks) writes an entry at `level` of `origin` that the sink has not
    /// written: one these settings would show at informational and do not
    /// show at their level. A `relayed` entry a sink passes is never one:
    /// init-logd wrote it to the sink's device itself. A `previous` entry is
    /// never one either: a previous boot's line is no context for this boot's
    /// emergency, and a sink that shows those writes them between the
    /// `previous boot:` notices.
    #[must_use]
    pub fn walks(&self, level: u64, origin: Origin) -> bool
    {
        if origin == Origin::Previous
        {
            return false;
        }
        let at_info = Self {
            level: Some(LEVEL_INFO),
            ..*self
        };
        at_info.shows(level, origin) && !self.shows(level, origin)
    }

    /// These settings with each `key=value` of `text` applied, items
    /// separated by `,`; the error names the first item that does not
    /// apply, and then nothing of `text` is applied. Each key is given at
    /// most once. `colour=yes` is refused for a sink whose driver draws no
    /// colour, and a key the sink does not take as unknown.
    ///
    /// # Errors
    ///
    /// [`SettingsError`] for an item with no `=`, an unknown or repeated key,
    /// or a value its key does not take.
    pub fn parse_over(self, kind: SinkKind, text: &str) -> Result<Self, SettingsError<'_>>
    {
        let mut out = self;
        let mut seen: u16 = 0;
        for item in text.split(',')
        {
            let Some((key, value)) = item.split_once('=')
            else
            {
                return Err(SettingsError::Malformed(item));
            };
            let setting = Key::of(key)
                .filter(|k| kind.defaults().keys & k.bit() != 0)
                .ok_or(SettingsError::UnknownKey(key))?;
            if seen & setting.bit() != 0
            {
                return Err(SettingsError::Repeated(key));
            }
            seen |= setting.bit();
            if !out.apply(kind, setting, value)
            {
                return Err(SettingsError::BadValue { key, value });
            }
        }
        Ok(out)
    }

    /// Set `key` to `value`; `false` for a value the key does not take.
    fn apply(&mut self, kind: SinkKind, key: Key, value: &str) -> bool
    {
        match key
        {
            Key::Level =>
            {
                self.level = match value
                {
                    "off" => None,
                    _ => match log::parse_level(value.as_bytes())
                    {
                        Some(level) if level <= LEVEL_DEBUG => Some(level),
                        _ => return false,
                    },
                };
            }
            Key::Format =>
            {
                self.format = match value
                {
                    "console" => Format::Console,
                    "rfc5424" => Format::Rfc5424,
                    _ => return false,
                };
            }
            Key::Fields =>
            {
                let Some(fields) = Fields::parse(value)
                else
                {
                    return false;
                };
                self.fields = fields;
            }
            Key::Time =>
            {
                self.time = match value
                {
                    "uptime" => Time::Uptime,
                    "wall" => Time::Wall,
                    _ => return false,
                };
            }
            Key::Pace =>
            {
                self.pace = match value
                {
                    "hold" => Pace::Hold,
                    "skip" => Pace::Skip,
                    _ => return false,
                };
            }
            Key::Backlog =>
            {
                let Some(backlog) = at_most(value, BACKLOG_MAX)
                else
                {
                    return false;
                };
                self.backlog = backlog;
            }
            Key::Relayed =>
            {
                self.relayed = match value
                {
                    "yes" => Relayed::Show,
                    "no" => Relayed::Pass,
                    _ => return false,
                };
            }
            Key::Previous =>
            {
                self.previous = match value
                {
                    "yes" => Previous::Show,
                    "no" => Previous::Pass,
                    _ => return false,
                };
            }
            Key::Colour =>
            {
                self.colour = match value
                {
                    "yes" if kind.takes_colour() => Colour::On,
                    "no" => Colour::Off,
                    _ => return false,
                };
            }
            Key::Facility =>
            {
                let Some(facility) = at_most(value, FACILITY_MAX)
                else
                {
                    return false;
                };
                self.facility = facility;
            }
        }
        true
    }
}

/// The decimal number `value` reads as, when it is at most `max`.
fn at_most<T: TryFrom<u64> + PartialOrd + Copy>(value: &str, max: T) -> Option<T>
{
    decimal(value)
        .and_then(|n| T::try_from(n).ok())
        .filter(|n| *n <= max)
}

/// The name of each level in the recipe syntax, by its `LEVEL_*` code: the
/// names `log::parse_level` reads.
const LEVEL_NAMES: [&str; 8] = [
    "emergency",
    "alert",
    "critical",
    "error",
    "warn",
    "notice",
    "info",
    "debug",
];

/// The longest settings string [`SinkSettings`]'s `Display` writes: every key
/// at its longest value.
pub const RENDERED_SETTINGS_MAX: usize = 160;

/// The settings in the recipe syntax, every key the sink takes given, so that
/// [`SinkSettings::parse_over`] reads them back to these settings over any
/// settings of the same sink.
impl fmt::Display for SinkSettings
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        let yes = |shown: bool| if shown { "yes" } else { "no" };
        let mut first = true;
        for key in Key::ALL
        {
            if self.keys & key.bit() == 0
            {
                continue;
            }
            if !first
            {
                f.write_str(",")?;
            }
            first = false;
            write!(f, "{}=", key.name())?;
            match key
            {
                Key::Level => f.write_str(match self.level
                {
                    None => "off",
                    Some(level) => usize::try_from(level)
                        .ok()
                        .and_then(|i| LEVEL_NAMES.get(i))
                        .copied()
                        .unwrap_or("info"),
                })?,
                Key::Format => f.write_str(match self.format
                {
                    Format::Console => "console",
                    Format::Rfc5424 => "rfc5424",
                })?,
                Key::Fields =>
                {
                    for (i, field) in self.fields.as_slice().iter().enumerate()
                    {
                        if i > 0
                        {
                            f.write_str(":")?;
                        }
                        f.write_str(field.key())?;
                    }
                }
                Key::Time => f.write_str(match self.time
                {
                    Time::Uptime => "uptime",
                    Time::Wall => "wall",
                })?,
                Key::Pace => f.write_str(match self.pace
                {
                    Pace::Hold => "hold",
                    Pace::Skip => "skip",
                })?,
                Key::Backlog => write!(f, "{}", self.backlog)?,
                Key::Relayed => f.write_str(yes(self.relayed == Relayed::Show))?,
                Key::Previous => f.write_str(yes(self.previous == Previous::Show))?,
                Key::Colour => f.write_str(yes(self.colour == Colour::On))?,
                Key::Facility => write!(f, "{}", self.facility)?,
            }
        }
        Ok(())
    }
}

/// Whether settings in the recipe syntax, as `SINK_LIST` reports a sink's
/// (`services/logd/docs/ipc-interface.md` § Sink control), hold senders
/// back: `pace=hold` with a `level` other than `off`.
#[must_use]
pub fn text_holds(text: &str) -> bool
{
    let mut hold = false;
    let mut shown = true;
    for item in text.split(',')
    {
        match item.split_once('=')
        {
            Some(("pace", value)) => hold = value == "hold",
            Some(("level", value)) => shown = value != "off",
            _ =>
            {}
        }
    }
    hold && shown
}

/// A settings key.
#[derive(Clone, Copy)]
enum Key
{
    Level,
    Format,
    Fields,
    Time,
    Pace,
    Backlog,
    Relayed,
    Previous,
    Colour,
    Facility,
}

impl Key
{
    /// Every key, in the order `Display` writes them.
    const ALL: [Self; 10] = [
        Self::Level,
        Self::Format,
        Self::Fields,
        Self::Time,
        Self::Pace,
        Self::Backlog,
        Self::Relayed,
        Self::Previous,
        Self::Colour,
        Self::Facility,
    ];

    /// The bits of every key.
    const ALL_BITS: u16 = (1 << 10) - 1;

    /// The key's name in the recipe syntax.
    const fn name(self) -> &'static str
    {
        match self
        {
            Self::Level => "level",
            Self::Format => "format",
            Self::Fields => "fields",
            Self::Time => "time",
            Self::Pace => "pace",
            Self::Backlog => "backlog",
            Self::Relayed => "relayed",
            Self::Previous => "previous",
            Self::Colour => "colour",
            Self::Facility => "facility",
        }
    }

    /// The key `key` names.
    fn of(key: &str) -> Option<Self>
    {
        Self::ALL.into_iter().find(|k| k.name() == key)
    }

    /// The key's bit in a set of keys.
    const fn bit(self) -> u16
    {
        match self
        {
            Self::Level => 1,
            Self::Format => 1 << 1,
            Self::Fields => 1 << 2,
            Self::Pace => 1 << 3,
            Self::Backlog => 1 << 4,
            Self::Relayed => 1 << 5,
            Self::Colour => 1 << 6,
            Self::Facility => 1 << 7,
            Self::Time => 1 << 8,
            Self::Previous => 1 << 9,
        }
    }
}

/// The value of a run of ASCII digits; `None` for any other text, or one
/// past `u64`.
fn decimal(value: &str) -> Option<u64>
{
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    value.parse().ok()
}

/// Why a settings string did not apply, naming the text at fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsError<'a>
{
    /// An item with no `=`, an empty one included.
    Malformed(&'a str),
    /// A key no setting has.
    UnknownKey(&'a str),
    /// A key given a second time.
    Repeated(&'a str),
    /// A value the key does not take.
    BadValue
    {
        /// The key.
        key: &'a str,
        /// The value it does not take.
        value: &'a str,
    },
}

impl fmt::Display for SettingsError<'_>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        match self
        {
            Self::Malformed(item) => write!(f, "malformed item \"{item}\""),
            Self::UnknownKey(key) => write!(f, "unknown key \"{key}\""),
            Self::Repeated(key) => write!(f, "key \"{key}\" given twice"),
            Self::BadValue { key, value } => write!(f, "bad value \"{value}\" for {key}"),
        }
    }
}

/// The host name the console `host` field and the rfc5424 HOSTNAME show:
/// 1 to [`HOSTNAME_MAX`] printable US-ASCII bytes (33 to 126), as RFC 5424
/// §6.2.4 requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostName
{
    bytes: [u8; HOSTNAME_MAX],
    len: usize,
}

impl HostName
{
    /// The host name `text` names; `None` for an empty one, a longer one,
    /// or one with a byte outside printable US-ASCII.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self>
    {
        let src = text.as_bytes();
        if src.is_empty() || !src.iter().all(|b| (33..=126).contains(b))
        {
            return None;
        }
        let mut bytes = [0u8; HOSTNAME_MAX];
        bytes.get_mut(..src.len())?.copy_from_slice(src);
        Some(Self {
            bytes,
            len: src.len(),
        })
    }

    /// The name's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8]
    {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use ipc::stream_labels::{LEVEL_EMERGENCY, LEVEL_ERROR, LEVEL_NOTICE, LEVEL_WARN};

    fn serial(text: &str) -> Result<SinkSettings, SettingsError<'_>>
    {
        SinkKind::Serial
            .defaults()
            .parse_over(SinkKind::Serial, text)
    }

    // Defect caught: a key read into another setting, or a value of one key
    // read as another value, so a recipe sets something it does not name.
    #[test]
    fn each_key_sets_its_own_setting_to_the_value_named()
    {
        let s = serial(
            "level=warn,format=rfc5424,fields=msg:name,pace=skip,backlog=256,\
             relayed=yes,colour=no,facility=23,time=wall,previous=no",
        )
        .unwrap();
        assert_eq!(s.level, Some(LEVEL_WARN));
        assert_eq!(s.format, Format::Rfc5424);
        assert_eq!(s.fields.as_slice(), [Field::Msg, Field::Name]);
        assert_eq!(s.pace, Pace::Skip);
        assert_eq!(s.backlog, 256);
        assert_eq!(s.relayed, Relayed::Show);
        assert_eq!(s.colour, Colour::Off);
        assert_eq!(s.facility, 23);
        assert_eq!(s.time, Time::Wall);
        assert_eq!(s.previous, Previous::Pass);
        assert_eq!(serial("time=uptime").unwrap().time, Time::Uptime);
    }

    // Defect caught: a key a string does not name moved off its default, or
    // the framebuffer given serial's defaults.
    #[test]
    fn an_absent_key_keeps_the_sinks_default()
    {
        let s = serial("level=debug").unwrap();
        assert_eq!(
            s,
            SinkSettings {
                level: Some(LEVEL_DEBUG),
                ..SinkKind::Serial.defaults()
            }
        );
        let fb = SinkKind::Framebuffer.defaults();
        assert_eq!(fb.level, Some(LEVEL_CRITICAL));
        assert_eq!((fb.pace, fb.backlog), (Pace::Skip, FRAMEBUFFER_BACKLOG));
        assert_eq!((fb.relayed, fb.colour), (Relayed::Show, Colour::On));
        assert_eq!(SinkKind::Serial.defaults().pace, Pace::Hold);
        assert_eq!(
            (SinkKind::Serial.defaults().time, fb.time),
            (Time::Uptime, Time::Uptime)
        );
    }

    // Defect caught: an off sink, or a level keyword, read wrong, so a quiet
    // sink shows lines or a verbose one hides them.
    #[test]
    fn a_level_shows_itself_and_the_more_severe_and_off_shows_none()
    {
        let warn = serial("level=warn").unwrap();
        assert!(warn.shows_level(LEVEL_EMERGENCY));
        assert!(warn.shows_level(LEVEL_WARN));
        assert!(!warn.shows_level(LEVEL_NOTICE));
        // A code past the eight reads as info.
        assert!(!warn.shows_level(LEVEL_DEBUG + 1));
        assert!(serial("level=info").unwrap().shows_level(LEVEL_DEBUG + 1));
        let off = serial("level=off").unwrap();
        assert_eq!(off.level, None);
        assert!(!off.shows_level(LEVEL_EMERGENCY));
        assert_eq!(
            serial("level=critical").unwrap().level,
            Some(LEVEL_CRITICAL)
        );
        assert_eq!(serial("level=error").unwrap().level, Some(LEVEL_ERROR));
    }

    // Defect caught: a relayed entry shown by a sink that passes them, or
    // hidden from one that shows them.
    #[test]
    fn a_relayed_entry_is_shown_only_by_a_sink_that_shows_them()
    {
        let serial = SinkKind::Serial.defaults();
        assert!(serial.shows(LEVEL_INFO, Origin::Live));
        assert!(!serial.shows(LEVEL_INFO, Origin::Relayed));
        let fb = SinkKind::Framebuffer.defaults();
        assert!(fb.shows(LEVEL_CRITICAL, Origin::Relayed));
        assert!(!fb.shows(LEVEL_ERROR, Origin::Relayed));
    }

    // Defect caught: the previous boot's entries hidden from serial, which
    // is where they are read after a crash, shown on the framebuffer of a
    // healthy boot, or written back to the persistent store, which would
    // carry them into every later boot.
    #[test]
    fn a_previous_entry_is_shown_only_by_a_sink_that_shows_them()
    {
        let defaults = SinkKind::Serial.defaults();
        assert!(defaults.shows(LEVEL_INFO, Origin::Previous));
        assert!(!defaults.shows(LEVEL_DEBUG, Origin::Previous));
        assert!(
            !serial("previous=no")
                .unwrap()
                .shows(LEVEL_INFO, Origin::Previous)
        );
        let fb = SinkKind::Framebuffer.defaults();
        assert!(!fb.shows(LEVEL_EMERGENCY, Origin::Previous));
        assert!(!fb.walks(LEVEL_INFO, Origin::Previous));
        let pstore = SinkKind::Pstore.defaults();
        assert!(!pstore.shows(LEVEL_EMERGENCY, Origin::Previous));
        assert!(pstore.shows(LEVEL_DEBUG, Origin::Live));
        assert!(pstore.shows(LEVEL_DEBUG, Origin::Relayed));
    }

    // Defect caught: an origin code read as another origin, so a previous
    // boot's entry renders as this boot's.
    #[test]
    fn an_origin_round_trips_its_code()
    {
        for origin in [Origin::Live, Origin::Relayed, Origin::Previous]
        {
            assert_eq!(Origin::of_wire(origin.wire()), Some(origin));
        }
        assert_eq!(Origin::of_wire(3), None);
    }

    // Defect caught: the persistent store given a key it does not act on, so
    // a recipe sets something that does nothing, or its settings listed with
    // keys `SINK_SET` then refuses.
    #[test]
    fn the_persistent_store_takes_its_level_and_relayed_alone()
    {
        let pstore = SinkKind::Pstore.defaults();
        assert_eq!(pstore.to_string(), "level=debug,relayed=yes");
        let set = pstore
            .parse_over(SinkKind::Pstore, "level=warn,relayed=no")
            .unwrap();
        assert_eq!((set.level, set.relayed), (Some(LEVEL_WARN), Relayed::Pass));
        assert_eq!(
            pstore.parse_over(SinkKind::Pstore, &set.to_string()),
            Ok(set)
        );
        for key in [
            "format", "fields", "time", "pace", "backlog", "previous", "colour", "facility",
        ]
        {
            let text = format!("{key}=no");
            assert_eq!(
                pstore.parse_over(SinkKind::Pstore, &text),
                Err(SettingsError::UnknownKey(key)),
                "{text}"
            );
        }
        assert!(!text_holds(&pstore.to_string()));
        assert_eq!(SinkKind::Pstore.env_key(), "LOGD_SINK_PSTORE");
    }

    // Defect caught: the emergency walk writing an entry the sink showed, a
    // debug entry, or a relayed one the sink passes (on serial, a line
    // init-logd already wrote to the UART), a previous boot's line written
    // as this boot's context, or missing one below the level.
    #[test]
    fn the_emergency_walk_takes_what_info_shows_and_the_level_hides()
    {
        let fb = SinkKind::Framebuffer.defaults();
        assert!(fb.walks(LEVEL_INFO, Origin::Live));
        assert!(
            fb.walks(LEVEL_ERROR, Origin::Relayed),
            "the framebuffer shows relayed"
        );
        assert!(!fb.walks(LEVEL_CRITICAL, Origin::Live), "shown already");
        assert!(!fb.walks(LEVEL_DEBUG, Origin::Live));
        let warn = serial("level=warn,backlog=8").unwrap();
        assert!(warn.walks(LEVEL_NOTICE, Origin::Live));
        assert!(
            !warn.walks(LEVEL_NOTICE, Origin::Relayed),
            "init-logd wrote it"
        );
        assert!(!warn.walks(LEVEL_WARN, Origin::Live));
        assert!(
            !warn.walks(LEVEL_INFO, Origin::Previous),
            "a previous boot's line, which serial shows"
        );
        let off = serial("level=off").unwrap();
        assert!(off.walks(LEVEL_INFO, Origin::Live));
    }

    // Defect caught: a malformed string half applied, or applied at all, or
    // its error naming the wrong text, so the self-logged line misleads.
    #[test]
    fn a_string_that_does_not_parse_names_its_fault_and_applies_nothing()
    {
        assert_eq!(serial("level"), Err(SettingsError::Malformed("level")));
        assert_eq!(serial(""), Err(SettingsError::Malformed("")));
        assert_eq!(serial("level=warn,"), Err(SettingsError::Malformed("")));
        assert_eq!(serial("loud=yes"), Err(SettingsError::UnknownKey("loud")));
        assert_eq!(
            serial("level=warn,level=info"),
            Err(SettingsError::Repeated("level"))
        );
        for (text, key, value) in [
            ("level=verbose", "level", "verbose"),
            ("format=json", "format", "json"),
            ("pace=wait", "pace", "wait"),
            ("backlog=257", "backlog", "257"),
            ("backlog=70000", "backlog", "70000"),
            ("backlog=-1", "backlog", "-1"),
            ("backlog=", "backlog", ""),
            ("relayed=maybe", "relayed", "maybe"),
            ("previous=1", "previous", "1"),
            ("facility=24", "facility", "24"),
            ("facility=+3", "facility", "+3"),
            ("time=utc", "time", "utc"),
        ]
        {
            assert_eq!(serial(text), Err(SettingsError::BadValue { key, value }));
        }
        assert_eq!(
            serial("level=info,colour=yes").unwrap_err().to_string(),
            "bad value \"yes\" for colour"
        );
    }

    // Defect caught: colour accepted for serial, whose output CI matches, or
    // refused for the framebuffer, which draws it.
    #[test]
    fn only_the_framebuffer_takes_colour()
    {
        assert_eq!(
            serial("colour=yes"),
            Err(SettingsError::BadValue {
                key: "colour",
                value: "yes"
            })
        );
        assert_eq!(serial("colour=no").unwrap().colour, Colour::Off);
        let fb = SinkKind::Framebuffer.defaults();
        let set = |text| fb.parse_over(SinkKind::Framebuffer, text).unwrap().colour;
        assert_eq!(set("colour=no"), Colour::Off);
        assert_eq!(set("colour=yes"), Colour::On);
    }

    // Defect caught: a field list that repeats a field, names an unknown one,
    // or shows no message accepted, or a valid one reordered.
    #[test]
    fn a_field_list_names_each_field_once_in_order_with_msg()
    {
        let all = serial("fields=procid:host:time:origin:level:name:msg").unwrap();
        assert_eq!(
            all.fields.as_slice(),
            [
                Field::Procid,
                Field::Host,
                Field::Time,
                Field::Origin,
                Field::Level,
                Field::Name,
                Field::Msg
            ]
        );
        assert_eq!(
            serial("fields=msg").unwrap().fields.as_slice(),
            [Field::Msg]
        );
        for bad in [
            "fields=time:time:msg",
            "fields=time:level",
            "fields=time:pid:msg",
            "fields=",
        ]
        {
            assert!(
                matches!(
                    serial(bad),
                    Err(SettingsError::BadValue { key: "fields", .. })
                ),
                "{bad}"
            );
        }
        assert_eq!(SinkKind::Serial.defaults().fields, Fields::DEFAULT);
        assert_eq!(
            Fields::DEFAULT.as_slice(),
            [Field::Time, Field::Level, Field::Name, Field::Msg]
        );
    }

    // Defect caught: a host name RFC 5424 forbids (empty, too long, a space
    // or a control byte) accepted, or a valid one cut.
    #[test]
    fn a_host_name_is_one_to_255_printable_ascii_bytes()
    {
        assert_eq!(
            HostName::parse("node-1.example").unwrap().as_bytes(),
            b"node-1.example"
        );
        let longest = "h".repeat(HOSTNAME_MAX);
        assert_eq!(
            HostName::parse(&longest).unwrap().as_bytes().len(),
            HOSTNAME_MAX
        );
        for bad in ["", "two words", "tab\t", "é"]
        {
            assert_eq!(HostName::parse(bad), None, "{bad:?}");
        }
        assert_eq!(HostName::parse(&"h".repeat(HOSTNAME_MAX + 1)), None);
    }

    // Defect caught: a sink's settings listed in a form that does not set
    // them back, so an operator who copies a listed setting changes another.
    #[test]
    fn rendered_settings_parse_back_to_themselves()
    {
        let mut cases = vec![
            SinkKind::Serial.defaults(),
            SinkKind::Framebuffer.defaults(),
        ];
        assert!(
            SinkKind::Serial
                .defaults()
                .to_string()
                .contains(",previous=yes,")
        );
        for (kind, text) in [
            (
                SinkKind::Serial,
                "level=off,format=rfc5424,facility=23,backlog=256",
            ),
            (
                SinkKind::Framebuffer,
                "level=emergency,fields=procid:msg:time:host:level:name,time=wall,relayed=no",
            ),
            (
                SinkKind::Serial,
                "level=debug,pace=skip,colour=no,fields=msg",
            ),
        ]
        {
            cases.push(kind.defaults().parse_over(kind, text).unwrap());
        }
        for (i, settings) in cases.iter().enumerate()
        {
            let kind = if settings.colour == Colour::On
            {
                SinkKind::Framebuffer
            }
            else
            {
                SinkKind::Serial
            };
            let text = settings.to_string();
            assert!(text.len() <= RENDERED_SETTINGS_MAX, "{text}");
            // Over another sink's defaults, every key is set back.
            let over = if i % 2 == 0
            {
                SinkKind::Framebuffer.defaults()
            }
            else
            {
                SinkKind::Serial.defaults()
            };
            assert_eq!(over.parse_over(kind, &text), Ok(*settings), "{text}");
        }
        let longest = SinkSettings {
            level: Some(LEVEL_EMERGENCY),
            format: Format::Rfc5424,
            fields: Fields::parse("procid:host:level:name:time:msg").unwrap(),
            backlog: BACKLOG_MAX,
            relayed: Relayed::Show,
            previous: Previous::Show,
            colour: Colour::On,
            facility: FACILITY_MAX,
            ..SinkKind::Framebuffer.defaults()
        };
        assert!(longest.to_string().len() <= RENDERED_SETTINGS_MAX);
    }

    #[test]
    fn level_names_are_the_ones_the_parser_reads()
    {
        for (code, name) in LEVEL_NAMES.iter().enumerate()
        {
            assert_eq!(log::parse_level(name.as_bytes()), Some(code as u64));
        }
    }

    // Defect caught: the rendered settings split on anything but `,`, or a
    // key matched by prefix, so a `hold` sink reads as one that holds
    // nobody and a flush answered while it stalls reads as written.
    #[test]
    fn text_holds_reads_pace_and_level_from_the_rendered_settings()
    {
        let serial = SinkKind::Serial.defaults();
        assert!(text_holds(&serial.to_string()));
        assert!(!text_holds(&SinkKind::Framebuffer.defaults().to_string()));
        let skip = SinkSettings {
            pace: Pace::Skip,
            ..serial
        };
        assert!(!text_holds(&skip.to_string()));
        let off = SinkSettings {
            level: None,
            ..serial
        };
        assert!(!text_holds(&off.to_string()));
        assert!(!text_holds("pacer=hold,level=info"));
        assert!(!text_holds(""));
    }
}
