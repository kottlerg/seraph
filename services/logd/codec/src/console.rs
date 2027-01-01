// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/logd/codec/src/console.rs

//! The console format: an entry as one line of the fields its sink's
//! settings name, in their order, one space between two fields
//! ([sinks.md](../../docs/sinks.md) § The console format).

use ipc::log_labels::PROFILE_NAME_MAX;

use crate::level::TAG_WIDTH;
use crate::origin::OwnerKey;
use crate::prefix::{NAME_FIELD_MAX, STAMP_MAX, pad_tag, write_name, write_stamp, write_tag};
use crate::rfc5424::Utf8Escape;
use crate::settings::{Field, Fields, HOSTNAME_MAX, Time};
use crate::wall::{Precision, RFC3339_US_LEN, write_rfc3339};

/// Bytes of the longest `procid` field: a `u64` badge in hex.
pub(crate) const PROCID_MAX: usize = 16;

/// Bytes of the longest `time` field: the uptime stamp, or a wall time in
/// brackets, whichever is longer.
const TIME_FIELD_MAX: usize = if STAMP_MAX > RFC3339_US_LEN + 2
{
    STAMP_MAX
}
else
{
    RFC3339_US_LEN + 2
};

/// Bytes of the longest `name` field: the `[label]` of the longest name
/// with its instance number, after the longest profile name and its `:`.
pub const LABEL_FIELD_MAX: usize = NAME_FIELD_MAX + PROFILE_NAME_MAX + 1;

/// Bytes of the longest `origin` field: a session's class tag, `int:` or
/// `srv:`, and its owner in 32 hex digits.
pub const ORIGIN_FIELD_MAX: usize = 4 + 32;

/// The bytes the console format writes around the message, at most: every
/// field but `msg` at its longest and a space after each.
pub const FRAME_MAX: usize =
    TIME_FIELD_MAX + HOSTNAME_MAX + TAG_WIDTH + LABEL_FIELD_MAX + PROCID_MAX + ORIGIN_FIELD_MAX + 6;

/// What the fields of a line show of its entry.
#[derive(Clone, Copy)]
pub struct Entry<'a>
{
    /// When the entry was retained, microseconds since boot.
    pub us: u64,
    /// The same instant as wall time, microseconds since
    /// 1970-01-01T00:00:00Z: `us` plus the wall offset of its time, `None`
    /// while that is not known ([sinks.md](../../docs/sinks.md) § Wall time).
    pub wall: Option<u64>,
    /// Its level, an `ipc::stream_labels::LEVEL_*` code.
    pub level: u64,
    /// The sender's badge; `None` for an entry whose slot an external sink
    /// could not resolve ([sinks.md](../../docs/sinks.md) § External sinks).
    pub badge: Option<u64>,
    /// The sender's name in its stored form
    /// ([`crate::instance::stored_name`]), written as it is; empty for one that
    /// registered none.
    pub name: &'a [u8],
    /// The instance number of the sender's name, which the `name` field shows
    /// with it ([`crate::instance::write_label`]); 0 for a sender with no name.
    pub instance: u32,
    /// The profile name of the sender's session, which the `name` field
    /// shows before the name, `[profile:name]`; `None` for a sender of the
    /// system's origin, a previous boot's sender, and an entry whose slot an
    /// external sink could not resolve; `Some(b"?")` for a sender of a
    /// session's origin logd no longer keeps, so a session's program never
    /// reads as a system service
    /// ([sinks.md](../../docs/sinks.md) § Session origin).
    pub profile: Option<&'a [u8]>,
    /// The owner the entry was retained under, which the `origin` field
    /// shows ([`OwnerKey::write_field`]); `None` for an entry whose origin
    /// an external sink could not resolve, which the field shows as `?`.
    pub origin: Option<OwnerKey>,
    /// The host name, `None` while none is set.
    pub host: Option<&'a [u8]>,
}

/// A writer that counts the bytes it passes on.
struct Counter<'o, F: FnMut(u8)>
{
    out: &'o mut F,
    n: usize,
}

impl<F: FnMut(u8)> Counter<'_, F>
{
    fn put(&mut self, b: u8)
    {
        (self.out)(b);
        self.n = self.n.saturating_add(1);
    }
}

/// Write `msg` through `out` as a console line writes its message: each
/// control character and each byte that is not part of valid UTF-8 written
/// `\xNN` ([`Utf8Escape::console`]). init-logd's serial writer writes each
/// line's message with it, so a line written before the handover is escaped
/// as [`write`] escapes one of logd's.
pub fn write_message(msg: &[u8], out: &mut impl FnMut(u8))
{
    let mut escape = Utf8Escape::console();
    for &b in msg
    {
        escape.push(b, out);
    }
    escape.finish(out);
}

/// Write `record`'s body through `out` as a console line writes a record's
/// message: rendered as `crate::record::render` renders it, and escaped as
/// [`write_message`] escapes a text line's. init-logd's serial writer writes
/// each `STREAM_RECORD` line's body with it.
pub fn write_record(record: &ipc::log_record::Record<'_>, out: &mut impl FnMut(u8))
{
    let mut escape = Utf8Escape::console();
    crate::record::render(record, |b| escape.push(b, out));
    escape.finish(out);
}

/// Write `entry`'s line in `fields` through `out`, its message written by
/// `msg` with each control character and each byte that is not part of
/// valid UTF-8 written `\xNN` ([`Utf8Escape::console`]), without the line's
/// end. The `time` field shows what `time` names:
/// the uptime, or for [`Time::Wall`] the entry's wall time in brackets,
/// `[2026-11-25T09:01:11.123456Z]`, while it is known and RFC 3339 can show
/// it, the uptime otherwise. The level tag is padded to [`TAG_WIDTH`]
/// columns when another field follows it, so the fields after it line up.
/// Returns where the tag is among the bytes written, its start and end
/// offsets, `None` when the fields show no level: what a sink colours.
pub fn write(
    fields: &Fields,
    time: Time,
    entry: &Entry<'_>,
    out: &mut impl FnMut(u8),
    msg: impl FnOnce(&mut dyn FnMut(u8)),
) -> Option<(usize, usize)>
{
    let mut c = Counter { out, n: 0 };
    let mut tag = None;
    let mut msg = Some(msg);
    let list = fields.as_slice();
    for (i, field) in list.iter().enumerate()
    {
        if i > 0
        {
            c.put(b' ');
        }
        match field
        {
            Field::Time => write_time(time, entry, &mut |b| c.put(b)),
            Field::Host => match entry.host
            {
                Some(host) => host.iter().for_each(|&b| c.put(b)),
                None => c.put(b'-'),
            },
            Field::Level =>
            {
                let start = c.n;
                write_tag(entry.level, &mut |b| c.put(b));
                tag = Some((start, c.n));
                if i.saturating_add(1) < list.len()
                {
                    pad_tag(entry.level, &mut |b| c.put(b));
                }
            }
            Field::Name =>
            {
                write_name(entry.profile, entry.name, entry.instance, &mut |b| c.put(b));
            }
            Field::Procid => match entry.badge
            {
                Some(badge) => write_hex(badge, &mut |b| c.put(b)),
                None => c.put(b'?'),
            },
            Field::Origin => match entry.origin
            {
                Some(owner) => owner.write_field(&mut |bytes| bytes.iter().for_each(|&b| c.put(b))),
                None => c.put(b'?'),
            },
            Field::Msg =>
            {
                if let Some(msg) = msg.take()
                {
                    let mut escape = Utf8Escape::console();
                    msg(&mut |b| escape.push(b, &mut |e| c.put(e)));
                    escape.finish(&mut |e| c.put(e));
                }
            }
        }
    }
    tag
}

/// Write the `time` field of `entry` for the `time` setting ([`write`]).
fn write_time(time: Time, entry: &Entry<'_>, out: &mut impl FnMut(u8))
{
    match entry.wall.filter(|&w| w <= crate::wall::WALL_MAX_US)
    {
        Some(wall) if time == Time::Wall =>
        {
            out(b'[');
            write_rfc3339(wall, Precision::Micros, out);
            out(b']');
        }
        _ => write_stamp(entry.us, out),
    }
}

/// Write `value` in lower-case hex, with no leading zeros.
pub(crate) fn write_hex(value: u64, out: &mut impl FnMut(u8))
{
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digits = (64u32.saturating_sub(value.leading_zeros()))
        .div_ceil(4)
        .max(1);
    for i in (0..digits).rev()
    {
        let nibble = value.checked_shr(i.saturating_mul(4)).unwrap_or(0) & 0xF;
        out(HEX
            .get(usize::try_from(nibble).unwrap_or(0))
            .copied()
            .unwrap_or(b'0'));
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::settings::SinkKind;
    use ipc::stream_labels::{LEVEL_CRITICAL, LEVEL_INFO, LEVEL_NOTICE};

    fn fields(list: &str) -> Fields
    {
        let text = format!("fields={list}");
        SinkKind::Serial
            .defaults()
            .parse_over(SinkKind::Serial, &text)
            .unwrap()
            .fields
    }

    fn line(fields: &Fields, entry: &Entry<'_>, text: &str) -> (String, Option<(usize, usize)>)
    {
        let mut bytes = Vec::new();
        let tag = write(fields, Time::Uptime, entry, &mut |b| bytes.push(b), |out| {
            text.bytes().for_each(out);
        });
        (String::from_utf8(bytes).unwrap(), tag)
    }

    const ENTRY: Entry<'static> = Entry {
        us: 6_308_457,
        wall: None,
        level: LEVEL_NOTICE,
        badge: Some(0x2a),
        name: b"svcmgr",
        instance: 1,
        host: None,
        profile: None,
        origin: Some(OwnerKey::SYSTEM),
    };

    // Defect caught: the default line differing from the prefix init-logd
    // writes, so the console changes character at the handover, or the tag's
    // span off the tag, so the framebuffer colours the wrong bytes.
    #[test]
    fn the_default_fields_write_the_shared_prefix_and_locate_the_tag()
    {
        let defaults = SinkKind::Serial.defaults();
        let (text, tag) = line(&defaults.fields, &ENTRY, "restarted");
        let mut prefix = Vec::new();
        crate::prefix::write(ENTRY.us, ENTRY.level, ENTRY.name, ENTRY.instance, |b| {
            prefix.push(b);
        });
        assert_eq!(
            text,
            format!("{}restarted", String::from_utf8(prefix).unwrap())
        );
        assert_eq!(text, "[    6.308457] NOTICE [svcmgr] restarted");
        assert_eq!(tag, Some((15, 21)));
        assert_eq!(text.get(15..21), Some("NOTICE"));
        let info = Entry {
            level: LEVEL_INFO,
            ..ENTRY
        };
        let (text, tag) = line(&defaults.fields, &info, "up");
        assert_eq!(text, "[    6.308457] INFO   [svcmgr] up");
        assert_eq!(tag, Some((15, 19)));
    }

    // Defect caught: a field list written out of its order, a field written
    // twice or left out, the tag padded at the end of a line, or an
    // unresolved sender's procid written as another sender's badge.
    #[test]
    fn a_field_list_writes_its_fields_in_order_and_pads_the_tag_only_before_another()
    {
        let (text, tag) = line(&fields("msg:level"), &ENTRY, "m");
        assert_eq!(text, "m NOTICE");
        assert_eq!(tag, Some((2, 8)));
        let crit = Entry {
            level: LEVEL_CRITICAL,
            ..ENTRY
        };
        assert_eq!(line(&fields("msg:level"), &crit, "m").0, "m CRIT");
        assert_eq!(line(&fields("level:msg"), &crit, "m").0, "CRIT   m");
        assert_eq!(line(&fields("msg"), &ENTRY, "m"), ("m".into(), None));
        let second = Entry {
            instance: 2,
            ..ENTRY
        };
        assert_eq!(
            line(&fields("procid:host:name:msg"), &second, "m").0,
            "2a - [svcmgr#2] m"
        );
        let named = Entry {
            host: Some(b"node-1"),
            badge: Some(0),
            name: b"",
            ..ENTRY
        };
        assert_eq!(
            line(&fields("host:procid:name:msg"), &named, "m").0,
            "node-1 0 [?] m"
        );
        let unresolved = Entry {
            badge: None,
            name: b"",
            instance: 0,
            ..ENTRY
        };
        assert_eq!(
            line(&fields("procid:name:msg"), &unresolved, "m").0,
            "? [?] m"
        );
    }

    fn wall_line(time: Time, entry: &Entry<'_>) -> String
    {
        let mut bytes = Vec::new();
        let defaults = SinkKind::Serial.defaults();
        write(
            &defaults.fields,
            time,
            entry,
            &mut |b| bytes.push(b),
            |out| {
                b"m".iter().copied().for_each(out);
            },
        );
        String::from_utf8(bytes).unwrap()
    }

    // Defect caught: `time=wall` showing the uptime once the wall time is
    // known, or nothing (or a garbled time) while it is not, or `time=uptime`
    // showing the wall time.
    #[test]
    fn the_time_field_shows_the_wall_time_only_for_time_wall_once_known()
    {
        // 2025-11-25T09:01:11.000042Z.
        let wall = Entry {
            wall: Some(1_764_061_271_000_042),
            ..ENTRY
        };
        assert_eq!(
            wall_line(Time::Wall, &wall),
            "[2025-11-25T09:01:11.000042Z] NOTICE [svcmgr] m"
        );
        assert_eq!(
            wall_line(Time::Uptime, &wall),
            "[    6.308457] NOTICE [svcmgr] m"
        );
        assert_eq!(
            wall_line(Time::Wall, &ENTRY),
            "[    6.308457] NOTICE [svcmgr] m"
        );
        let past = Entry {
            wall: Some(crate::wall::WALL_MAX_US + 1),
            ..ENTRY
        };
        assert_eq!(
            wall_line(Time::Wall, &past),
            "[    6.308457] NOTICE [svcmgr] m"
        );
    }

    // Defect caught: a badge written with leading zeros, upper case, or cut,
    // so a procid does not match the badge a query reports.
    #[test]
    fn a_procid_is_the_badge_in_lower_case_hex()
    {
        let hex = |v| {
            let mut out = Vec::new();
            write_hex(v, &mut |b| out.push(b));
            String::from_utf8(out).unwrap()
        };
        assert_eq!(hex(0), "0");
        assert_eq!(hex(0xF), "f");
        assert_eq!(hex(0x10), "10");
        assert_eq!(hex(u64::MAX), "ffffffffffffffff");
        assert_eq!(hex(u64::MAX).len(), PROCID_MAX);
    }

    fn escaped(fields: &Fields, entry: &Entry<'_>, text: &[u8]) -> String
    {
        let mut bytes = Vec::new();
        write(fields, Time::Uptime, entry, &mut |b| bytes.push(b), |out| {
            text.iter().copied().for_each(out);
        });
        String::from_utf8(bytes).unwrap()
    }

    // Defect caught: a message's control character reaching the terminal as
    // it is, so a sender moves the cursor, ends its line early or starts an
    // escape sequence (C0, ESC, DEL, and C1 whether written as a character or
    // as a lone byte), or a valid character whose bytes hold 0x80 to 0x9F
    // (`€` is E2 82 AC) escaped as though it were a C1 control.
    #[test]
    fn a_messages_control_characters_are_escaped_and_other_characters_kept()
    {
        let msg = fields("msg");
        let line = |text: &[u8]| escaped(&msg, &ENTRY, text);
        assert_eq!(
            line(b"a\x00b\x07c\x08d\te\rf\ng"),
            r"a\x00b\x07c\x08d\x09e\x0df\x0ag"
        );
        assert_eq!(line(b"\x1b[2J\x1b]0;t\x07"), r"\x1b[2J\x1b]0;t\x07");
        assert_eq!(line(b"x\x7fy"), r"x\x7fy");
        // U+009B, the C1 control sequence introducer, and U+0085, NEL.
        assert_eq!(line(b"\xc2\x9b2J \xc2\x85"), r"\xc2\x9b2J \xc2\x85");
        assert_eq!(line(b"\x9b2J \x80\xff"), r"\x9b2J \x80\xff");
        // A lead byte cut short, and one left open at the message's end.
        assert_eq!(line(b"\xe2\x82x\xe2"), r"\xe2\x82x\xe2");
        assert_eq!(line("€ é \u{a0} ok".as_bytes()), "€ é \u{a0} ok");
        // The fields around the message are written as they are.
        assert_eq!(
            escaped(&fields("level:msg"), &ENTRY, b"\x1b"),
            r"NOTICE \x1b"
        );
    }

    // Defect caught: init-logd's serial writer wrote a message's bytes as
    // they are, so a line sent before the handover reached the terminal with
    // its control characters, where logd's own lines escape them.
    #[test]
    fn a_message_alone_is_escaped_as_a_console_line_escapes_it()
    {
        let msg = fields("msg");
        for text in [
            &b"a\x00b\x07c\td\re\nf"[..],
            b"\x1b[2J\x1b]0;t\x07",
            b"x\x7fy \xc2\x9b2J \x9b \xe2\x82x\xe2",
            "\u{20ac} \u{e9} ok".as_bytes(),
        ]
        {
            let mut alone = Vec::new();
            write_message(text, &mut |b| alone.push(b));
            assert_eq!(
                String::from_utf8(alone).unwrap(),
                escaped(&msg, &ENTRY, text)
            );
        }
    }

    // Defect caught: init-logd's serial writer rendered a record's body with
    // its message's control characters as they are, where logd's console line
    // escapes them.
    #[test]
    fn a_record_alone_is_escaped_as_a_console_line_escapes_it()
    {
        use ipc::log_record::RecordWriter;

        let mut w = RecordWriter::new(format_args!("a\x1b[2J\x7fb\nc\u{9b}"));
        w.field_bytes(b"k", b"v\x1b");
        let record = ipc::log_record::Record::decode(w.as_bytes()).expect("a record");
        let mut alone = Vec::new();
        write_record(&record, &mut |b| alone.push(b));
        let alone = String::from_utf8(alone).unwrap();
        assert!(alone.starts_with(r"a\x1b[2J\x7fb\nc\xc2\x9b"), "{alone}");
        assert!(!alone.bytes().any(|b| b < 0x20 || b == 0x7f), "{alone}");
        let mut raw = Vec::new();
        crate::record::render(&record, |b| raw.push(b));
        assert_eq!(alone, escaped(&fields("msg"), &ENTRY, &raw));
    }

    // Defect caught: a session sender's line without its profile, so a
    // session's program renders as the system service whose name it took, or
    // the longest label written past the frame the sinks size their lines by.
    #[test]
    fn a_session_senders_label_carries_its_profile_within_the_frame()
    {
        let session = Entry {
            profile: Some(b"svc-test.1"),
            name: b"shell",
            ..ENTRY
        };
        assert_eq!(
            line(&fields("name:msg"), &session, "m").0,
            "[svc-test.1:shell] m"
        );
        let nameless = Entry {
            name: b"",
            instance: 0,
            ..session
        };
        assert_eq!(
            line(&fields("name:msg"), &nameless, "m").0,
            "[svc-test.1:?] m"
        );
        let profile = [b'p'; PROFILE_NAME_MAX];
        let name = [b'n'; crate::MAX_NAME_LEN];
        let host = [b'h'; HOSTNAME_MAX];
        let longest = Entry {
            us: u64::MAX,
            wall: Some(crate::wall::WALL_MAX_US),
            badge: Some(u64::MAX),
            name: &name,
            instance: u32::MAX,
            host: Some(&host),
            profile: Some(&profile),
            origin: Some(OwnerKey {
                class: crate::origin::OriginClass::Interactive,
                owner: [0xFF; 16],
            }),
            ..ENTRY
        };
        let all = fields("time:host:level:name:procid:origin:msg");
        assert!(escaped(&all, &longest, b"").len() <= FRAME_MAX);
        let mut bytes = Vec::new();
        write(&all, Time::Wall, &longest, &mut |b| bytes.push(b), |_| {});
        assert!(bytes.len() <= FRAME_MAX);
    }
}
