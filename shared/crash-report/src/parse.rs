// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/crash-report/src/parse.rs

//! The parser of a boot log's crash-report blocks.
//!
//! A block's lines may sit among other lines, and among the lines of other
//! blocks: each line is found by its tag wherever it starts on a log line
//! (logd prefixes it with its slot's name: `[crash-report] `, or
//! `[<profile>:crash-report] ` for a process of a session, with `#<n>` after
//! the name from its second instance on, or `[crashd] ` for a line crashd
//! sends on its own log cap), and a field line joins the block whose id it
//! carries. crashd sends a block again, from its begin marker on, when the logd
//! instance that took its lines may have died with them, so the lines of every
//! copy of a block join one block.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::{Arch, BEGIN_TAG, END_TAG, FIELD_TAG, MAX_FRAMES, is_field};

/// One block read back from a log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block
{
    /// The id its markers carry.
    pub id: u64,
    /// The format version its begin marker carries.
    pub version: u32,
    fields: Vec<(String, String)>,
    end: Option<usize>,
    /// The field lines a reader took as torn ([`Block::take_torn`]).
    torn: usize,
    /// The keys of the fields read from bytes that may be damaged
    /// ([`Block::read_absent`]).
    doubtful: Vec<String>,
    /// What two copies of the block disagree on, the first found: a field's
    /// key, or `version` or `lines` of the markers.
    differs: Option<String>,
}

/// Why [`Block::check`] refuses a block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Defect
{
    /// No end marker, or an end marker whose count is not the number of field
    /// lines read, those a reader took as torn included; of a block checked as
    /// one given up partway ([`Block::check_cut`]), an end marker.
    Incomplete,
    /// Two lines of the block give this key, or this word of a marker,
    /// different values.
    Differs(String),
    /// A field the block's kind, thread, and status require is absent.
    Missing(String),
    /// A field's value does not parse as its encoding.
    Malformed(String),
}

impl Block
{
    /// The value of the field `key`, the first when it repeats.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str>
    {
        self.fields
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// The value of the field `key` as a `0x`-prefixed hexadecimal word.
    #[must_use]
    pub fn hex(&self, key: &str) -> Option<u64>
    {
        parse_hex(self.get(key)?)
    }

    /// The field lines in the order read, as `(key, value)` pairs.
    #[must_use]
    pub fn fields(&self) -> &[(String, String)]
    {
        &self.fields
    }

    /// The stack walk's frames, `frame.0` on, up to the first absent index.
    #[must_use]
    pub fn frames(&self) -> Vec<u64>
    {
        let mut frames = Vec::new();
        for n in 0..MAX_FRAMES
        {
            match self.hex(&alloc::format!("frame.{n}"))
            {
                Some(frame) => frames.push(frame),
                None => break,
            }
        }
        frames
    }

    /// Whether the block ended with an end marker counting exactly the field
    /// lines read and those taken as torn, and no two of its lines differ.
    #[must_use]
    pub fn is_complete(&self) -> bool
    {
        self.differs.is_none() && self.unread() == Some(0)
    }

    /// The field lines the end marker counts beyond those read or taken as
    /// torn; `None` without an end marker, or with more lines read than it
    /// counts.
    #[must_use]
    pub fn unread(&self) -> Option<usize>
    {
        self.end?
            .checked_sub(self.fields.len())?
            .checked_sub(self.torn)
    }

    /// Take `lines` more field lines as torn: written, and not to be read. They
    /// count as lines of the block, and [`Block::check`] lets as many of the
    /// fields it requires be absent. The caller has seen the torn lines.
    pub const fn take_torn(&mut self, lines: usize)
    {
        self.torn = self.torn.saturating_add(lines);
    }

    /// Whether an end marker of the block was read.
    #[must_use]
    pub const fn has_end(&self) -> bool
    {
        self.end.is_some()
    }

    /// How many of the fields the block should hold it may lack: one for each
    /// line taken as torn, and one for each read from bytes that may be damaged,
    /// whose key may have been another.
    #[must_use]
    pub fn may_lack(&self) -> usize
    {
        self.torn.saturating_add(self.doubtful.len())
    }

    /// How many lines were taken as torn.
    #[must_use]
    pub const fn torn(&self) -> usize
    {
        self.torn
    }

    /// Whether the field `key` was read from bytes that may be damaged.
    #[must_use]
    pub fn is_doubtful(&self, key: &str) -> bool
    {
        self.doubtful.iter().any(|doubtful| doubtful == key)
    }

    /// Read `line`, whose bytes may be damaged, where the block lacks it: an end
    /// marker when it has none, a field when it has none of the key and lacks a
    /// line. Such a line stands against no other. Whether what the block holds
    /// is now what the line says.
    pub fn read_absent(&mut self, line: &str) -> bool
    {
        match record_of(line)
        {
            Some(Record::Field { id, key, value }) if id == self.id =>
            {
                if let Some(read) = self.get(key)
                {
                    return read == value;
                }
                let lacks = self.unread().is_some_and(|lines| lines > 0);
                if lacks
                {
                    self.fields.push((key.to_string(), value.to_string()));
                    self.doubtful.push(key.to_string());
                }
                lacks
            }
            Some(Record::End { id, count }) if id == self.id =>
            {
                *self.end.get_or_insert(count) == count
            }
            _ => false,
        }
    }

    /// Note that two lines of the block differ in `what`.
    fn differ(&mut self, what: &str)
    {
        if self.differs.is_none()
        {
            self.differs = Some(what.to_string());
        }
    }

    /// Add the field line `key`=`value`. One already read, key and value
    /// alike, is read once; another value of the key is a difference.
    fn add(&mut self, key: &str, value: &str)
    {
        match self.get(key).map(|read| read == value)
        {
            None => self.fields.push((key.to_string(), value.to_string())),
            Some(true) => (),
            Some(false) => self.differ(key),
        }
    }

    /// Check that the block is complete and holds every field its kind,
    /// thread, and status require (services/crashd/docs/block-format.md),
    /// each in its encoding. `code` is never required, since the bytes at a
    /// fetch fault's pointer are often unmapped. Keys it does not know are
    /// not checked.
    ///
    /// A value this reader does not know of a field that names one of a set
    /// is not a defect, since a value a later writer adds does not bump the
    /// format's version (block-format.md § Lines), and neither is a field absent for a
    /// line taken as torn ([`Block::take_torn`]) or read under a damaged key
    /// ([`Block::read_absent`]), which is read as such a value. It requires what
    /// the block-format document says: an `arch` or `thread` value no register
    /// lines, a `status` value only the fault message's fields, as for
    /// `unattached`, and a `kind` value neither kind's fields; an `access`,
    /// `exception`, or `walk` value is only required to be present.
    ///
    /// # Errors
    /// The first [`Defect`] found.
    pub fn check(&self) -> Result<(), Defect>
    {
        if let Some(what) = &self.differs
        {
            return Err(Defect::Differs(what.clone()));
        }
        if !self.is_complete()
        {
            return Err(Defect::Incomplete);
        }
        self.check_fields(Sent::Whole)
    }

    /// Check a block its writer gave up partway, which so holds the first of its
    /// lines (services/crashd/docs/block-format.md § Delivery): no end marker of
    /// it was read, each value it holds has the form of its key ([`is_field`]),
    /// and of the fields [`Block::check`] requires and the frames none is absent
    /// before the last field it holds. As many may be absent there as lines were
    /// taken as torn ([`Block::take_torn`]). A field `check` does not require,
    /// absent there, is not missed, and a key this reader does not know is not
    /// checked.
    ///
    /// # Errors
    /// The first [`Defect`] found, [`Defect::Incomplete`] for an end marker.
    pub fn check_cut(&self) -> Result<(), Defect>
    {
        if let Some(what) = &self.differs
        {
            return Err(Defect::Differs(what.clone()));
        }
        if self.has_end()
        {
            return Err(Defect::Incomplete);
        }
        let known = || self.fields.iter().filter(|(key, _)| place(key).is_some());
        if let Some((key, _)) = known().find(|(key, value)| !is_field(key, value))
        {
            return Err(Defect::Malformed(key.clone()));
        }
        let last = known().filter_map(|(key, _)| place(key)).max();
        last.map_or(Ok(()), |last| self.check_fields(Sent::Until(last)))
    }

    /// Go through the fields the block's kind, thread and status require, in the
    /// order its writer sends them; those of a block given up partway with the
    /// frames past the first.
    fn check_fields(&self, sent: Sent) -> Result<(), Defect>
    {
        let mut fields = Required {
            block: self,
            may_lack: self.may_lack(),
            sent,
        };
        fields.require_dec("badge")?;
        let arch = Arch::from_name(fields.require("arch")?);
        let thread = fields.require("thread")?;
        let status = fields.require("status")?;
        match fields.require("kind")?
        {
            "vm" =>
            {
                fields.require("access")?;
                fields.require_hex("addr")?;
            }
            "exception" =>
            {
                fields.require("exception")?;
                fields.require_hex("aux")?;
            }
            _ => (),
        }
        fields.require_hex("ip")?;
        if status == "complete"
        {
            fields.require_hex("load_bias")?;
            fields.require_form("text", |text| {
                text.split_once('-')
                    .is_some_and(|(a, b)| parse_hex(a).is_some() && parse_hex(b).is_some())
            })?;
            if matches!(thread, "main" | "spawned")
            {
                for name in arch.map_or(&[][..], Arch::register_names)
                {
                    fields.require_hex(&alloc::format!("reg.{name}"))?;
                }
                fields.require("walk")?;
                let frames = match sent
                {
                    Sent::Whole => 1,
                    Sent::Until(_) => MAX_FRAMES,
                };
                for n in 0..frames
                {
                    fields.require_hex(&alloc::format!("frame.{n}"))?;
                }
            }
        }
        Ok(())
    }
}

/// A field's place in the order a writer sends a block's: its group, and its
/// place in that.
type Place = (usize, usize);

/// The place of the field `key`, `None` for a key this reader does not know
/// (services/crashd/docs/block-format.md § Fields).
fn place(key: &str) -> Option<Place>
{
    const HEAD: [&str; 13] = [
        "badge",
        "arch",
        "thread",
        "status",
        "kind",
        "access",
        "addr",
        "pager_reason",
        "exception",
        "aux",
        "ip",
        "load_bias",
        "text",
    ];
    if let Some(name) = key.strip_prefix("reg.")
    {
        // No name is both architectures'.
        let at = [Arch::X86_64, Arch::Riscv64]
            .iter()
            .find_map(|arch| arch.register_names().iter().position(|own| *own == name))?;
        return Some((1, at));
    }
    if let Some(index) = key.strip_prefix("frame.")
    {
        let at = (0..MAX_FRAMES).find(|n| n.to_string() == index)?;
        return Some((4, at));
    }
    match key
    {
        "code" => Some((2, 0)),
        "walk" => Some((3, 0)),
        _ => Some((0, HEAD.iter().position(|own| *own == key)?)),
    }
}

/// How far the writer sent a block's lines.
#[derive(Clone, Copy)]
enum Sent
{
    /// To the end marker.
    Whole,
    /// Until it gave the block up, the last field at this place: a field after it
    /// may be absent.
    Until(Place),
}

/// The fields [`Block::check`] and [`Block::check_cut`] require, as they go
/// through them.
struct Required<'a>
{
    block: &'a Block,
    /// How many more of them may be absent.
    may_lack: usize,
    sent: Sent,
}

impl<'a> Required<'a>
{
    /// The value of the required field `key`; the empty text, a value the
    /// reader does not know, for one that may be absent.
    fn require(&mut self, key: &str) -> Result<&'a str, Defect>
    {
        if let Some(value) = self.block.get(key)
        {
            return Ok(value);
        }
        if let Sent::Until(last) = self.sent
            && place(key).is_some_and(|place| place > last)
        {
            return Ok("");
        }
        self.may_lack = self
            .may_lack
            .checked_sub(1)
            .ok_or_else(|| Defect::Missing(key.to_string()))?;
        Ok("")
    }

    /// Require `key`, its value, unless it may be absent, of the form `has_form`
    /// knows.
    fn require_form(&mut self, key: &str, has_form: impl Fn(&str) -> bool) -> Result<(), Defect>
    {
        self.require(key)?;
        self.block
            .get(key)
            .is_none_or(has_form)
            .then_some(())
            .ok_or_else(|| Defect::Malformed(key.to_string()))
    }

    fn require_hex(&mut self, key: &str) -> Result<(), Defect>
    {
        self.require_form(key, |value| parse_hex(value).is_some())
    }

    fn require_dec(&mut self, key: &str) -> Result<(), Defect>
    {
        self.require_form(key, |value| value.parse::<u64>().is_ok())
    }
}

/// Every block in `log`, in the order of their first begin markers. A block
/// whose end marker never comes is returned incomplete, and a field or end line
/// whose id no begin marker before it carries is ignored.
///
/// Lines of one id are one block, whichever copy of it they are of: crashd
/// writes a line again when its first write was cancelled, and may have
/// landed, and the whole block again when the logd instance that took its lines
/// may have died with them. A second begin marker so opens no second block, and
/// a field line that repeats one already read is read once. Copies that
/// disagree, in a field's value or in a word of a marker, make a block that
/// [`Block::check`] refuses ([`Defect::Differs`]), so two blocks under one id
/// never read as one.
#[must_use]
pub fn parse(log: &str) -> Vec<Block>
{
    let mut blocks: Vec<Block> = Vec::new();
    for record in log.lines().filter_map(record_of)
    {
        let (Record::Begin { id, .. } | Record::Field { id, .. } | Record::End { id, .. }) = record;
        let known = blocks.iter_mut().find(|b| b.id == id);
        match (record, known)
        {
            (Record::Begin { version, .. }, None) => blocks.push(Block {
                id,
                version,
                fields: Vec::new(),
                end: None,
                torn: 0,
                doubtful: Vec::new(),
                differs: None,
            }),
            (Record::Begin { version, .. }, Some(block)) =>
            {
                if block.version != version
                {
                    block.differ("version");
                }
            }
            (Record::Field { key, value, .. }, Some(block)) => block.add(key, value),
            (Record::End { count, .. }, Some(block)) =>
            {
                if *block.end.get_or_insert(count) != count
                {
                    block.differ("lines");
                }
            }
            (Record::Field { .. } | Record::End { .. }, None) => (),
        }
    }
    blocks
}

/// One tagged line.
enum Record<'a>
{
    Begin
    {
        id: u64, version: u32
    },
    Field
    {
        id: u64,
        key: &'a str,
        value: &'a str,
    },
    End
    {
        id: u64, count: usize
    },
}

/// The record a log line carries, found by its tag wherever it starts.
fn record_of(line: &str) -> Option<Record<'_>>
{
    // The end and begin tags both begin with the field tag, so they are tried
    // first.
    if let Some((_, rest)) = line.split_once(BEGIN_TAG)
    {
        let rest = rest.trim();
        let (id, rest) = id_word(rest)?;
        let version = rest.trim().strip_prefix("version=")?.parse().ok()?;
        return Some(Record::Begin { id, version });
    }
    if let Some((_, rest)) = line.split_once(END_TAG)
    {
        let rest = rest.trim();
        let (id, rest) = id_word(rest)?;
        let count = rest.trim().strip_prefix("lines=")?.parse().ok()?;
        return Some(Record::End { id, count });
    }
    let (_, rest) = line.split_once(FIELD_TAG)?;
    let rest = rest.strip_prefix(' ')?;
    let (id, rest) = id_word(rest)?;
    let (key, value) = rest.trim().split_once('=')?;
    if key.is_empty() || key.contains(' ')
    {
        return None;
    }
    Some(Record::Field { id, key, value })
}

/// Split a leading `id=<16 hex digits>` word off `text`.
fn id_word(text: &str) -> Option<(u64, &str)>
{
    let rest = text.strip_prefix("id=")?;
    let (word, rest) = rest.split_once(' ').unwrap_or((rest, ""));
    if word.len() != 16
    {
        return None;
    }
    Some((u64::from_str_radix(word, 16).ok()?, rest))
}

/// A `0x`-prefixed hexadecimal word.
fn parse_hex(text: &str) -> Option<u64>
{
    u64::from_str_radix(text.strip_prefix("0x")?, 16).ok()
}
