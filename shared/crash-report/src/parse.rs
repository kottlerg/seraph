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

use crate::{Arch, BEGIN_TAG, END_TAG, FIELD_TAG, MAX_FRAMES, field_keys};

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
    /// The keys whose lines a reader saw torn ([`Block::take_torn`]).
    torn: Vec<String>,
    /// What two copies of the block disagree on, the first found: a field's
    /// key, or `version` or `lines` of the markers.
    differs: Option<String>,
}

/// Why [`Block::check`] refuses a block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Defect
{
    /// No end marker, or an end marker whose count is not the number of field
    /// lines read, those a reader took as torn included.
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
            .checked_sub(self.torn.len())
    }

    /// Take the field line of `key`, which the block has not read, as torn:
    /// it was written, and its value cannot be read. It counts as a line of the
    /// block and [`Block::check`] requires no value of it; [`Block::get`]
    /// returns none. The caller has seen the line.
    pub fn take_torn(&mut self, key: &str)
    {
        if self.is_absent(key)
        {
            self.torn.push(key.to_string());
        }
    }

    /// Read the field or end marker `line` carries if it is this block's and the
    /// block has not read one of its key, or an end marker. For a line whose
    /// value may be damaged, which so stands against no other line's.
    pub fn read_absent(&mut self, line: &str)
    {
        match record_of(line)
        {
            Some(Record::Field { id, key, value }) if id == self.id && self.is_absent(key) =>
            {
                self.fields.push((key.to_string(), value.to_string()));
            }
            Some(Record::End { id, count }) if id == self.id =>
            {
                self.end.get_or_insert(count);
            }
            _ => (),
        }
    }

    /// Every key of the format, the registers those of the block's `arch`, or of
    /// every architecture when it names none the reader knows.
    #[must_use]
    pub fn keys(&self) -> Vec<String>
    {
        field_keys(self.get("arch").and_then(Arch::from_name))
    }

    /// Those of [`Block::keys`] that the block has neither read nor taken as
    /// torn.
    #[must_use]
    pub fn absent_keys(&self) -> Vec<String>
    {
        self.keys()
            .into_iter()
            .filter(|key| self.is_absent(key))
            .collect()
    }

    fn is_absent(&self, key: &str) -> bool
    {
        self.get(key).is_none() && !self.is_torn(key)
    }

    fn is_torn(&self, key: &str) -> bool
    {
        self.torn.iter().any(|torn| torn == key)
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
    /// format's version (block-format.md § Lines), and neither is a line taken
    /// as torn ([`Block::take_torn`]), which is read as such a value. It
    /// requires what the
    /// block-format document says: an `arch` or `thread` value no register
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
        self.require_dec("badge")?;
        let arch = Arch::from_name(self.require("arch")?);
        let thread = self.require("thread")?;
        let status = self.require("status")?;
        match self.require("kind")?
        {
            "vm" =>
            {
                self.require("access")?;
                self.require_hex("addr")?;
            }
            "exception" =>
            {
                self.require("exception")?;
                self.require_hex("aux")?;
            }
            _ => (),
        }
        self.require_hex("ip")?;
        if status == "complete"
        {
            self.require_hex("load_bias")?;
            let text = self.require("text")?;
            text.split_once('-')
                .and_then(|(a, b)| Some((parse_hex(a)?, parse_hex(b)?)))
                .or_else(|| self.is_torn("text").then_some((0, 0)))
                .ok_or_else(|| Defect::Malformed("text".to_string()))?;
            if matches!(thread, "main" | "spawned")
            {
                for name in arch.map_or(&[][..], Arch::register_names)
                {
                    self.require_hex(&alloc::format!("reg.{name}"))?;
                }
                self.require("walk")?;
                self.require_hex("frame.0")?;
            }
        }
        Ok(())
    }

    /// The value of the required field `key`; the empty text, a value the
    /// reader does not know, for a line taken as torn.
    fn require(&self, key: &str) -> Result<&str, Defect>
    {
        self.get(key)
            .or_else(|| self.is_torn(key).then_some(""))
            .ok_or_else(|| Defect::Missing(key.to_string()))
    }

    fn require_hex(&self, key: &str) -> Result<(), Defect>
    {
        let value = self.require(key)?;
        (self.is_torn(key) || parse_hex(value).is_some())
            .then_some(())
            .ok_or_else(|| Defect::Malformed(key.to_string()))
    }

    fn require_dec(&self, key: &str) -> Result<(), Defect>
    {
        let value = self.require(key)?;
        (self.is_torn(key) || value.parse::<u64>().is_ok())
            .then_some(())
            .ok_or_else(|| Defect::Malformed(key.to_string()))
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
                torn: Vec::new(),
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
