// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/tmpfs/src/node.rs

//! A node's record: its words in the tree's paged array, and the fields read
//! and written in them.
//!
//! A hold, the copy of a file's page an `FS_READ_MEMORY` hands out, takes a
//! slot of its own in no directory: its header holds the kind `HOLD` and its
//! generation, and words 5 to 7 its data page; its other words are 0.
//!
//! | Word | Live directory | Live file | Live socket or FIFO | Free slot |
//! |---|---|---|---|---|
//! | 0, the header | the kind (bits 0 to 7), the name's length (8 to 15), the generation (16 to 31), the parent's slot (32 to 47) | as a directory | as a directory | the kind `FREE`, the generation its next node takes, bit 48 set when the slot is retired |
//! | 1 | the entries it holds | the size in bytes | the object's word 0 | 0 |
//! | 2, the links | the next and the previous sibling (bits 0 to 15, 16 to 31), the first and the last child (32 to 47, 48 to 63), each a slot plus one, 0 for none | the siblings | the siblings | the next free slot plus one, in bits 0 to 15 |
//! | 3 | the listing cursor: an index (bits 0 to 31) and the slot plus one it found (32 to 47) | the map's depth (bits 0 to 7) and its page (32 to 63) | the object's word 1 | 0 |
//! | 4 | the name's hash | the name's hash | the name's hash | 0 |
//! | 5 to 7 | 0 | at depth 1, the one data page (`data::slot_words`) | the object's words 2 to 4 | 0 |
//! | 8 to 39 | the name, little-endian | the name | the name | 0 |
//! | 40 and 41 | 0 | 0 | the object's words 5 and 6 | 0 |
//!
//! A socket or FIFO holds no entries, no data and no map, so its object
//! (`crate::Object`) takes the words a directory or a file keeps those in,
//! and the two words past the name.

use crate::{Kind, NAME_MAX, OBJECT_WORDS, Object};

/// Words of one record: twelve fill a record page's 510 words, as forty
/// would.
pub(crate) const NODE_WORDS: usize = 42;

const HEADER: usize = 0;
const SIZE: usize = 1;
const LINKS: usize = 2;
const AUX: usize = 3;
const HASH: usize = 4;
/// The first of the three words of a depth-1 file's data page.
pub(crate) const DIRECT: usize = 5;
const NAME: usize = 8;
/// The word past the name's.
const NAME_END: usize = 40;

/// The words of a rendezvous node's object, in order (the table above).
const OBJECT_AT: [usize; OBJECT_WORDS] = [
    SIZE,
    AUX,
    DIRECT,
    DIRECT + 1,
    DIRECT + 2,
    NAME_END,
    NAME_END + 1,
];

// The name's words hold the longest name, and the record holds the object's
// last word.
const _: () = assert!((NAME_END - NAME) * 8 >= NAME_MAX);
const _: () = assert!(NAME_END + 2 == NODE_WORDS);

/// The kind of a free or retired slot.
const FREE: u64 = 0;
const DIR: u64 = 1;
const FILE: u64 = 2;
/// The kind of a hold: a copy of a file's page handed out, in no directory.
const HOLD: u64 = 3;
const SOCKET: u64 = 4;
const FIFO: u64 = 5;
/// The header bit of a retired slot: its generation is spent.
const RETIRED: u64 = 1 << 48;

/// A 16-bit field of `word` at bit `shift`.
const fn field16(word: u64, shift: u32) -> u16
{
    ((word >> shift) & 0xFFFF) as u16
}

/// `word` with its 16-bit field at bit `shift` set to `value`.
const fn with16(word: u64, shift: u32, value: u16) -> u64
{
    (word & !(0xFFFF << shift)) | ((value as u64) << shift)
}

/// A link field read as a slot: stored as the slot plus one, 0 for none.
fn link_of(word: u64, shift: u32) -> Option<u16>
{
    field16(word, shift).checked_sub(1)
}

/// `word` with the link field at bit `shift` set to `slot`.
fn with_link(word: u64, shift: u32, slot: Option<u16>) -> u64
{
    // A slot is below `crate::NODES_MAX` less one, so its successor fits.
    with16(word, shift, slot.map_or(0, |s| s.saturating_add(1)))
}

const NEXT: u32 = 0;
const PREV: u32 = 16;
const FIRST: u32 = 32;
const LAST: u32 = 48;

/// The kind of a live record; `None` for a free or retired slot.
pub(crate) fn kind(rec: &[u64]) -> Option<Kind>
{
    match rec.get(HEADER).map(|w| w & 0xFF)
    {
        Some(DIR) => Some(Kind::Dir),
        Some(FILE) => Some(Kind::File),
        Some(SOCKET) => Some(Kind::Socket),
        Some(FIFO) => Some(Kind::Fifo),
        _ => None,
    }
}

/// Whether the record is a live hold.
pub(crate) fn is_hold(rec: &[u64]) -> bool
{
    rec.get(HEADER).is_some_and(|w| w & 0xFF == HOLD)
}

/// Make `rec` a hold at `generation` of the data page whose slot words are
/// `words`.
pub(crate) fn make_hold(rec: &mut [u64], generation: u16, words: [u64; 3])
{
    rec.fill(0);
    if let Some(w) = rec.get_mut(HEADER)
    {
        *w = with16(HOLD, 16, generation);
    }
    set_direct(rec, words);
}

/// The generation of the record's slot.
pub(crate) fn generation(rec: &[u64]) -> u16
{
    rec.get(HEADER).map_or(0, |&w| field16(w, 16))
}

/// The slot of the record's parent directory.
#[cfg(test)]
pub(crate) fn parent(rec: &[u64]) -> u16
{
    rec.get(HEADER).map_or(0, |&w| field16(w, 32))
}

/// Whether the slot is retired: its generation is spent.
#[cfg(test)]
pub(crate) fn retired(rec: &[u64]) -> bool
{
    rec.get(HEADER).is_some_and(|w| w & RETIRED != 0)
}

/// Make `rec` a live node of `kind` named `name` under `parent`, at
/// `generation`, with no link and no data.
pub(crate) fn make(rec: &mut [u64], kind: Kind, name: &[u8], parent: u16, generation: u16)
{
    rec.fill(0);
    let kind = match kind
    {
        Kind::Dir => DIR,
        Kind::File => FILE,
        Kind::Socket => SOCKET,
        Kind::Fifo => FIFO,
    };
    let header = with16(with16(kind, 16, generation), 32, parent);
    if let Some(w) = rec.get_mut(HEADER)
    {
        *w = header;
    }
    set_name(rec, name);
}

/// Make `rec` a free slot whose next node takes `generation`, or a retired
/// one when `generation` is `None`.
pub(crate) fn free(rec: &mut [u64], generation: Option<u16>)
{
    rec.fill(0);
    if let Some(w) = rec.get_mut(HEADER)
    {
        *w = match generation
        {
            Some(g) => with16(FREE, 16, g),
            None => FREE | RETIRED,
        };
    }
}

/// The size of a file, or the entries of a directory.
pub(crate) fn size(rec: &[u64]) -> u64
{
    rec.get(SIZE).copied().unwrap_or(0)
}

pub(crate) fn set_size(rec: &mut [u64], size: u64)
{
    if let Some(w) = rec.get_mut(SIZE)
    {
        *w = size;
    }
}

fn link(rec: &[u64], shift: u32) -> Option<u16>
{
    rec.get(LINKS).and_then(|&w| link_of(w, shift))
}

fn set_link(rec: &mut [u64], shift: u32, slot: Option<u16>)
{
    if let Some(w) = rec.get_mut(LINKS)
    {
        *w = with_link(*w, shift, slot);
    }
}

/// The next sibling, or the next free slot of a free one.
pub(crate) fn next(rec: &[u64]) -> Option<u16>
{
    link(rec, NEXT)
}

pub(crate) fn set_next(rec: &mut [u64], slot: Option<u16>)
{
    set_link(rec, NEXT, slot);
}

pub(crate) fn prev(rec: &[u64]) -> Option<u16>
{
    link(rec, PREV)
}

pub(crate) fn set_prev(rec: &mut [u64], slot: Option<u16>)
{
    set_link(rec, PREV, slot);
}

pub(crate) fn first(rec: &[u64]) -> Option<u16>
{
    link(rec, FIRST)
}

pub(crate) fn set_first(rec: &mut [u64], slot: Option<u16>)
{
    set_link(rec, FIRST, slot);
}

pub(crate) fn last(rec: &[u64]) -> Option<u16>
{
    link(rec, LAST)
}

pub(crate) fn set_last(rec: &mut [u64], slot: Option<u16>)
{
    set_link(rec, LAST, slot);
}

/// A directory's listing cursor: the index of the entry last listed and its
/// slot.
pub(crate) fn cursor(rec: &[u64]) -> Option<(u32, u16)>
{
    let word = rec.get(AUX).copied()?;
    let slot = link_of(word, 32)?;
    let index = (word & 0xFFFF_FFFF) as u32;
    Some((index, slot))
}

pub(crate) fn set_cursor(rec: &mut [u64], cursor: Option<(u32, u16)>)
{
    if let Some(w) = rec.get_mut(AUX)
    {
        *w = cursor.map_or(0, |(index, slot)| {
            with_link(u64::from(index), 32, Some(slot))
        });
    }
}

/// A file's map: its depth and the page of its index or top level.
pub(crate) fn map(rec: &[u64]) -> (u8, u32)
{
    let word = rec.get(AUX).copied().unwrap_or(0);
    ((word & 0xFF) as u8, (word >> 32) as u32)
}

pub(crate) fn set_map(rec: &mut [u64], depth: u8, page: u32)
{
    if let Some(w) = rec.get_mut(AUX)
    {
        *w = u64::from(depth) | (u64::from(page) << 32);
    }
}

/// The three words of a depth-1 file's data page.
pub(crate) fn direct(rec: &[u64]) -> [u64; 3]
{
    let mut words = [0; 3];
    if let Some(src) = rec.get(DIRECT..DIRECT.saturating_add(3))
    {
        words.copy_from_slice(src);
    }
    words
}

pub(crate) fn set_direct(rec: &mut [u64], words: [u64; 3])
{
    if let Some(dst) = rec.get_mut(DIRECT..DIRECT.saturating_add(3))
    {
        dst.copy_from_slice(&words);
    }
}

/// A rendezvous node's object.
pub(crate) fn object(rec: &[u64]) -> Object
{
    let mut words = [0; OBJECT_WORDS];
    for (word, &at) in words.iter_mut().zip(OBJECT_AT.iter())
    {
        *word = rec.get(at).copied().unwrap_or(0);
    }
    Object { words }
}

pub(crate) fn set_object(rec: &mut [u64], object: Object)
{
    for (&word, &at) in object.words.iter().zip(OBJECT_AT.iter())
    {
        if let Some(w) = rec.get_mut(at)
        {
            *w = word;
        }
    }
}

/// FNV-1a over `name`: the hash a lookup compares before the name.
pub(crate) fn hash(name: &[u8]) -> u64
{
    name.iter().fold(0xcbf2_9ce4_8422_2325, |h: u64, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// The name's length.
fn name_len(rec: &[u64]) -> usize
{
    rec.get(HEADER)
        .map_or(0, |&w| usize::from(field16(w, 8) & 0xFF))
}

/// Byte `i` of the record's name.
fn name_byte(rec: &[u64], i: usize) -> u8
{
    let word = rec.get(NAME.saturating_add(i / 8)).copied().unwrap_or(0);
    word.to_le_bytes().get(i % 8).copied().unwrap_or(0)
}

/// Copy the record's name into `out`; its length.
pub(crate) fn name_into(rec: &[u64], out: &mut [u8; NAME_MAX]) -> u8
{
    let len = name_len(rec).min(NAME_MAX);
    for (i, b) in out.iter_mut().enumerate().take(len)
    {
        *b = name_byte(rec, i);
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "len is at most NAME_MAX, 255"
    )]
    let len = len as u8;
    len
}

/// Whether the record is named `name`, whose hash is `hash`.
pub(crate) fn named(rec: &[u64], name: &[u8], hash: u64) -> bool
{
    rec.get(HASH) == Some(&hash)
        && name_len(rec) == name.len()
        && name
            .iter()
            .enumerate()
            .all(|(i, &b)| name_byte(rec, i) == b)
}

/// Write `name`, at most [`NAME_MAX`] bytes, and its hash, into the record.
pub(crate) fn set_name(rec: &mut [u64], name: &[u8])
{
    let name = name.get(..name.len().min(NAME_MAX)).unwrap_or_default();
    if let Some(words) = rec.get_mut(NAME..NAME_END)
    {
        words.fill(0);
        for (word, chunk) in words.iter_mut().zip(name.chunks(8))
        {
            let mut bytes = [0u8; 8];
            if let Some(b) = bytes.get_mut(..chunk.len())
            {
                b.copy_from_slice(chunk);
            }
            *word = u64::from_le_bytes(bytes);
        }
    }
    // The name is at most NAME_MAX, 255 bytes: its length fits the byte.
    let len = u64::try_from(name.len()).unwrap_or(0) & 0xFF;
    if let Some(w) = rec.get_mut(HEADER)
    {
        *w = (*w & !(0xFF << 8)) | (len << 8);
    }
    if let Some(w) = rec.get_mut(HASH)
    {
        *w = hash(name);
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn a_record_keeps_its_fields_apart()
    {
        let mut rec = [0u64; NODE_WORDS];
        make(&mut rec, Kind::File, b"notes.txt", 7, 9);
        set_next(&mut rec, Some(65_534));
        set_prev(&mut rec, Some(0));
        set_size(&mut rec, 12_345);
        assert_eq!(kind(&rec), Some(Kind::File));
        assert_eq!(generation(&rec), 9);
        assert_eq!(parent(&rec), 7);
        assert_eq!(next(&rec), Some(65_534));
        assert_eq!(prev(&rec), Some(0));
        assert_eq!(first(&rec), None);
        assert_eq!(size(&rec), 12_345);
        assert!(named(&rec, b"notes.txt", hash(b"notes.txt")));
        assert!(!named(&rec, b"notes.txT", hash(b"notes.txT")));
        let mut out = [0u8; NAME_MAX];
        let len = name_into(&rec, &mut out);
        assert_eq!(&out[..usize::from(len)], b"notes.txt");
    }

    #[test]
    fn a_name_of_the_longest_length_reads_back_whole()
    {
        let mut rec = [0u64; NODE_WORDS];
        let name = [b'n'; NAME_MAX];
        make(&mut rec, Kind::Dir, &name, 0, 0);
        let mut out = [0u8; NAME_MAX];
        assert_eq!(usize::from(name_into(&rec, &mut out)), NAME_MAX);
        assert_eq!(out, name);
        assert_eq!(generation(&rec), 0);
        assert_eq!(kind(&rec), Some(Kind::Dir));
    }

    #[test]
    fn a_rendezvous_object_keeps_apart_from_the_header_links_hash_and_name()
    {
        let mut rec = [0u64; NODE_WORDS];
        let name = [b'n'; NAME_MAX];
        make(&mut rec, Kind::Fifo, &name, 3, 5);
        set_next(&mut rec, Some(1));
        set_prev(&mut rec, Some(2));
        let made = Object {
            words: [!0, !1, !2, !3, !4, !5, !6],
        };
        set_object(&mut rec, made);
        assert_eq!(object(&rec), made);
        assert_eq!(kind(&rec), Some(Kind::Fifo));
        assert_eq!((generation(&rec), parent(&rec)), (5, 3));
        assert_eq!((next(&rec), prev(&rec)), (Some(1), Some(2)));
        assert!(named(&rec, &name, hash(&name)));
        // A rename rewrites the name's words alone.
        set_name(&mut rec, b"m");
        assert_eq!(object(&rec), made);
        make(&mut rec, Kind::Socket, b"s", 0, 0);
        assert_eq!(kind(&rec), Some(Kind::Socket));
        assert_eq!(object(&rec).words, [0; OBJECT_WORDS]);
    }

    #[test]
    fn a_freed_slot_keeps_its_next_generation_or_is_retired()
    {
        let mut rec = [0u64; NODE_WORDS];
        make(&mut rec, Kind::File, b"x", 0, 3);
        free(&mut rec, Some(4));
        assert_eq!(kind(&rec), None);
        assert_eq!(generation(&rec), 4);
        assert!(!retired(&rec));
        free(&mut rec, None);
        assert!(retired(&rec));
        assert_eq!(kind(&rec), None);
    }
}
