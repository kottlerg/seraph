// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/objsig/src/index.rs

//! The index of a configuration directory or of a drivers directory
//! (docs/signing.md § Configuration, Directory index), and of the bootstrap
//! bundle (docs/signing.md § Which Stage Verifies What): the name of each file
//! the directory holds, or of each entry the bundle holds, and the SHA-512 of
//! its body, signed like any object, so a consumer that reads the directory or
//! the bundle through its index detects a file removed from it, one added
//! beside the files it names, and one whose body is not the body the index
//! was signed with (an older signed copy among them).
//!
//! The index is UTF-8 text, one line per file, each ending in `\n`: the
//! name, one space, and the [`DIGEST_HEX_LEN`] lowercase hex digits of the
//! SHA-512 of the file's body, the file less its signature trailer
//! ([`body_digest`]), so signing a file again leaves its line unchanged. The
//! names are strictly ascending byte for byte, so the index has one encoding
//! and names no file twice. A name is one its [`Names`] admits: in a
//! directory's index, one path component in the canonical form
//! ([`crate::name_is_component`]) and never [`INDEX_NAME`]; in the bundle's,
//! `init` or an install path ([`crate::name_is_install_path`]); in a
//! provisioning statement's, a relative path ([`crate::name_is_relative_path`])
//! never [`INDEX_NAME`]. An index naming no file is empty.
//!
//! A provisioning statement's index ([`Statement`], docs/signing.md § Scopes)
//! begins with one more line, `sequence <n>`, the statement's `sequence` in
//! decimal with no leading zero, before its lines of files.

use crate::EncodeError;

/// The file name of a directory's index, beside the files it names.
pub const INDEX_NAME: &[u8] = b"index";

/// The SHA-512 of a file's body, as a line of the index holds it.
pub type Digest = [u8; crypto::sha512::DIGEST_LEN];

/// The length of a line's digest, in hex digits.
pub const DIGEST_HEX_LEN: usize = 2 * crypto::sha512::DIGEST_LEN;

/// The digest an index holds for a file whose body is `body`.
#[must_use]
pub fn body_digest(body: &[u8]) -> Digest
{
    crypto::sha512(body)
}

/// Why an index does not parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexError
{
    /// The index is not empty and does not end in `\n`.
    Unterminated,
    /// A line does not end in one space and [`DIGEST_HEX_LEN`] lowercase
    /// hex digits.
    Digest,
    /// A name is not one the index's [`Names`] admits.
    Name,
    /// A name of a directory's index is [`INDEX_NAME`].
    SelfNamed,
    /// A name does not follow the one before it in byte order: a duplicate,
    /// or names out of order.
    Order,
    /// A statement's index does not begin with `sequence <n>\n`, `n` a
    /// `u64` in decimal with no leading zero ([`Statement`]).
    Sequence,
}

/// The names an index holds, by what it indexes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Names
{
    /// The files of one directory, beside the index: each one path component
    /// in the canonical form ([`crate::name_is_component`]), never
    /// [`INDEX_NAME`].
    Directory,
    /// The entries of the bootstrap bundle: `init`, the slot the bootloader
    /// loads by name, or an install path in the canonical form
    /// ([`crate::name_is_install_path`]).
    Bundle,
    /// The files of a provisioning statement, under its directory: each a
    /// relative path in the canonical form ([`crate::name_is_relative_path`]),
    /// never [`INDEX_NAME`]. The lines after a statement's `sequence` line
    /// ([`Statement`]).
    Statement,
}

impl Names
{
    /// `Ok` when `name` is one of these names; else the rule it breaks.
    fn admit(self, name: &[u8]) -> Result<(), IndexError>
    {
        match self
        {
            Self::Directory if !crate::name_is_component(name) => Err(IndexError::Name),
            Self::Statement if !crate::name_is_relative_path(name) => Err(IndexError::Name),
            Self::Directory | Self::Statement if name == INDEX_NAME => Err(IndexError::SelfNamed),
            Self::Bundle if name != b"init" && !crate::name_is_install_path(name) =>
            {
                Err(IndexError::Name)
            }
            Self::Directory | Self::Bundle | Self::Statement => Ok(()),
        }
    }
}

/// One line of an index: a file's name and the digest of its body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a>
{
    /// The file's or the bundle entry's name, one its [`Names`] admits.
    pub name: &'a [u8],
    /// The SHA-512 of the file's body ([`body_digest`]).
    pub digest: Digest,
}

/// A parsed index, borrowed from the bytes it was parsed from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Index<'a>
{
    /// The whole index, every line terminated.
    bytes: &'a [u8],
}

impl<'a> Index<'a>
{
    /// Parse `bytes`, a directory index's body ([`Names::Directory`]),
    /// checking every rule of the format.
    ///
    /// # Errors
    ///
    /// Those of [`Self::parse_as`].
    pub fn parse(bytes: &'a [u8]) -> Result<Self, IndexError>
    {
        Self::parse_as(bytes, Names::Directory)
    }

    /// Parse `bytes`, an index's body whose names are `names`, checking
    /// every rule of the format.
    ///
    /// # Errors
    ///
    /// The first rule a line breaks, in the order of the lines:
    /// `Unterminated` before any line, then, for each line, `Digest`, the
    /// name's rule of `names` (`Name`, `SelfNamed`), and `Order`.
    pub fn parse_as(bytes: &'a [u8], names: Names) -> Result<Self, IndexError>
    {
        if !bytes.is_empty() && !bytes.ends_with(b"\n")
        {
            return Err(IndexError::Unterminated);
        }
        let mut previous: Option<&[u8]> = None;
        for line in lines(bytes)
        {
            let entry = entry(line).ok_or(IndexError::Digest)?;
            names.admit(entry.name)?;
            if previous.is_some_and(|before| before >= entry.name)
            {
                return Err(IndexError::Order);
            }
            previous = Some(entry.name);
        }
        Ok(Self { bytes })
    }

    /// The entries, in order.
    pub fn entries(self) -> impl Iterator<Item = Entry<'a>>
    {
        // Every line parsed in `parse`, so none is passed over here.
        lines(self.bytes).filter_map(entry)
    }

    /// The names, in order.
    pub fn names(self) -> impl Iterator<Item = &'a [u8]>
    {
        self.entries().map(|entry| entry.name)
    }

    /// The entry of `name`, when the index names it.
    #[must_use]
    pub fn find(self, name: &[u8]) -> Option<Entry<'a>>
    {
        self.entries().find(|entry| entry.name == name)
    }

    /// Whether the index names `name`.
    #[must_use]
    pub fn contains(self, name: &[u8]) -> bool
    {
        self.find(name).is_some()
    }

    /// Whether the index names `name` with `digest`, the SHA-512 of a body
    /// ([`body_digest`]): the body is the one the index was signed with. A
    /// reader of a file procmgr verified compares the digest procmgr checked
    /// (`procmgr_labels::READ_VERIFIED`), and hashes nothing itself.
    #[must_use]
    pub fn matches_digest(self, name: &[u8], digest: &Digest) -> bool
    {
        self.find(name).is_some_and(|entry| entry.digest == *digest)
    }

    /// How many names the index holds.
    #[must_use]
    pub fn len(self) -> usize
    {
        self.entries().count()
    }

    /// Whether the index names no file.
    #[must_use]
    pub const fn is_empty(self) -> bool
    {
        self.bytes.is_empty()
    }
}

/// The prefix of a statement index's first line, before its `sequence`.
pub const SEQUENCE_PREFIX: &[u8] = b"sequence ";

/// A parsed provisioning statement's index (docs/signing.md § Scopes): its
/// `sequence` and its lines of files ([`Names::Statement`]), borrowed from
/// the bytes it was parsed from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Statement<'a>
{
    /// The statement's `sequence`, from its first line.
    pub sequence: u64,
    /// Its files, each a relative path under the statement's directory.
    pub index: Index<'a>,
}

impl<'a> Statement<'a>
{
    /// Parse `bytes`, a statement index's body, checking every rule of the
    /// format.
    ///
    /// # Errors
    ///
    /// `Sequence` when the first line is not `sequence <n>`, `n` a `u64` in
    /// decimal with no leading zero; then those of [`Index::parse_as`] under
    /// [`Names::Statement`] on the lines after it.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, IndexError>
    {
        let at = bytes
            .iter()
            .position(|&byte| byte == b'\n')
            .ok_or(IndexError::Sequence)?;
        let (first, rest) = bytes.split_at(at);
        let sequence = first
            .strip_prefix(SEQUENCE_PREFIX)
            .and_then(decimal)
            .ok_or(IndexError::Sequence)?;
        // `rest` begins with the first line's `\n`.
        let files = rest.get(1..).ok_or(IndexError::Sequence)?;
        Ok(Self {
            sequence,
            index: Index::parse_as(files, Names::Statement)?,
        })
    }
}

/// The value of `digits`, a `u64` in decimal with no leading zero: `None`
/// when it is empty, holds a byte but a digit, begins with `0` and is longer
/// than one digit, or is above `u64::MAX`.
fn decimal(digits: &[u8]) -> Option<u64>
{
    let (first, _) = digits.split_first()?;
    if *first == b'0' && digits.len() > 1
    {
        return None;
    }
    digits.iter().try_fold(0u64, |value, &digit| {
        let digit = digit.checked_sub(b'0').filter(|digit| *digit <= 9)?;
        value.checked_mul(10)?.checked_add(u64::from(digit))
    })
}

/// The lines of `bytes`, each without its `\n`; none for an empty index.
fn lines(bytes: &[u8]) -> impl Iterator<Item = &[u8]>
{
    let body = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    let empty = bytes.is_empty();
    body.split(|&byte| byte == b'\n').filter(move |_| !empty)
}

/// The entry `line` holds: its name, before the last space, and the digest
/// its last [`DIGEST_HEX_LEN`] bytes give in lowercase hex. `None` when the
/// line is not that shape; the name is not checked here.
fn entry(line: &[u8]) -> Option<Entry<'_>>
{
    let split = line.len().checked_sub(DIGEST_HEX_LEN + 1)?;
    let (name, rest) = line.split_at(split);
    let hex = rest.strip_prefix(b" ")?;
    let mut digest = [0u8; crypto::sha512::DIGEST_LEN];
    // `hex` is DIGEST_HEX_LEN bytes, so it is whole pairs, one per byte.
    let (pairs, _) = hex.as_chunks::<2>();
    for (out, &[high, low]) in digest.iter_mut().zip(pairs)
    {
        *out = (hex_digit(high)? << 4) | hex_digit(low)?;
    }
    Some(Entry { name, digest })
}

/// The value of a lowercase hex digit.
fn hex_digit(byte: u8) -> Option<u8>
{
    match byte
    {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'a'..=b'f' => byte.checked_sub(b'a')?.checked_add(10),
        _ => None,
    }
}

/// The length of the index of `entries`; `None` when it would be longer
/// than a `usize` holds.
#[must_use]
pub fn encoded_len(entries: &[Entry<'_>]) -> Option<usize>
{
    entries.iter().try_fold(0usize, |len, entry| {
        len.checked_add(entry.name.len())?
            .checked_add(DIGEST_HEX_LEN + 2)
    })
}

/// Write the directory index of `entries` ([`Names::Directory`]) into `out`
/// ([`encode_as`]).
///
/// # Errors
///
/// Those of [`encode_as`].
pub fn encode(entries: &[Entry<'_>], out: &mut [u8]) -> Result<usize, EncodeError>
{
    encode_as(entries, out, Names::Directory)
}

/// Write the index of `entries`, whose names are `names` and which are in
/// the order the index holds them, into `out`; returns its length.
///
/// # Errors
///
/// `BufferTooSmall` when `out` is shorter than [`encoded_len`];
/// `TooLong` when that length overflows; `Index` when the result would not
/// parse ([`Index::parse_as`] under `names`): a name `names` does not
/// admit, or one not strictly after the one before it.
pub fn encode_as(entries: &[Entry<'_>], out: &mut [u8], names: Names)
-> Result<usize, EncodeError>
{
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let len = encoded_len(entries).ok_or(EncodeError::TooLong)?;
    let dest = out.get_mut(..len).ok_or(EncodeError::BufferTooSmall)?;
    let mut at = 0usize;
    let mut put = |byte: u8| -> Result<(), EncodeError> {
        *dest.get_mut(at).ok_or(EncodeError::BufferTooSmall)? = byte;
        at = at.checked_add(1).ok_or(EncodeError::TooLong)?;
        Ok(())
    };
    for entry in entries
    {
        for &byte in entry.name
        {
            put(byte)?;
        }
        put(b' ')?;
        for byte in entry.digest
        {
            // A nibble is under 16, so `HEX` holds it.
            for nibble in [byte >> 4, byte & 0xf]
            {
                put(*HEX.get(usize::from(nibble)).ok_or(EncodeError::Index)?)?;
            }
        }
        put(b'\n')?;
    }
    let written = out.get(..len).ok_or(EncodeError::BufferTooSmall)?;
    Index::parse_as(written, names).map_err(|_| EncodeError::Index)?;
    Ok(len)
}

/// Write the statement index of `sequence` and `entries` ([`Statement`]),
/// whose names are relative paths ([`Names::Statement`]) in the order the
/// index holds them, into `out`; returns its length.
///
/// # Errors
///
/// `BufferTooSmall` when `out` cannot hold the `sequence` line or the
/// lines after it; `TooLong` when the length overflows; `Index` as
/// [`encode_as`] under [`Names::Statement`].
pub fn encode_statement(
    sequence: u64,
    entries: &[Entry<'_>],
    out: &mut [u8],
) -> Result<usize, EncodeError>
{
    let mut digits = [0u8; 20];
    let mut at = digits.len();
    let mut value = sequence;
    loop
    {
        at = at.checked_sub(1).ok_or(EncodeError::TooLong)?;
        let digit = usize::try_from(value % 10).map_err(|_| EncodeError::TooLong)?;
        *digits.get_mut(at).ok_or(EncodeError::TooLong)? =
            *b"0123456789".get(digit).ok_or(EncodeError::TooLong)?;
        value /= 10;
        if value == 0
        {
            break;
        }
    }
    let number = digits.get(at..).ok_or(EncodeError::TooLong)?;
    let head = SEQUENCE_PREFIX
        .len()
        .checked_add(number.len())
        .and_then(|len| len.checked_add(1))
        .ok_or(EncodeError::TooLong)?;
    let (first, rest) = out
        .split_at_mut_checked(head)
        .ok_or(EncodeError::BufferTooSmall)?;
    for (slot, byte) in first
        .iter_mut()
        .zip(SEQUENCE_PREFIX.iter().chain(number).chain(b"\n"))
    {
        *slot = *byte;
    }
    let len = encode_as(entries, rest, Names::Statement)?;
    head.checked_add(len).ok_or(EncodeError::TooLong)
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use std::vec::Vec;

    use super::*;

    fn entry_of(name: &[u8]) -> Entry<'_>
    {
        Entry {
            name,
            digest: body_digest(name),
        }
    }

    fn encoded(entries: &[Entry<'_>]) -> Result<Vec<u8>, EncodeError>
    {
        let mut out = std::vec![0u8; 1024];
        let len = encode(entries, &mut out)?;
        out.truncate(len);
        Ok(out)
    }

    /// The line of `name` with a digest of `digit` repeated.
    fn line(name: &str, digit: char) -> std::string::String
    {
        std::format!(
            "{name} {}\n",
            std::iter::repeat_n(digit, DIGEST_HEX_LEN).collect::<std::string::String>()
        )
    }

    // Defect caught: an encoder and a parser that disagree on the format, so
    // the index xtask writes is refused by its consumer, or names and digests
    // come back other than as they were written.
    #[test]
    fn an_encoded_index_parses_to_its_entries_in_order()
    {
        let names: [&[u8]; 3] = [b"crashd.svc", b"logd.svc", b"timed.svc"];
        let entries: Vec<Entry<'_>> = names.iter().map(|name| entry_of(name)).collect();
        let out = encoded(&entries).unwrap();
        assert_eq!(out.len(), encoded_len(&entries).unwrap());
        let first = body_digest(b"crashd.svc");
        let hex = first
            .iter()
            .fold(std::string::String::new(), |mut hex, byte| {
                use core::fmt::Write as _;
                let _ = write!(hex, "{byte:02x}");
                hex
            });
        assert!(out.starts_with(std::format!("crashd.svc {hex}\n").as_bytes()));
        let index = Index::parse(&out).unwrap();
        assert!(index.entries().eq(entries.iter().copied()));
        assert!(index.names().eq(names.iter().copied()));
        assert_eq!(index.len(), 3);
        assert!(index.contains(b"logd.svc"));
        assert!(!index.contains(b"logd"));
        assert!(!index.contains(b""));
    }

    // Defect caught: a body other than the one the index was signed with (an
    // older signed copy, an edit) accepted under its name, or the body
    // compared with another name's digest.
    #[test]
    fn a_body_matches_only_its_own_digest()
    {
        let entries = [
            Entry {
                name: b"a.svc",
                digest: body_digest(b"binary = /a\n"),
            },
            Entry {
                name: b"b.svc",
                digest: body_digest(b"binary = /b\n"),
            },
        ];
        let out = encoded(&entries).unwrap();
        let index = Index::parse(&out).unwrap();
        let matches = |name: &[u8], body: &[u8]| index.matches_digest(name, &body_digest(body));
        assert!(matches(b"a.svc", b"binary = /a\n"));
        assert!(!matches(b"a.svc", b"binary = /a\n# edited\n"));
        assert!(!matches(b"a.svc", b"binary = /b\n"));
        assert!(!matches(b"c.svc", b"binary = /a\n"));
    }

    // Defect caught: an empty index refused, or read as naming one empty
    // name, so a directory with no file cannot be signed as empty.
    #[test]
    fn an_empty_index_names_no_file()
    {
        let index = Index::parse(b"").unwrap();
        assert_eq!(index.len(), 0);
        assert_eq!(index.entries().count(), 0);
        assert!(!index.contains(b""));
        assert_eq!(encoded(&[]).unwrap(), std::vec::Vec::<u8>::new());
    }

    // Defect caught: an index with a second encoding of the same set (a
    // duplicate, another order, a missing final newline, an empty line, an
    // uppercase digest), a line with no digest or a short one, or a name that
    // reaches outside the directory or names the index itself, read as valid.
    #[test]
    fn every_rule_of_the_format_refuses_its_own_breach()
    {
        let digest = line("x", '0');
        let digest = digest.strip_prefix('x').unwrap();
        let named = |name: &str| std::format!("{name}{digest}");
        let cases: [(std::string::String, IndexError); 14] = [
            (named("a.svc").trim_end().into(), IndexError::Unterminated),
            (std::format!("{}\n", named("a.svc")), IndexError::Digest),
            ("\n".into(), IndexError::Digest),
            ("a.svc\n".into(), IndexError::Digest),
            (line("a.svc", 'A'), IndexError::Digest),
            (line("a.svc", 'g'), IndexError::Digest),
            (std::format!("a.svc{}", &digest[1..]), IndexError::Digest),
            (line("", '0'), IndexError::Name),
            (line("a/b.svc", '0'), IndexError::Name),
            (line("..", '0'), IndexError::Name),
            (line("a\0.svc", '0'), IndexError::Name),
            (line("index", '0'), IndexError::SelfNamed),
            (line("b.svc", '0') + &line("a.svc", '0'), IndexError::Order),
            (line("a.svc", '0') + &line("a.svc", '1'), IndexError::Order),
        ];
        for (bytes, error) in &cases
        {
            assert_eq!(Index::parse(bytes.as_bytes()), Err(*error), "{bytes:?}");
        }
        assert_eq!(Index::parse(b"\xff.svc \n"), Err(IndexError::Digest));
        let mut not_utf8 = std::vec![0xffu8];
        not_utf8.extend_from_slice(digest.as_bytes());
        assert_eq!(Index::parse(&not_utf8), Err(IndexError::Name));
        // A space within a name is the name's: the digest follows the last.
        Index::parse(line("a b.svc", '0').as_bytes()).unwrap();
    }

    // Defect caught: a bundle index that refuses the names a bundle's entries
    // carry (`init`, an install path), or admits one no entry can carry (a
    // bare component, a relative or unresolved path), or a directory's rule
    // applied to it or its rule to a directory's index.
    #[test]
    fn a_bundle_index_names_init_and_install_paths()
    {
        let names: [&[u8]; 4] = [
            b"/system/config/boot/policy.conf",
            b"/system/services/devmgr",
            b"/system/services/drivers/virtio-blk",
            b"init",
        ];
        let entries: Vec<Entry<'_>> = names.iter().map(|name| entry_of(name)).collect();
        let mut out = std::vec![0u8; 2048];
        let len = encode_as(&entries, &mut out, Names::Bundle).unwrap();
        let index = Index::parse_as(&out[..len], Names::Bundle).unwrap();
        assert!(index.entries().eq(entries.iter().copied()));
        assert!(index.matches_digest(b"init", &body_digest(b"init")));
        assert_eq!(Index::parse(&out[..len]), Err(IndexError::Name));
        for (name, error) in [
            ("devmgr", IndexError::Name),
            ("services/devmgr", IndexError::Name),
            ("/system/services/../devmgr", IndexError::Name),
            ("/system/services/", IndexError::Name),
            ("/", IndexError::Name),
            ("", IndexError::Name),
        ]
        {
            assert_eq!(
                Index::parse_as(line(name, '0').as_bytes(), Names::Bundle),
                Err(error),
                "{name:?}"
            );
        }
        // `index` is a directory's own name, not a bundle's.
        assert_eq!(
            Index::parse_as(line("index", '0').as_bytes(), Names::Bundle),
            Err(IndexError::Name)
        );
        assert_eq!(
            encode_as(&[entry_of(b"/b"), entry_of(b"/a")], &mut out, Names::Bundle),
            Err(EncodeError::Index)
        );
    }

    // Defect caught: an encoder that writes an index its parser refuses, or
    // one that overruns its buffer.
    #[test]
    fn the_encoder_refuses_what_the_parser_refuses()
    {
        assert_eq!(
            encoded(&[entry_of(b"b"), entry_of(b"a")]),
            Err(EncodeError::Index)
        );
        assert_eq!(encoded(&[entry_of(b"index")]), Err(EncodeError::Index));
        assert_eq!(encoded(&[entry_of(b"a/b")]), Err(EncodeError::Index));
        let mut short = [0u8; 4];
        assert_eq!(
            encode(&[entry_of(b"a.svc")], &mut short),
            Err(EncodeError::BufferTooSmall)
        );
    }

    // Defect caught: a statement index encoded and read back with another
    // `sequence`, other names or digests, or a statement's names refused (a
    // path under a subdirectory, `trust/index`, which is not the index).
    #[test]
    fn an_encoded_statement_index_parses_to_its_sequence_and_entries()
    {
        let names: [&[u8]; 3] = [b"apps.set", b"trust/build", b"trust/index"];
        let entries: Vec<Entry<'_>> = names.iter().map(|name| entry_of(name)).collect();
        for sequence in [0, 7, 10, u64::MAX]
        {
            let mut out = std::vec![0u8; 1024];
            let len = encode_statement(sequence, &entries, &mut out).unwrap();
            let text = std::format!("sequence {sequence}\n");
            assert!(out[..len].starts_with(text.as_bytes()));
            let statement = Statement::parse(&out[..len]).unwrap();
            assert_eq!(statement.sequence, sequence);
            assert!(statement.index.entries().eq(entries.iter().copied()));
        }
        let mut out = std::vec![0u8; 64];
        let len = encode_statement(3, &[], &mut out).unwrap();
        assert_eq!(&out[..len], b"sequence 3\n");
        let empty = Statement::parse(b"sequence 3\n").unwrap();
        assert!(empty.index.is_empty());
        let mut short = [0u8; 10];
        assert_eq!(
            encode_statement(3, &[], &mut short),
            Err(EncodeError::BufferTooSmall)
        );
        let mut out = std::vec![0u8; 1024];
        assert_eq!(
            encode_statement(3, &[entry_of(b"/a")], &mut out),
            Err(EncodeError::Index)
        );
    }

    // Defect caught: a statement index with a second encoding of its
    // `sequence` (a leading zero, a sign, spaces), one past `u64::MAX` read
    // wrapped, an index with no `sequence` line read as sequence 0, or a name
    // outside the statement (absolute, `..`, an empty component) or the
    // index itself accepted.
    #[test]
    fn a_statement_index_refuses_each_breach_of_its_sequence_and_names()
    {
        let files = line("apps.set", '0');
        for first in [
            "",
            "sequence",
            "sequence ",
            "sequence 01",
            "sequence +1",
            "sequence -1",
            "sequence  1",
            "sequence 1 ",
            "Sequence 1",
            "sequence 18446744073709551616",
            "sequence 1a",
        ]
        {
            let bytes = std::format!("{first}\n{files}");
            assert_eq!(
                Statement::parse(bytes.as_bytes()),
                Err(IndexError::Sequence),
                "{first:?}"
            );
        }
        assert_eq!(Statement::parse(b"sequence 1"), Err(IndexError::Sequence));
        assert_eq!(Statement::parse(b""), Err(IndexError::Sequence));
        // The lines of files alone are no statement index.
        assert_eq!(
            Statement::parse(files.as_bytes()),
            Err(IndexError::Sequence)
        );
        for (name, error) in [
            ("/apps.set", IndexError::Name),
            ("trust//a", IndexError::Name),
            ("trust/../a", IndexError::Name),
            ("trust/", IndexError::Name),
            ("index", IndexError::SelfNamed),
        ]
        {
            let bytes = std::format!("sequence 1\n{}", line(name, '0'));
            assert_eq!(Statement::parse(bytes.as_bytes()), Err(error), "{name:?}");
        }
        let unterminated = std::format!("sequence 1\n{}", files.trim_end());
        assert_eq!(
            Statement::parse(unterminated.as_bytes()),
            Err(IndexError::Unterminated)
        );
        let order = std::format!(
            "sequence 1\n{}{}",
            line("trust/a", '0'),
            line("apps.set", '0')
        );
        assert_eq!(Statement::parse(order.as_bytes()), Err(IndexError::Order));
        assert_eq!(
            Index::parse_as(line("trust/a", '0').as_bytes(), Names::Directory),
            Err(IndexError::Name)
        );
    }
}
