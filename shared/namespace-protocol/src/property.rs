// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/namespace-protocol/src/property.rs

//! The contract of this crate's parsers of hostile input as one property over
//! any input, [`namespace_protocol_holds`], which the fuzz target
//! `namespace-protocol` (`xtask/fuzz/targets`) drives, the replay test of the
//! checked-in inputs under `fuzz/namespace-protocol/` runs on every
//! `cargo xtask test`, and the proofs of `badge.rs`, `name.rs`,
//! `lib.rs`, `client.rs`, `forward.rs` and `driver.rs` check on every input up to their bounds
//! (docs/testing.md § Fuzzing, § Bounded verification).
//!
//! A server decodes a client's request: the label and the kernel-delivered
//! badge through the driver table (`driver::TABLE`) and its decoders, an `NS_FORWARD`'s rights word
//! through [`forward_start`], the rights word of a request it relays through
//! [`relay_rights_word`], and its path through `lookup_path`, which checks
//! each component with [`validate_name`]. A client decodes a server's
//! `NS_LOOKUP` reply through [`PathWalk::take_reply`], and a server that
//! forwarded a walk the reply to its `NS_FORWARD` through the forwarded
//! walk's composition. Each check states the contract from `README.md`
//! (§ Badge shape, § `NS_LOOKUP`, § `NS_FORWARD`, § Forwarded entries, § Names,
//! § Rights) by its own reading of
//! the bits and bytes, never through the code it checks, save that a check
//! of a walk runs the walk's step, which a check of its own holds to its
//! contract.

use ipc::IpcMessage;
use syscall_abi::MSG_DATA_WORDS_MAX;

use crate::badge::{
    NodeId, OpenRef, is_kind_flagged, pack, pack_open, pack_session, session_id, unpack,
};
use crate::client::{
    DirEntry, LookupReply, PathWalk, Reached, StepError, consumed_in_range, decode_reply,
    readdir_reply, remint_reply, stat_reply,
};
use crate::driver::{
    self, DriverLayout, Holder, NAMELESS, NODE, OPEN, SERVICE, SESSION_CAP, holder,
};
use crate::forward::{ForwardStart, ForwardedWalk, forward_start, relay_rights_word};
use crate::name::{NameError, NameScan, name_char, validate_name};
use crate::rights::{self, NamespaceRights};
use crate::{
    MAX_LOOKUP_PATH_LEN, NodeKind, NodeStat, NsError, PathScan, WalkError, lookup_path,
    path_components, request_path,
};

/// The most words an input is read as: a label, a badge, and the data words
/// a message carries.
pub(crate) const MAX_WORDS: usize = 2 + MSG_DATA_WORDS_MAX;

/// Badge bits 0..40: a node cap's `NodeId`, and the low bits of a
/// kind-flagged badge's identifier (README § Badge shape).
const LOW_ID_MASK: u64 = (1 << 40) - 1;

/// The defined rights bits, rights-field bits 0..8 (README § Rights).
const DEFINED_RIGHTS: u64 = 0xFF;

/// The longest name README § Names allows.
const NAME_MAX: usize = 255;

/// Check the parsers' contract on `input`, read as up to [`MAX_WORDS`]
/// little-endian words, a last partial word zero-padded: a label, a badge,
/// then the data words of a request; and as a name and a client's path.
///
/// # Panics
///
/// When a parser breaks its contract on `input`: a defect of the parser.
pub fn namespace_protocol_holds(input: &[u8])
{
    let mut words = [0u64; MAX_WORDS];
    for (word, chunk) in words.iter_mut().zip(input.chunks(8))
    {
        let mut le = [0u8; 8];
        le.iter_mut().zip(chunk).for_each(|(dst, &src)| *dst = src);
        *word = u64::from_le_bytes(le);
    }
    let words = words
        .get(..input.len().div_ceil(8).min(MAX_WORDS))
        .unwrap_or_default();
    let label = words.first().copied().unwrap_or(0);
    let badge = words.get(1).copied().unwrap_or(0);
    let data = words.get(2..).unwrap_or_default();
    let first = data.first().copied().unwrap_or(0);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a rights mask is any u32: the label's low 32 bits"
    )]
    let rights = label as u32;
    // The gate reads counts alone: the whole words after the badge, and the
    // bytes after the last whole word as the capabilities.
    gate_holds(
        label,
        badge,
        (input.len() / 8).saturating_sub(2),
        input.len() % 8,
    );
    forward_rights_holds(label, badge, first);
    forward_reply_holds_on(first, badge, label, data.get(1..).unwrap_or_default());
    badge_holds(first, label, rights);
    let scan = NameScan {
        len: usize::try_from(label >> 1).unwrap_or(usize::MAX),
        dots_only: label & 1 == 1,
    };
    let path_scan = PathScan {
        component: badge,
        name: scan,
    };
    name_finish_holds(scan);
    path_finish_holds(path_scan);
    for start in 0..input.len()
    {
        let rest = input.get(start..).unwrap_or_default();
        name_char_holds(rest);
        name_step_holds(scan, rest);
        path_step_holds(path_scan, rest);
    }
    lookup_path_holds(label, data);
    name_holds(input);
    walk_holds(input, words);
    // As a client's reply: the badge's low bits pick how many of four caps it
    // carries and how many components its request did.
    let caps = [first, badge, label, 1];
    let caps = caps
        .get(..usize::from(badge.to_le_bytes()[0] % 5))
        .unwrap_or_default();
    let carried = u64::from(badge.to_le_bytes()[1]);
    lookup_reply_holds(label, data, caps, carried);
    lookup_reply_holds(0, data, caps, carried);
    readdir_reply_holds(label, input.get(16..).unwrap_or_default(), caps);
    stat_reply_holds(label, data, caps);
    remint_reply_holds(label, data, caps);
    driver_holds(label, badge, data);
}

/// The fs-driver request gate (`driver.rs`) on a request of `label`,
/// `badge` and the data words `data`: an admitted request's operation is its
/// label's and its holder the badge's, and each decoder's answer is the one
/// its label's section of the fs-driver protocol gives the words.
#[expect(
    clippy::large_stack_frames,
    reason = "the request under test and its builder, a whole message each, on the stack of a \
              host test or fuzz thread"
)]
fn driver_holds(label: u64, badge: u64, data: &[u64])
{
    use ipc::fs_labels as fs;

    use crate::driver::{
        DriverOp, TABLE, decode_read, decode_read_memory, decode_write, decode_write_memory,
    };
    use ipc::fs_labels::EndpointOp;

    let mut msg = IpcMessage::builder(label).words(0, data).build();
    msg.badge = badge;
    // No capability is carried, so the gate deletes none.
    let Ok(admitted) = ipc::gate::gate(&TABLE, &msg)
    else
    {
        return;
    };
    holder_holds(&admitted, badge);
    let opcode = label & 0xFFFF;
    let length = usize::from(u16::try_from((label >> 16) & 0xFFFF).unwrap_or(u16::MAX));
    let bytes = msg.data_bytes();
    let word = |at: usize| data.get(at).copied().unwrap_or(0);
    match admitted.op()
    {
        DriverOp::Read =>
        {
            assert_eq!(opcode, fs::FS_READ);
            let (offset, asked) = decode_read(&admitted);
            assert!(offset == word(0) && asked as u64 == word(1).min(504));
        }
        DriverOp::ReadMemory =>
        {
            assert_eq!(opcode, fs::FS_READ_MEMORY);
            let expected = match word(1)
            {
                0 => Err(ipc::fs_errors::BAD_MEMORY_OFFSET),
                cookie => Ok((word(0), cookie)),
            };
            assert_eq!(decode_read_memory(&admitted), expected);
        }
        DriverOp::Write =>
        {
            assert_eq!(opcode, fs::FS_WRITE);
            let held = (1..=504).contains(&length) && 8 + length <= bytes.len();
            let expected = write_place(label, word(0))
                .filter(|_| held)
                .and_then(|at| Some((at, bytes.get(8..8 + length)?)))
                .ok_or(ipc::fs_errors::INVALID_ARGUMENT);
            assert_eq!(decode_write(&admitted), expected);
        }
        DriverOp::WriteMemory =>
        {
            assert_eq!(opcode, fs::FS_WRITE_MEMORY);
            let fits =
                word(1) >= 1 && word(2) <= 4096 && Some(word(1)) <= 4096u64.checked_sub(word(2));
            let read = decode_write_memory(&admitted)
                .map(|run| (run.at, run.count as u64, run.page_offset as u64));
            let expected = if fits
            {
                write_place(label, word(0))
                    .map(|at| (at, word(1), word(2)))
                    .ok_or(ipc::fs_errors::INVALID_ARGUMENT)
            }
            else
            {
                Err(ipc::fs_errors::BAD_MEMORY_OFFSET)
            };
            assert_eq!(read, expected);
        }
        op @ (DriverOp::Create
        | DriverOp::Remove
        | DriverOp::Mkdir
        | DriverOp::Bind
        | DriverOp::Mkfifo) =>
        {
            named_holds(op, label, length, bytes, &admitted);
        }
        DriverOp::Rename => rename_holds(opcode, data, bytes, &admitted),
        DriverOp::Node(op) =>
        {
            assert_eq!(opcode, node_label(op));
            node_request_holds(op, badge, &admitted);
        }
        DriverOp::Endpoint(EndpointOp::Add) => assert_eq!(opcode, fs::FS_ADD_SESSION_ENDPOINT),
        DriverOp::Endpoint(EndpointOp::End) => assert_eq!(opcode, fs::FS_END_SESSION_ENDPOINT),
        DriverOp::Mount
        | DriverOp::Unmount
        | DriverOp::Session
        | DriverOp::Open
        | DriverOp::Close
        | DriverOp::ReleaseMemory
        | DriverOp::Truncate
        | DriverOp::Connect
        | DriverOp::OpenFifoRead
        | DriverOp::OpenFifoWrite =>
        {}
    }
}

/// Where a write of `label` whose first word is `word` goes (fs-driver protocol
/// § Label 4): that offset, or with bit 32 the file's end, the word then 0;
/// `None` for an append that names an offset.
const fn write_place(label: u64, word: u64) -> Option<driver::WriteAt>
{
    match ((label >> 32) & 1, word)
    {
        (0, offset) => Some(driver::WriteAt::Offset(offset)),
        (_, 0) => Some(driver::WriteAt::End),
        _ => None,
    }
}

/// The dispatcher's reading of an admitted `NS_*` request of `op` on a cap of
/// `badge` (README § Badge shape, § `NS_STAT`): a node cap's node and rights;
/// an open cap's, which only `NS_STAT` comes on, no right as a node's, so its
/// open's id is acted on as no node, and the open's rights on the node the
/// server resolved.
fn node_request_holds(
    op: crate::NodeOp,
    badge: u64,
    admitted: &ipc::gate::Admitted<'_, driver::DriverOp>,
)
{
    use crate::NodeRequest;

    let fields = BadgeFields::of(badge);
    let rights = NamespaceRights::from_raw(fields.rights);
    let as_node = NodeRequest::new(op, admitted);
    if !fields.open
    {
        assert_eq!(as_node.node().raw(), fields.node);
        assert_eq!(as_node.rights(), rights);
        return;
    }
    assert_eq!(
        op,
        crate::NodeOp::Stat,
        "an open cap carried another request"
    );
    assert_eq!(as_node.rights(), NamespaceRights::NONE);
    let node = NodeId::from_raw_truncated(!fields.node);
    let as_open = NodeRequest::resolved(op, node, admitted);
    assert_eq!((as_open.node(), as_open.rights()), (node, rights));
}

/// The label of the namespace operation `op`.
const fn node_label(op: crate::NodeOp) -> u64
{
    use crate::NodeOp;
    use ipc::ns_labels as ns;
    match op
    {
        NodeOp::Lookup => ns::NS_LOOKUP,
        NodeOp::Forward => ns::NS_FORWARD,
        NodeOp::Stat => ns::NS_STAT,
        NodeOp::Readdir => ns::NS_READDIR,
    }
}

/// The two names `driver::decode_rename` reads of an admitted `FS_RENAME` of
/// label opcode `opcode`, data words `data` and data bytes `bytes`: the bytes
/// after the first two words, each as long as its word says, exactly when the
/// two are within the bound and the bytes and each is a name the protocol
/// admits, and refused `INVALID_ARGUMENT` otherwise.
fn rename_holds(
    opcode: u64,
    data: &[u64],
    bytes: &[u8],
    admitted: &ipc::gate::Admitted<'_, driver::DriverOp>,
)
{
    assert_eq!(opcode, ipc::fs_labels::FS_RENAME);
    let word = |at: usize| data.get(at).copied().unwrap_or(0);
    let expected = word(0)
        .checked_add(word(1))
        .filter(|&total| total <= 496)
        .and_then(|_| {
            let from_end = usize::try_from(word(0)).ok()?.checked_add(16)?;
            let to_end = usize::try_from(word(1)).ok()?.checked_add(from_end)?;
            Some((bytes.get(16..from_end)?, bytes.get(from_end..to_end)?))
        })
        .filter(|(from, to)| validate_name(from).is_ok() && validate_name(to).is_ok())
        .ok_or(ipc::fs_errors::INVALID_ARGUMENT);
    assert_eq!(driver::decode_rename(admitted), expected);
}

/// What an admitted request's badge names (README § Badge shape): the
/// un-badged SEND's nothing, a node cap's its node and rights, an open cap's its
/// open and rights.
fn holder_holds(admitted: &ipc::gate::Admitted<'_, driver::DriverOp>, badge: u64)
{
    let fields = BadgeFields::of(badge);
    let rights = NamespaceRights::from_raw(fields.rights);
    let expected = if badge == 0
    {
        Holder::Service
    }
    else if fields.open
    {
        Holder::Open(OpenRef(fields.id), rights)
    }
    else
    {
        Holder::Node(NodeId::from_raw_truncated(fields.node), rights)
    };
    assert_eq!(holder(admitted), expected, "a badge named another holder");
}

/// [`driver_holds`] on an admitted `FS_CREATE`, `FS_REMOVE`, `FS_MKDIR`,
/// `FS_BIND` or `FS_MKFIFO` of `label`, whose name is `length` bytes of the data bytes `bytes`:
/// only `FS_CREATE` takes a flag, `CREATE_OPEN_EXISTING` only beside
/// `CREATE_OPEN`, and the name is one README § Names allows.
fn named_holds(
    op: crate::driver::DriverOp,
    label: u64,
    length: usize,
    bytes: &[u8],
    admitted: &ipc::gate::Admitted<'_, crate::driver::DriverOp>,
)
{
    use crate::driver::{CreateOpen, DriverOp, decode_named};

    let flags = (label >> 32) & 0b11;
    let flags_held = if op == DriverOp::Create
    {
        flags != 0b10
    }
    else
    {
        flags == 0
    };
    let name = bytes.get(..length);
    let held = flags_held && name.is_some_and(|name| validate_name(name).is_ok());
    match decode_named(admitted)
    {
        Ok((got, open)) =>
        {
            assert!(held && Some(got) == name);
            let want = match flags
            {
                0 => CreateOpen::No,
                0b01 => CreateOpen::New,
                _ => CreateOpen::NewOrExisting,
            };
            assert_eq!(open, want);
        }
        Err(_) => assert!(!held),
    }
}

/// The width of the UTF-8 character `bytes` starts with, by core's UTF-8
/// check (`core::str::from_utf8`) of its first four bytes, the most one
/// character holds; `None` when `bytes` starts with none.
fn utf8_width(bytes: &[u8]) -> Option<usize>
{
    let window = bytes.get(..4).unwrap_or(bytes);
    let valid = match core::str::from_utf8(window)
    {
        Ok(text) => text,
        Err(error) => window
            .get(..error.valid_up_to())
            .and_then(|prefix| core::str::from_utf8(prefix).ok())
            .unwrap_or_default(),
    };
    valid.chars().next().map(char::len_utf8)
}

/// Whether `bytes` is UTF-8 throughout, by core's UTF-8 check.
fn is_utf8(bytes: &[u8]) -> bool
{
    core::str::from_utf8(bytes).is_ok()
}

/// Which of the rules of README § Names `name` breaks, each read alone.
#[derive(Copy, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one flag a rule, read together by the check of the result"
)]
struct NameRules
{
    empty: bool,
    too_long: bool,
    dots: bool,
    slash: bool,
    nul: bool,
    not_utf8: bool,
}

impl NameRules
{
    fn of(name: &[u8]) -> Self
    {
        Self {
            empty: name.is_empty(),
            too_long: name.len() > NAME_MAX,
            dots: name == b"." || name == b"..",
            slash: name.contains(&b'/'),
            nul: name.contains(&0),
            not_utf8: !is_utf8(name),
        }
    }

    fn all_kept(self) -> bool
    {
        !(self.empty || self.too_long || self.dots || self.slash || self.nul || self.not_utf8)
    }

    /// Whether `error` names a rule `name` breaks.
    fn names(self, error: NameError) -> bool
    {
        match error
        {
            NameError::Empty => self.empty,
            NameError::TooLong => self.too_long,
            NameError::DotOrDotDot => self.dots,
            NameError::ContainsSlash => self.slash,
            NameError::ContainsNul => self.nul,
            NameError::NotUtf8 => self.not_utf8,
        }
    }
}

/// [`validate_name`] of `name` keeps its contract (its doc, README
/// § Names): it accepts a name exactly when the name keeps every rule, and
/// refuses one with an error that names a rule the name breaks.
pub(crate) fn name_holds(name: &[u8])
{
    let rules = NameRules::of(name);
    match validate_name(name)
    {
        Ok(()) => assert!(rules.all_kept(), "a name that breaks a rule was accepted"),
        Err(error) =>
        {
            assert!(
                !rules.all_kept(),
                "a name that keeps every rule was refused"
            );
            assert!(rules.names(error), "a name was refused for a rule it keeps");
        }
    }
}

/// [`NameScan::step`] from `scan`, the scan of some bytes, over the
/// character `rest` starts with answers [`name_char`]'s judgement of it, and
/// on a character of width `w` the scan of those bytes and the `w` after
/// them: `w` more bytes, all dots when the bytes were and the character is
/// a `.`.
pub(crate) fn name_step_holds(scan: NameScan, rest: &[u8])
{
    let expected = name_char(rest).map(|width| {
        let character = rest.get(..width).unwrap_or_default();
        let after = NameScan {
            len: scan.len.saturating_add(width),
            dots_only: scan.dots_only && character.iter().all(|&byte| byte == b'.'),
        };
        (after, width)
    });
    assert_eq!(scan.step(rest), expected, "a name's scan stepped wrong");
}

/// [`NameScan::finish`] of the scan of a name refuses an empty name, then
/// one longer than `NAME_MAX`, then `.` and `..` (one or two bytes, all
/// dots), and accepts every other name.
pub(crate) fn name_finish_holds(scan: NameScan)
{
    let expected = if scan.len == 0
    {
        Err(NameError::Empty)
    }
    else if scan.len > NAME_MAX
    {
        Err(NameError::TooLong)
    }
    else if scan.dots_only && matches!(scan.len, 1 | 2)
    {
        Err(NameError::DotOrDotDot)
    }
    else
    {
        Ok(())
    };
    assert_eq!(scan.finish(), expected, "a name's end was misjudged");
}

/// [`name_char`] of `rest` answers the width of the UTF-8 character `rest`
/// starts with, by core's UTF-8 check, when that character is neither
/// `/` nor NUL; refuses `/` and NUL as such; and refuses a start that is
/// no UTF-8 character, an empty `rest` included.
pub(crate) fn name_char_holds(rest: &[u8])
{
    let expected = match (utf8_width(rest), rest.first())
    {
        (None, _) => Err(NameError::NotUtf8),
        (Some(_), Some(&b'/')) => Err(NameError::ContainsSlash),
        (Some(_), Some(&0)) => Err(NameError::ContainsNul),
        (Some(width), _) => Ok(width),
    };
    assert_eq!(name_char(rest), expected, "a character was misjudged");
}

/// What README § Request gate and the fs-driver protocol give an
/// operation: the caps it is sent on, and what a request on one carries.
#[derive(Copy, Clone)]
struct Served
{
    /// Whether a node cap carries the operation.
    node: bool,
    /// Whether an open cap carries it.
    open: bool,
    /// The right the badge must hold, 0 for some right, whichever it is. The
    /// un-badged SEND, which carries an operation neither cap does, holds
    /// none and is asked for none.
    right: u32,
    /// The label bits outside the opcode that carry fields.
    fields: u64,
    /// The least and the most data words.
    words: (usize, usize),
    /// The most capabilities.
    caps: usize,
}

/// The [`Served`] of `opcode`, the label's bits 0..16; `None` for an opcode
/// the protocol does not define.
fn served(opcode: u64) -> Option<Served>
{
    use ipc::fs_labels as fs;
    use ipc::ns_labels as ns;

    /// A name's or a path's length, label bits 16..32.
    const LENGTH: u64 = 0xFFFF_0000;
    /// `FS_CREATE`'s two flags, which `FS_MKDIR`'s decoder refuses.
    const FLAGS: u64 = 0b11 << 32;
    /// A write's append flag.
    const APPEND: u64 = 1 << 32;
    /// `FS_UNMOUNT`'s force flag.
    const FORCE: u64 = 1 << 16;

    let on = |node, open, right| Served {
        node,
        open,
        right,
        fields: 0,
        words: (0, 0),
        caps: 0,
    };
    let node = |right| on(true, false, right);
    let either = |right| on(true, true, right);
    let opened = |right| on(false, true, right);
    let service = on(false, false, 0);
    let words = |least, most, held: Served| Served {
        words: (least, most),
        ..held
    };
    let caps = |caps, held: Served| Served { caps, ..held };
    let fields = |fields, held: Served| Served { fields, ..held };
    // A name of up to 255 bytes; any more words are not a name's.
    let named = |bits, held| fields(bits, words(0, 32, held));
    Some(match opcode
    {
        ns::NS_LOOKUP => fields(LENGTH, words(1, 64, node(rights::LOOKUP))),
        ns::NS_FORWARD => fields(LENGTH, words(1, 64, node(0))),
        ns::NS_STAT => either(rights::STAT),
        ns::NS_READDIR => words(1, 1, node(rights::READDIR)),
        fs::FS_MOUNT => service,
        fs::FS_UNMOUNT => fields(FORCE, service),
        fs::FS_ADD_SESSION_ENDPOINT => caps(2, words(1, 1, service)),
        fs::FS_END_SESSION_ENDPOINT => words(1, 1, service),
        fs::FS_SESSION | fs::FS_OPEN => caps(1, node(0)),
        fs::FS_CLOSE => opened(0),
        fs::FS_READ => words(2, 2, either(rights::READ)),
        fs::FS_READ_MEMORY => words(2, 2, opened(rights::READ)),
        fs::FS_RELEASE_MEMORY => words(1, 1, opened(0)),
        fs::FS_WRITE => fields(LENGTH | APPEND, words(1, 64, either(rights::WRITE))),
        fs::FS_WRITE_MEMORY => fields(APPEND, caps(1, words(3, 3, either(rights::WRITE)))),
        fs::FS_TRUNCATE => words(1, 1, either(rights::WRITE)),
        fs::FS_CREATE => caps(1, named(LENGTH | FLAGS, node(rights::MUTATE_DIR))),
        fs::FS_MKDIR => named(LENGTH | FLAGS, node(rights::MUTATE_DIR)),
        fs::FS_REMOVE | fs::FS_BIND | fs::FS_MKFIFO => named(LENGTH, node(rights::MUTATE_DIR)),
        fs::FS_RENAME => words(2, 64, node(rights::MUTATE_DIR)),
        fs::FS_CONNECT | fs::FS_OPEN_FIFO_WRITE => node(rights::WRITE),
        fs::FS_OPEN_FIFO_READ => node(rights::READ),
        _ => return None,
    })
}

/// A badge's fields as README § Badge shape lays them out.
#[derive(Copy, Clone)]
struct BadgeFields
{
    /// Bits 0..40.
    node: u64,
    /// The defined bits of the rights field, bits 40..48.
    rights: u32,
    /// Bit 48.
    open: bool,
    /// Bit 49.
    session: bool,
    /// Bits 0..40, then bits 50..64 as its bits 40..54.
    id: u64,
}

impl BadgeFields
{
    fn of(badge: u64) -> Self
    {
        // Masked to the eight defined bits, so the cast keeps every bit.
        let rights = ((badge >> 40) & DEFINED_RIGHTS) as u32;
        Self {
            node: badge & LOW_ID_MASK,
            rights,
            open: (badge >> 48) & 1 == 1,
            session: (badge >> 49) & 1 == 1,
            id: (badge & LOW_ID_MASK) | ((badge >> 50) << 40),
        }
    }
}

/// The driver table's decision on a request of `label` on a cap of `badge`,
/// carrying `words` data words and `caps` capabilities, keeps its contract
/// (README § Request gate): it refuses a label with no operation,
/// then a badge of a kind the operation is not sent on (README § Badge
/// shape), then rights that lack the operation's, then a word and a capability count
/// outside the operation's, and otherwise admits the request with the node or
/// the open the badge names and its rights. The badge's kind tests agree with
/// its flags.
pub(crate) fn gate_holds(label: u64, badge: u64, words: usize, caps: usize)
{
    use ipc::gate::{Layout, Refusal};

    let fields = BadgeFields::of(badge);
    let (kind, identity) = match (badge, fields.open, fields.session)
    {
        (0, ..) => (SERVICE, 0),
        (_, false, false) => (NODE, fields.node),
        (_, true, false) => (OPEN, fields.id),
        (_, false, true) => (SESSION_CAP, fields.id),
        _ => (NAMELESS, 0),
    };
    let read = DriverLayout::decode(badge);
    assert_eq!(
        (read.kind, read.identity),
        (kind, identity),
        "a badge was read against its flags"
    );
    let expected = match served(label & 0xFFFF)
    {
        None => Err(Refusal::UnknownLabel),
        Some(row) if (label & !0xFFFF) & !row.fields != 0 => Err(Refusal::UnknownLabel),
        Some(row) =>
        {
            let service = !row.node && !row.open;
            let sent_on = (kind == NODE && row.node)
                || (kind == OPEN && row.open)
                || (kind == SERVICE && service);
            let held = if row.right == 0
            {
                service || fields.rights != 0
            }
            else
            {
                fields.rights & row.right != 0
            };
            if !sent_on
            {
                Err(Refusal::WrongKind)
            }
            else if !held
            {
                Err(Refusal::MissingRight)
            }
            else if words < row.words.0 || words > row.words.1
            {
                Err(Refusal::WordCount)
            }
            else if caps > row.caps
            {
                Err(Refusal::CapCount)
            }
            else
            {
                Ok((identity, fields.rights))
            }
        }
    };
    assert_eq!(
        driver::TABLE
            .admit(label, badge, words, caps)
            .map(|admitted| {
                (
                    admitted.badge.identity,
                    u32::from(admitted.badge.rights.raw()),
                )
            }),
        expected,
        "a request was gated against its label, badge and counts"
    );
    assert_eq!(
        session_id(badge),
        (fields.session && !fields.open).then_some(fields.id),
        "a session badge was read against its flags"
    );
    assert_eq!(is_kind_flagged(badge), fields.open || fields.session);
}

/// The `NS_FORWARD` rights word keeps its contract (README § `NS_FORWARD`)
/// for a request `label` received on a cap of `badge` with `data[0]` `word`.
///
/// [`relay_rights_word`] relays an `NS_LOOKUP` with the badge's rights as
/// the bound and the request's rights as the requested rights (every defined
/// bit for the `0xFFFF` sentinel), an `NS_FORWARD` with its bound narrowed
/// to the badge's rights, and refuses any other label and a word that sets a
/// reserved bit. [`forward_start`] refuses a reserved bit, then mints the
/// addressed node at the badge's rights within the bound and the request
/// when the label carries no path, refusing them empty, and otherwise walks
/// with the badge's rights within the bound, refusing them without
/// `LOOKUP`. So a forward never acts with, or asks for, a right the badge
/// lacks.
pub(crate) fn forward_rights_holds(label: u64, badge: u64, word: u64)
{
    use ipc::ns_labels::{NS_FORWARD, NS_LOOKUP};
    let held = u64::from(BadgeFields::of(badge).rights);
    // Bits 24..32 and 56..64 carry neither mask.
    let reserved = word & 0xFF00_0000_FF00_0000 != 0;
    let requested = word & DEFINED_RIGHTS;
    let bound = (word >> 32) & DEFINED_RIGHTS;
    let relayed = match label & 0xFFFF
    {
        NS_LOOKUP =>
        {
            let asked = if word == 0xFFFF
            {
                DEFINED_RIGHTS
            }
            else
            {
                word & DEFINED_RIGHTS
            };
            Ok(asked | (held << 32))
        }
        NS_FORWARD if !reserved => Ok(requested | ((held & bound) << 32)),
        _ => Err(NsError::NotSupported),
    };
    let rights = NamespaceRights::from_raw(BadgeFields::of(badge).rights);
    assert_eq!(
        relay_rights_word(label, rights, word),
        relayed,
        "a relay asked for, or acted with, other rights than the caller's"
    );
    let acting = held & bound;
    let path_len = (label >> 16) & 0xFFFF;
    let to_raw = |r: NamespaceRights| u64::from(r.raw());
    let started = forward_start(label, rights, word).map(|start| match start
    {
        ForwardStart::Node(minted) => (true, to_raw(minted), 0),
        ForwardStart::Walk { acting, requested } => (false, to_raw(acting), to_raw(requested)),
    });
    let expected = if reserved
    {
        Err(NsError::NotSupported)
    }
    else if path_len == 0
    {
        if acting & requested == 0
        {
            Err(NsError::PermissionDenied)
        }
        else
        {
            Ok((true, acting & requested, 0))
        }
    }
    else if acting & u64::from(rights::LOOKUP) == 0
    {
        Err(NsError::PermissionDenied)
    }
    else
    {
        Ok((false, acting, requested))
    };
    assert_eq!(
        started, expected,
        "an NS_FORWARD started with other rights than its badge's within its word's masks"
    );
}

/// The reply a forwarded walk gives for the upstream reply `upstream` keeps
/// its contract (README § Forwarded entries), for a walk that consumed
/// `skip` components here, at least 1, and forwarded `carried`, from an
/// entry of kind `kind` and size hint `size_hint`.
///
/// A success (label 0) with exactly one cap passes the cap on: with the
/// entry's kind and size hint and consumed `skip` when nothing was carried
/// and the upstream consumed 0; with the upstream's kind (0 to 3), size hint,
/// and `skip` plus its consumed count when that is 1 to `carried`. An error
/// (an `NsError` label) with no cap passes the error on: at component
/// `skip - 1` when nothing was carried and its index is 0, at `skip` plus
/// its index when that is below `carried`. Anything else is `IoError` at
/// component `skip - 1`, with no cap.
pub(crate) fn forward_reply_holds(
    skip: u64,
    carried: u64,
    kind: NodeKind,
    size_hint: u64,
    upstream: &IpcMessage,
)
{
    let walk = ForwardedWalk::of_parts(skip, carried, kind, size_hint);
    let got = walk.composed(upstream);
    let (w0, w1, w2) = (upstream.word(0), upstream.word(1), upstream.word(2));
    let caps = upstream.caps();
    // Tuples, not arrays, so the comparison is word by word: an array's is a
    // memcmp, a loop over its bytes for a proof to unwind.
    let at = |label: u64, index: u64| (label, (index, 0, 0), 1, None);
    let malformed = at(NsError::IoError.as_label(), skip.saturating_sub(1));
    let expected = match (upstream.label, caps)
    {
        (0, &[cap]) if carried == 0 && w2 == 0 => (0, (kind as u64, size_hint, skip), 3, Some(cap)),
        (0, &[cap]) if carried != 0 && (1..=carried).contains(&w2) && w0 <= 3 =>
        {
            (0, (w0, w1, skip.saturating_add(w2)), 3, Some(cap))
        }
        (1..=14, &[]) if carried == 0 && w0 == 0 => at(upstream.label, skip.saturating_sub(1)),
        (1..=14, &[]) if carried != 0 && w0 < carried =>
        {
            at(upstream.label, skip.saturating_add(w0))
        }
        _ => malformed,
    };
    let words = if got.word_count() == 1
    {
        (got.word(0), 0, 0)
    }
    else
    {
        (got.word(0), got.word(1), got.word(2))
    };
    assert_eq!(
        (
            got.label,
            words,
            got.word_count(),
            got.caps().first().copied()
        ),
        expected,
        "a forwarded walk's reply was composed against the contract"
    );
    assert!(
        got.caps().len() <= 1,
        "a forwarded walk's reply carried more than one cap"
    );
}

/// [`forward_reply_holds`] on a walk and an upstream reply read from fuzz
/// words: `shape` gives the walk's `skip` (bits 0..16), `carried` (bits
/// 16..32) and entry kind (bit 32 set for a directory, or a FIFO with bit 35
/// set too; clear for a file, or a socket with bit 35 set), and the upstream's
/// cap count (bits 33..35, at most 3); `cap` is each cap's handle, `label` the
/// upstream's label, and `data` its words 0..3 then the entry's size hint.
pub(crate) fn forward_reply_holds_on(shape: u64, cap: u64, label: u64, data: &[u64])
{
    let max = u64::try_from(MAX_LOOKUP_PATH_LEN).unwrap_or(u64::MAX);
    let skip = (shape & 0xFFFF)
        .checked_rem(max)
        .unwrap_or(0)
        .saturating_add(1);
    let carried = ((shape >> 16) & 0xFFFF)
        .checked_rem(max.saturating_add(1))
        .unwrap_or(0);
    let kind = match ((shape >> 35) & 1, (shape >> 32) & 1)
    {
        (0, 0) => NodeKind::File,
        (0, _) => NodeKind::Dir,
        (_, 0) => NodeKind::Socket,
        _ => NodeKind::Fifo,
    };
    let caps = ((shape >> 33) & 3).min(3);
    let size_hint = data.get(3).copied().unwrap_or(0);
    forward_reply_holds(
        skip,
        carried,
        kind,
        size_hint,
        &upstream_of(label, data, cap, caps),
    );
}

/// An upstream reply of `label`, the first three words of `data`, and
/// `caps` caps of handle `cap`.
fn upstream_of(label: u64, data: &[u64], cap: u64, caps: u64) -> IpcMessage
{
    let mut upstream = IpcMessage::builder(label).words(0, data.get(..3).unwrap_or(data));
    for _ in 0..caps
    {
        upstream = upstream.cap(cap);
    }
    upstream.build()
}

/// The badge encoders keep their contract with the decoders (their docs,
/// README § Badge shape): [`pack`] of a node and rights decodes to the node's
/// low 40 bits and the rights' defined bits, with no kind flag; [`pack_open`]
/// and [`pack_session`] take exactly the non-zero identifiers of up to 54
/// bits, and their badges decode to the identifier and, for an open, its
/// rights, with their own kind flag alone.
pub(crate) fn badge_holds(node: u64, id: u64, rights_raw: u32)
{
    use ipc::gate::Layout;

    let rights = NamespaceRights::from_raw(rights_raw);
    let defined = rights_raw & 0xFF;
    assert_eq!(
        rights.raw(),
        defined,
        "a rights mask kept a bit no right has"
    );
    let node_badge = pack(NodeId::from_raw_truncated(node), rights);
    let (decoded_node, decoded_rights) = unpack(node_badge);
    assert_eq!(
        (decoded_node.raw(), decoded_rights.raw()),
        (node & LOW_ID_MASK, defined),
        "a node badge decoded to another node or rights"
    );
    assert!(
        !is_kind_flagged(node_badge),
        "a node badge carries a kind flag"
    );
    let fits = id != 0 && id >> 54 == 0;
    let open = pack_open(id, rights);
    assert_eq!(
        open.is_some(),
        fits,
        "an open id was packed against its range"
    );
    if let Some(open) = open
    {
        let read = DriverLayout::decode(open);
        assert_eq!(
            (read.kind, read.identity),
            (OPEN, id),
            "an open badge lost its id"
        );
        assert_eq!(
            unpack(open).1.raw(),
            defined,
            "an open badge lost its rights"
        );
        assert_eq!(session_id(open), None, "an open badge read as a session");
    }
    let session = pack_session(id);
    assert_eq!(
        session.is_some(),
        fits,
        "a session id was packed against its range"
    );
    if let Some(session) = session
    {
        assert_eq!(session_id(session), Some(id), "a session badge lost its id");
        assert_eq!(
            DriverLayout::decode(session).kind,
            SESSION_CAP,
            "a session badge read as an open"
        );
        assert!(
            unpack(session).1.is_empty(),
            "a session badge carries rights"
        );
    }
}

/// [`request_path`] of `label` and the data bytes `data` is the
/// `path_len` bytes after the 8-byte rights word, `path_len` the label's
/// bits 16..32, exactly when `path_len` is 1 to [`MAX_LOOKUP_PATH_LEN`] and
/// the data hold that many bytes after the rights word (README
/// § `NS_LOOKUP`).
pub(crate) fn request_path_holds(label: u64, data: &[u8])
{
    let len = usize::try_from((label >> 16) & 0xFFFF).unwrap_or(usize::MAX);
    let fits = (1..=MAX_LOOKUP_PATH_LEN).contains(&len) && data.len() >= len.saturating_add(8);
    match request_path(label, data)
    {
        Some(path) =>
        {
            assert!(fits, "a path past its bounds was taken");
            assert!(
                path.len() == len
                    && data
                        .get(8..)
                        .is_some_and(|rest| rest.as_ptr() == path.as_ptr()),
                "a path was cut from other bytes"
            );
        }
        None => assert!(!fits, "a path inside its bounds was refused"),
    }
}

/// `lookup_path` of an `NS_LOOKUP` request with `label` and the data words
/// `data` keeps its contract (its doc, README § `NS_LOOKUP`): it refuses
/// at component 0 a request whose path [`request_path`] refuses, and
/// otherwise answers the path when [`path_components`] takes it and that
/// check's error when it does not.
pub(crate) fn lookup_path_holds(label: u64, data: &[u64])
{
    let data = data.get(..MSG_DATA_WORDS_MAX).unwrap_or(data);
    let message = IpcMessage::builder(label).words(0, data).build();
    let bytes = message.data_bytes();
    request_path_holds(label, bytes);
    let expected = request_path(label, bytes).map_or(
        Err(WalkError {
            error: NsError::InvalidName,
            component: 0,
        }),
        |path| {
            components_holds(path);
            path_components(path).map(|()| path)
        },
    );
    let decoded = lookup_path(label, bytes);
    assert_eq!(
        decoded.map(<[u8]>::as_ptr),
        expected.map(<[u8]>::as_ptr),
        "a lookup's path was misjudged"
    );
}

/// [`path_components`] of `path` refuses, at its index, the first component
/// (split at each `/`) that [`validate_name`], its step, refuses, and takes
/// the path when every component passes. [`name_holds`] holds the step to
/// its own contract.
pub(crate) fn components_holds(path: &[u8])
{
    let mut expected = Ok(());
    let mut component = 0u64;
    let mut start = 0;
    // The components are the runs between the path's ends and its `/`s.
    for end in 0..=path.len()
    {
        if end < path.len() && path.get(end) != Some(&b'/')
        {
            continue;
        }
        let name = path.get(start..end).unwrap_or_default();
        if validate_name(name).is_err()
        {
            expected = Err(WalkError {
                error: NsError::InvalidName,
                component,
            });
            break;
        }
        component = component.saturating_add(1);
        start = end.saturating_add(1);
    }
    assert_eq!(
        path_components(path),
        expected,
        "a lookup's components were misjudged"
    );
}

/// [`PathScan::step`] from `scan` over the character `rest` starts with:
/// a `/` ends the component, whose name [`NameScan::finish`] judges, and
/// starts the next one's name; any other character steps the component's
/// name as [`NameScan::step`] does. A refusal is `InvalidName` at the
/// component.
pub(crate) fn path_step_holds(scan: PathScan, rest: &[u8])
{
    let at = |_| WalkError {
        error: NsError::InvalidName,
        component: scan.component,
    };
    let expected = if rest.first() == Some(&b'/')
    {
        scan.name.finish().map_err(at).map(|()| {
            let next = PathScan {
                component: scan.component.saturating_add(1),
                name: NameScan::START,
            };
            (next, 1)
        })
    }
    else
    {
        scan.name.step(rest).map_err(at).map(|(name, width)| {
            let next = PathScan {
                component: scan.component,
                name,
            };
            (next, width)
        })
    };
    assert_eq!(scan.step(rest), expected, "a path's scan stepped wrong");
}

/// [`PathScan::finish`] judges the last component's name as
/// [`NameScan::finish`] does, a refusal being `InvalidName` at the
/// component.
pub(crate) fn path_finish_holds(scan: PathScan)
{
    let expected = scan.name.finish().map_err(|_| WalkError {
        error: NsError::InvalidName,
        component: scan.component,
    });
    assert_eq!(scan.finish(), expected, "a path's end was misjudged");
}

/// The components of `path` a client walks, the empty ones skipped.
fn components(path: &[u8]) -> impl Iterator<Item = &[u8]>
{
    path.split(|&byte| byte == b'/')
        .filter(|component| !component.is_empty())
}

/// A client's walk of `path` keeps its contract (README § `NS_LOOKUP`, The
/// client's walk; [`PathWalk`]'s docs) against the replies `replies`, read
/// in pairs of a consumed count and a kind, each the reply to the walk's next
/// request: each request carries the next components joined by single `/`,
/// as many whole ones as fit [`MAX_LOOKUP_PATH_LEN`] bytes; a reply whose
/// count is zero or more than its request carried is refused and leaves the
/// walk where it was; any other advances the walk past exactly that many
/// components, and is refused when components remain after an entry that is
/// not a directory.
pub(crate) fn walk_holds(path: &[u8], replies: &[u64])
{
    let mut walk = PathWalk::new(path);
    let mut consumed = 0usize;
    for &[count, kind] in replies.as_chunks::<2>().0
    {
        assert!(
            walk.components().eq(components(path).skip(consumed)),
            "the walk holds other components than the path's unconsumed ones"
        );
        let Some(request) = walk.request()
        else
        {
            let next = components(path).nth(consumed);
            assert!(
                next.is_none_or(|name| name.len() > MAX_LOOKUP_PATH_LEN),
                "a walk with a component that fits a request made none"
            );
            return;
        };
        request_holds(path, consumed, &request);
        let carried = request.components();
        consumed_holds(count, carried);
        let before = walk;
        let result = walk.advance(&request, count, kind);
        if count == 0 || count > carried
        {
            assert_eq!(result, Err(StepError::ConsumedOutOfRange));
            assert!(
                walk.components().eq(before.components()),
                "a refused reply moved the walk"
            );
            continue;
        }
        consumed = consumed.saturating_add(usize::try_from(count).unwrap_or(usize::MAX));
        let remains = components(path).nth(consumed).is_some();
        let expected = if remains && kind != NodeKind::Dir as u64
        {
            Err(StepError::NotADirectory)
        }
        else
        {
            Ok(())
        };
        assert_eq!(result, expected, "a reply's kind was misjudged");
        stop_holds(&walk, kind);
    }
}

/// The error of a reply of the nonzero `label` with `words` and no cap: the
/// label's; for the request gate's refusal, whose one word is a reason from 1 to
/// 5 (docs/ipc-design.md § Refusal reply), `PermissionDenied` for the reason 3,
/// a missing right, and `NotSupported` for another; `IoError` for any other.
fn refused(label: u64, words: &[u64]) -> NsError
{
    match (label, words)
    {
        (ipc::gate::REQUEST_REFUSED, [3]) => NsError::PermissionDenied,
        (ipc::gate::REQUEST_REFUSED, [1 | 2 | 4 | 5]) => NsError::NotSupported,
        _ => NsError::from_label(label).unwrap_or(NsError::IoError),
    }
}

/// [`decode_reply`] on a reply of `label`, `words` and `caps` to a request of
/// `carried` components (README § `NS_LOOKUP`): a success is its kind, size
/// hint, consumed count and cap exactly when it carries those three words and
/// one cap, the kind is one of the four and the count is 1 to `carried`; a
/// refusal without a cap is its error ([`refused`]); anything else is `IoError`.
pub(crate) fn lookup_reply_holds(label: u64, words: &[u64], caps: &[u64], carried: u64)
{
    let expected = match (label, words, caps)
    {
        (0, &[kind @ 0..=3, size, consumed], &[cap]) if consumed >= 1 && consumed <= carried =>
        {
            let kind = match kind
            {
                0 => NodeKind::File,
                1 => NodeKind::Dir,
                2 => NodeKind::Socket,
                _ => NodeKind::Fifo,
            };
            Ok(LookupReply {
                reached: Reached { cap, kind, size },
                consumed,
            })
        }
        (1.., _, []) => Err(refused(label, words)),
        _ => Err(NsError::IoError),
    };
    assert_eq!(
        decode_reply(label, words, caps, carried),
        expected,
        "a lookup's reply was misjudged"
    );
}

/// The kind whose wire value README § `NS_LOOKUP` gives as `word`.
fn kind_of(word: u64) -> Option<NodeKind>
{
    match word
    {
        0 => Some(NodeKind::File),
        1 => Some(NodeKind::Dir),
        2 => Some(NodeKind::Socket),
        3 => Some(NodeKind::Fifo),
        _ => None,
    }
}

/// [`readdir_reply`] on a reply of `label`, the data bytes `data` and `caps`
/// (README § `NS_READDIR`): without a cap, a success is the entry its two
/// words and its name give, when the kind is one of the four, the name is 1 to
/// 255 bytes, and the data is the words the name fills and no more;
/// `END_OF_DIR` is the end; another label is its error. Anything else is
/// `IoError`.
pub(crate) fn readdir_reply_holds(label: u64, data: &[u8], caps: &[u64])
{
    let word = |at: usize| {
        data.iter()
            .skip(at)
            .take(8)
            .rev()
            .fold(0u64, |word, &byte| (word << 8) | u64::from(byte))
    };
    // The name's bytes, and the words' bytes after the two leading words; a
    // name of another length than the protocol allows takes none of either.
    let filled = data.get(16..).unwrap_or_default();
    let name = usize::try_from(word(8))
        .ok()
        .filter(|len| (1..=NAME_MAX).contains(len))
        .and_then(|len| filled.get(..len))
        .filter(|name| {
            let (words, cut) = filled.as_chunks::<8>();
            cut.is_empty() && name.chunks(8).count() == words.len()
        });
    let expected = match (label, caps)
    {
        (_, [_, ..]) => Err(NsError::IoError),
        (0, []) => match (kind_of(word(0)), name)
        {
            (Some(kind), Some(name)) => Ok(Some(DirEntry { kind, name })),
            _ => Err(NsError::IoError),
        },
        (6, []) => Ok(None),
        (_, []) if data.len() == 8 => Err(refused(label, &[word(0)])),
        (_, []) => Err(refused(label, &[])),
    };
    assert_eq!(
        readdir_reply(label, data, caps),
        expected,
        "a listing's reply was misjudged"
    );
}

/// [`remint_reply`] on a reply of `label`, `words` and `caps` (README
/// § `NS_FORWARD`, step 2): a success is its cap exactly when it carries that
/// one and three zero words; a refusal without a cap is its label's error;
/// anything else is `IoError`.
pub(crate) fn remint_reply_holds(label: u64, words: &[u64], caps: &[u64])
{
    let minted = label == 0 && words.len() == 3 && words.iter().all(|&word| word == 0);
    let expected = match caps
    {
        &[cap] if minted => Ok(cap),
        [] if label != 0 => Err(refused(label, words)),
        _ => Err(NsError::IoError),
    };
    assert_eq!(
        remint_reply(label, words, caps),
        expected,
        "a re-mint's reply was misjudged"
    );
}

/// [`stat_reply`] on a reply of `label`, `words` and `caps` (README
/// § `NS_STAT`): without a cap, a success is the three words it carries when
/// the kind is one of the four; another label is its error. Anything else is
/// `IoError`.
pub(crate) fn stat_reply_holds(label: u64, words: &[u64], caps: &[u64])
{
    let expected = match (label, words, caps)
    {
        (0, &[size, mtime_us, kind], []) => kind_of(kind)
            .map(|kind| NodeStat {
                size,
                mtime_us,
                kind,
            })
            .ok_or(NsError::IoError),
        (1.., _, []) => Err(refused(label, words)),
        _ => Err(NsError::IoError),
    };
    assert_eq!(
        stat_reply(label, words, caps),
        expected,
        "a stat's reply was misjudged"
    );
}

/// [`consumed_in_range`] takes a reply's count `consumed` exactly when it
/// is 1 to `carried`, the request's component count.
pub(crate) fn consumed_holds(consumed: u64, carried: u64)
{
    let expected = if (1..=carried).contains(&consumed)
    {
        Ok(())
    }
    else
    {
        Err(StepError::ConsumedOutOfRange)
    };
    assert_eq!(
        consumed_in_range(consumed, carried),
        expected,
        "a reply's count was misjudged"
    );
}

/// [`PathWalk::may_stop_at`] refuses an entry of `kind` other than a
/// directory when the walk has components left, and takes every other.
pub(crate) fn stop_holds(walk: &PathWalk<'_>, kind: u64)
{
    let remains = walk.components().next().is_some();
    let expected = if remains && kind != NodeKind::Dir as u64
    {
        Err(StepError::NotADirectory)
    }
    else
    {
        Ok(())
    };
    assert_eq!(
        walk.may_stop_at(kind),
        expected,
        "a reply's kind was misjudged"
    );
}

/// The request a walk of `path` makes after `consumed` components carries
/// the next ones joined by single `/`, as many as fit
/// [`MAX_LOOKUP_PATH_LEN`] bytes, and at least one, and its label is
/// `NS_LOOKUP` with its path's length in bits 16..32.
fn request_holds(path: &[u8], consumed: usize, request: &crate::client::LookupRequest)
{
    let sent = request.path();
    let carried = usize::try_from(request.components()).unwrap_or(usize::MAX);
    assert!(carried >= 1, "a request carries no component");
    assert!(
        sent.len() <= MAX_LOOKUP_PATH_LEN,
        "a request's path is too long"
    );
    assert!(
        sent.split(|&byte| byte == b'/')
            .eq(components(path).skip(consumed).take(carried)),
        "a request carries other components than the walk's next ones"
    );
    if let Some(next) = components(path).nth(consumed.saturating_add(carried))
    {
        assert!(
            sent.len().saturating_add(1).saturating_add(next.len()) > MAX_LOOKUP_PATH_LEN,
            "a request left out a component that fits"
        );
    }
    let len = u64::try_from(sent.len()).unwrap_or(u64::MAX);
    assert_eq!(
        request.label(),
        ipc::ns_labels::NS_LOOKUP | (len << 16),
        "a request's label names another length"
    );
}
