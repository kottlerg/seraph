// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/apps/src/property.rs

//! The contract of this crate's handling of hostile input as one property
//! over any input, [`viewd_apps_holds`], which the fuzz target `viewd-apps`
//! (`xtask/fuzz/targets`) drives, the replay test of the checked-in inputs
//! under `fuzz/viewd-apps/` runs on every `cargo xtask test`, and the proofs
//! of `serve.rs`, `check.rs` and `node.rs` check on every input up to their
//! bounds (docs/testing.md § Fuzzing, § Bounded verification).
//!
//! A client's request reaches the app-tree endpoint through the fs-driver
//! request gate (`namespace_protocol::driver::TABLE`) and [`action`]; its
//! badge's node id through [`AppNode::unpack`]; and the bytes a read of the
//! store gives, which a client of the store can have written, through
//! [`FileCheck`] and [`leaf_check`]. Each check states the contract from
//! services/viewd/docs/apps.md by its own reading of the label, the badge
//! and the bytes, never through the code it checks, save that a file's line
//! is the one `objsig::app::tree::tree_root` and SHA-512 give it, as the
//! packer writes it.

use alloc::vec::Vec;

use ipc::{IpcMessage, fs_errors, fs_labels as fs, ns_labels as ns};
use namespace_protocol::driver::TABLE;
use objsig::app::tree::{self, BLOCK_LEN, Geometry};
use objsig::app::{Line, LineRole};
use syscall_abi::MSG_DATA_WORDS_MAX;

use crate::{Action, AppNode, Fault, FileCheck, FileLine, Held, NODE_BITS, action, leaf_check};

/// The most words an input is read as: a label, a badge, and the data words
/// a message carries.
const MAX_WORDS: usize = 2 + MSG_DATA_WORDS_MAX;

/// The labels of the operations that change a tree or the mounts.
const CHANGES: [u64; 9] = [
    fs::FS_CREATE,
    fs::FS_MKDIR,
    fs::FS_REMOVE,
    fs::FS_RENAME,
    fs::FS_WRITE,
    fs::FS_WRITE_MEMORY,
    fs::FS_TRUNCATE,
    fs::FS_MOUNT,
    fs::FS_UNMOUNT,
];

/// Check the contract on `input`, read as up to [`MAX_WORDS`] little-endian
/// words, a last partial word zero-padded: a label, a badge, then the data
/// words of a request; the badge as a node id; and the input's bytes,
/// repeated, as a file the store holds.
///
/// # Panics
///
/// When the crate breaks its contract on `input`: a defect of the crate.
pub fn viewd_apps_holds(input: &[u8])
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
    request_holds(label, badge, data);
    node_holds(badge);
    file_holds(data.first().copied().unwrap_or(0), label, input);
}

/// A request of `label`, `badge` and the data words `data` the gate
/// admits: a change is refused `PERMISSION_DENIED` on every cap, nothing is
/// served on the un-badged SEND, and each read is served only on the cap
/// services/viewd/docs/apps.md § Requests gives it.
fn request_holds(label: u64, badge: u64, data: &[u64])
{
    let mut msg = IpcMessage::builder(label).words(0, data).build();
    msg.badge = badge;
    // No capability is carried, so the gate deletes none.
    let Ok(admitted) = ipc::gate::gate(&TABLE, &msg)
    else
    {
        return;
    };
    let opcode = label & 0xFFFF;
    // README § Badge shape of the namespace protocol: no badge is the
    // service SEND, bits 48 and 49 clear a node cap, bit 48 alone an open
    // cap; the gate admits no other kind.
    let held = match (badge, (badge >> 48) & 0b11)
    {
        (0, _) => Held::Service,
        (_, 0) => Held::Node,
        _ => Held::Open,
    };
    let act = action(admitted.op(), held);
    if CHANGES.contains(&opcode)
    {
        assert_eq!(
            act,
            Action::Refuse(fs_errors::PERMISSION_DENIED),
            "{label:#x}"
        );
        return;
    }
    if held == Held::Service
    {
        assert_eq!(act, Action::Refuse(fs_errors::UNKNOWN_OPCODE), "{label:#x}");
        return;
    }
    let on_node = |served: Action| {
        if held == Held::Node
        {
            served
        }
        else
        {
            Action::Refuse(fs_errors::INVALID_BADGE)
        }
    };
    let on_open = |served: Action| {
        if held == Held::Open
        {
            served
        }
        else
        {
            Action::Refuse(fs_errors::INVALID_BADGE)
        }
    };
    let wanted = match opcode
    {
        ns::NS_LOOKUP | ns::NS_STAT | ns::NS_READDIR | ns::NS_FORWARD => Some(Action::Namespace),
        fs::FS_SESSION => Some(on_node(Action::Session)),
        fs::FS_OPEN => Some(on_node(Action::Open)),
        fs::FS_READ => Some(Action::Read),
        fs::FS_READ_MEMORY => Some(on_open(Action::ReadMemory)),
        fs::FS_RELEASE_MEMORY => Some(on_open(Action::ReleaseMemory)),
        fs::FS_CLOSE => Some(on_open(Action::Close)),
        _ => None,
    };
    assert_eq!(Some(act), wanted, "{label:#x} on {held:?}");
}

/// The node id in the low 40 bits of `badge`: one [`AppNode::unpack`] reads
/// packs back to itself, and one it refuses names no app (the bits above
/// [`NODE_BITS`] are 0) or one past those an id holds.
fn node_holds(badge: u64)
{
    let raw = badge & namespace_protocol::NODE_ID_MASK;
    match AppNode::unpack(raw)
    {
        Some(node) =>
        {
            assert_eq!(node.pack(), Some(raw));
            assert_eq!(raw >> NODE_BITS, (node.app as u64).wrapping_add(1));
        }
        None => assert_eq!(raw >> NODE_BITS, 0, "{raw:#x}"),
    }
}

/// A file of the bytes of `input` repeated, 1 to 4 blocks long (1 to 66
/// when `shape`'s top bit is set, a tree of two levels), data or program by
/// `shape`'s bit 62: as sealed, it checks and gives one leaf a block, each
/// block checks against its leaf; with the byte `at` picks changed, the
/// file does not check and the changed block not against its leaf; a block
/// short does not check.
fn file_holds(shape: u64, at: u64, input: &[u8])
{
    let blocks: u64 = if shape >> 63 == 1 { 66 } else { 4 };
    let length = shape
        .checked_rem(blocks.saturating_mul(BLOCK_LEN as u64))
        .unwrap_or(0)
        .saturating_add(1);
    let len = usize::try_from(length).unwrap_or(0);
    let file: Vec<u8> = if input.is_empty()
    {
        alloc::vec![0; len]
    }
    else
    {
        input.iter().copied().cycle().take(len).collect()
    };
    let role = if (shape >> 62) & 1 == 1
    {
        LineRole::Program
    }
    else
    {
        LineRole::Data
    };
    let line = FileLine {
        path: b"f".to_vec(),
        role,
        length,
        digest: crypto::sha512(&file),
        tree: Line::has_tree(role, length).then(|| tree::tree_root(&file).unwrap_or([0; 64])),
    };
    let geometry = Geometry::new(length);
    assert!(
        geometry.is_some(),
        "no geometry for a file of {length} bytes"
    );
    let Some(geometry) = geometry
    else
    {
        return;
    };
    let leaves = run(&line, &file);
    assert!(leaves.is_ok(), "a sealed file refused: {leaves:?}");
    let leaves = leaves.unwrap_or_default();
    assert_eq!(leaves.len() as u64, geometry.blocks());
    for (index, (block, leaf)) in file.chunks(BLOCK_LEN).zip(&leaves).enumerate()
    {
        let checked = leaf_check(&geometry, index as u64, leaf, &line.digest, block);
        assert_eq!(checked.map(|c| c.bytes().as_ptr()), Ok(block.as_ptr()));
    }
    let byte = usize::try_from(at.checked_rem(length).unwrap_or(0)).unwrap_or(0);
    let mut changed = file.clone();
    if let Some(b) = changed.get_mut(byte)
    {
        *b ^= 1;
    }
    assert_eq!(run(&line, &changed), Err(Fault::Hash));
    let index = byte / BLOCK_LEN;
    let block = changed.chunks(BLOCK_LEN).nth(index).unwrap_or_default();
    let kept = leaves.get(index).copied().unwrap_or([0; 64]);
    assert_eq!(
        leaf_check(&geometry, index as u64, &kept, &line.digest, block).map(|_| ()),
        Err(Fault::Hash)
    );
    assert_eq!(
        run(&line, file.get(..len.saturating_sub(1)).unwrap_or_default()),
        Err(Fault::Length)
    );
}

/// The file `file` checked against `line` block by block, as the view
/// service reads it: the leaves, or the fault.
fn run(line: &FileLine, file: &[u8]) -> Result<Vec<[u8; 64]>, Fault>
{
    let mut check = FileCheck::new(line);
    let mut leaves = Vec::new();
    let mut rest = file;
    while let Some(len) = check.next_len()
    {
        let (block, after) = rest.split_at(len.min(rest.len()));
        leaves.push(check.take(block)?);
        rest = after;
    }
    check.finish()?;
    Ok(leaves)
}
