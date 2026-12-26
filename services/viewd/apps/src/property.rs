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
//! store gives, a file's and its tree file's, which a client of the store
//! can have written, through [`FileCheck`]. Each check states the contract from
//! services/viewd/docs/apps.md by its own reading of the label, the badge
//! and the bytes, never through the code it checks, save that a file's line
//! is the one `objsig::app::tree::tree_root` and SHA-512 give it, and its
//! tree file the one `objsig::app::tree::stored::write` gives, as the packer
//! writes them.

use alloc::vec::Vec;

use ipc::{IpcMessage, fs_errors, fs_labels as fs, ns_labels as ns};
use namespace_protocol::NodeOp;
use namespace_protocol::driver::TABLE;
use objsig::app::tree::{self, BLOCK_LEN, Geometry, stored};
use objsig::app::{Line, LineRole};
use syscall_abi::MSG_DATA_WORDS_MAX;

use crate::{
    Action, AppNode, Fault, FileCheck, FileLine, HeapCache, Held, NODE_BITS, Sha512Tree, Walk,
    action,
};

/// The most words an input is read as: a label, a badge, and the data words
/// a message carries.
const MAX_WORDS: usize = 2 + MSG_DATA_WORDS_MAX;

/// The labels of the operations that change a tree or the mounts, and of
/// the socket and FIFO operations, which no app tree has a node for:
/// `action` refuses each whatever rights the cap carries, though the gate
/// admits some on an app cap (`FS_OPEN_FIFO_READ` needs only `READ`).
const CHANGES: [u64; 16] = [
    fs::FS_CREATE,
    fs::FS_MKDIR,
    fs::FS_REMOVE,
    fs::FS_RENAME,
    fs::FS_WRITE,
    fs::FS_WRITE_MEMORY,
    fs::FS_TRUNCATE,
    fs::FS_MOUNT,
    fs::FS_UNMOUNT,
    fs::FS_ADD_SESSION_ENDPOINT,
    fs::FS_END_SESSION_ENDPOINT,
    fs::FS_BIND,
    fs::FS_CONNECT,
    fs::FS_MKFIFO,
    fs::FS_OPEN_FIFO_READ,
    fs::FS_OPEN_FIFO_WRITE,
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
        ns::NS_LOOKUP => Some(Action::Namespace(NodeOp::Lookup)),
        ns::NS_STAT => Some(Action::Namespace(NodeOp::Stat)),
        ns::NS_READDIR => Some(Action::Namespace(NodeOp::Readdir)),
        ns::NS_FORWARD => Some(Action::Namespace(NodeOp::Forward)),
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

/// The top byte of a `shape` that makes a file of two levels of nodes.
const TWO_LEVELS: u64 = 0x5A;

/// The most blocks of a file whose every block a check after a change reads;
/// of a longer file it reads the blocks [`picked`] names.
const ALL_READ: u64 = 4;

/// A file of the bytes of `input` repeated, 1 to 4 blocks long, or, when
/// `shape`'s top byte is [`TWO_LEVELS`], 65 or 66 blocks long, a tree of
/// two levels; data or program by `shape`'s bit 62, with the tree file the
/// packer writes for it: as sealed, every block checks; with the file's byte
/// `at` picks changed, that block alone is refused `Hash`; with the tree
/// file's byte `at` picks changed in a node, the blocks under that node are
/// refused `Tree` (the open, for the top node) and the others check, and a
/// change in a node's padding changes nothing; a tree file a byte short is
/// refused at the open. After a change, a file of two levels has the blocks
/// [`picked`] names read, each a block whose answer a change can move, so
/// that an execution hashes the 65 blocks four times rather than six.
fn file_holds(shape: u64, at: u64, input: &[u8])
{
    let block = BLOCK_LEN as u64;
    let length = if shape >> 56 == TWO_LEVELS
    {
        // Past the 64 blocks one node holds the hashes of.
        shape
            .checked_rem(block.saturating_mul(2))
            .unwrap_or(0)
            .saturating_add(block.saturating_mul(64))
            .saturating_add(1)
    }
    else
    {
        shape
            .checked_rem(block.saturating_mul(ALL_READ))
            .unwrap_or(0)
            .saturating_add(1)
    };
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
        tree: Line::has_tree(length).then(|| tree::tree_root(&file).unwrap_or([0; 64])),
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
    let tree = stored_tree(&file, &geometry);
    let blocks = geometry.blocks();
    // Where one node's blocks end and the next node's start.
    let seams: Vec<u64> = (1..blocks)
        .filter(|i| stored::path_node(*i, 0) != stored::path_node(i.saturating_sub(1), 0))
        .collect();
    let read = |index: u64| picked(index, blocks, &seams);
    let sealed = run(&line, &file, &tree, &read);
    assert!(
        sealed.as_ref().is_ok_and(|r| {
            r.len() as u64 == (0..blocks).filter(|i| read(*i)).count() as u64
                && r.iter().all(|(_, r)| r.is_ok())
        }),
        "a sealed file refused: {sealed:?}"
    );
    // A byte of the file changed: its block alone refused.
    let byte = usize::try_from(at.checked_rem(length).unwrap_or(0)).unwrap_or(0);
    let mut changed = file.clone();
    if let Some(b) = changed.get_mut(byte)
    {
        *b ^= 1;
    }
    let hit = (byte / BLOCK_LEN) as u64;
    let read = |index: u64| picked(index, blocks, &[hit]);
    let results = run(&line, &changed, &tree, &read).unwrap_or_default();
    assert_eq!(
        results.len() as u64,
        (0..blocks).filter(|i| read(*i)).count() as u64
    );
    for (index, result) in &results
    {
        let want = if *index == hit
        {
            Err(Fault::Hash)
        }
        else
        {
            Ok(())
        };
        assert_eq!(*result, want, "block {index} with byte {byte} changed");
    }
    if !tree.is_empty()
    {
        tree_damage_holds(&line, &file, &tree, &geometry, at);
    }
}

/// The checks of [`file_holds`] on `tree`, the tree file of `file` of
/// `geometry` under `line`, with its byte `at` picks changed, and a byte
/// short.
fn tree_damage_holds(line: &FileLine, file: &[u8], tree: &[u8], geometry: &Geometry, at: u64)
{
    // A byte of the tree file changed: read by its reading of the layout,
    // the top node first, each node a block, levels top down.
    let tree_byte = usize::try_from(at.checked_rem(tree.len() as u64).unwrap_or(0)).unwrap_or(0);
    let mut damaged = tree.to_vec();
    if let Some(b) = damaged.get_mut(tree_byte)
    {
        *b ^= 1;
    }
    let place = node_of(geometry, tree_byte);
    assert!(place.is_some(), "byte {tree_byte} past the tree file");
    let (level, node, used) = place.unwrap_or((0, 0, false));
    let blocks = geometry.blocks();
    // The first and the last block under the node.
    let under: Vec<u64> = (0..blocks)
        .filter(|i| stored::path_node(*i, level) == node)
        .collect();
    let edges = [
        under.first().copied().unwrap_or(0),
        under.last().copied().unwrap_or(0),
    ];
    let read = |index: u64| picked(index, blocks, &edges);
    match run(line, file, &damaged, &read)
    {
        Err(fault) =>
        {
            assert!(
                used && level.saturating_add(1) == geometry.levels(),
                "the open refused {fault:?}"
            );
            assert_eq!(fault, Fault::Tree);
        }
        Ok(results) =>
        {
            assert_eq!(
                results.len() as u64,
                (0..blocks).filter(|i| read(*i)).count() as u64
            );
            for (index, result) in &results
            {
                let under = used && stored::path_node(*index, level) == node;
                let want = if under { Err(Fault::Tree) } else { Ok(()) };
                assert_eq!(
                    *result, want,
                    "block {index}, tree byte {tree_byte} changed"
                );
            }
        }
    }
    let short = tree.get(..tree.len().saturating_sub(1)).unwrap_or_default();
    assert_eq!(run(line, file, short, &|_| true), Err(Fault::Tree));
}

/// Whether a check after a change reads block `index` of a file of
/// `blocks`: every block of a file of [`ALL_READ`] blocks or fewer; of a
/// longer one the first, the last, and each of `edges` and the blocks beside
/// it, where a change's answer starts and ends.
fn picked(index: u64, blocks: u64, edges: &[u64]) -> bool
{
    blocks <= ALL_READ
        || index == 0
        || index.saturating_add(1) == blocks
        || edges.iter().any(|edge| index.abs_diff(*edge) <= 1)
}

/// The tree file of `file` of `geometry`, as the packer writes it; empty
/// for a file of one block.
fn stored_tree(file: &[u8], geometry: &Geometry) -> Vec<u8>
{
    let len = stored::file_len(geometry).unwrap_or(0);
    let mut tree = alloc::vec![0; usize::try_from(len).unwrap_or(0)];
    assert_eq!(stored::write(file, &mut tree), Ok(()));
    tree
}

/// The level and the index of the node whose block of the tree file holds
/// `byte`, and whether the byte is one of its hashes rather than its
/// padding, by the layout's reading: the levels from the top down, each
/// level's nodes in order, a block a node, a node of a level `k` holding
/// 64 hashes of level `k` but the last, which holds what is left.
fn node_of(geometry: &Geometry, byte: usize) -> Option<(u32, u64, bool)>
{
    let mut block = u64::try_from(byte / BLOCK_LEN).ok()?;
    let mut level = geometry.levels();
    while let Some(below) = level.checked_sub(1)
    {
        level = below;
        let nodes = geometry.count(level.saturating_add(1));
        if block < nodes
        {
            let hashes = geometry
                .count(level)
                .saturating_sub(block.saturating_mul(64))
                .min(64);
            let used = u64::try_from(byte % BLOCK_LEN).ok()? < hashes.saturating_mul(64);
            return Some((level, block, used));
        }
        block = block.saturating_sub(nodes);
    }
    None
}

/// Each block a check read, by its index, with its answer.
type Answers = Vec<(u64, Result<(), Fault>)>;

/// Open `file` against `line` with `tree` its tree file, then check each
/// block `read` takes, in order, as the view service reads them: each such
/// block's index and fault, or the open's.
fn run(
    line: &FileLine,
    file: &[u8],
    tree: &[u8],
    read: &dyn Fn(u64) -> bool,
) -> Result<Answers, Fault>
{
    let mut check = FileCheck::new(line)?;
    let mut cache = HeapCache::default();
    cache.reserve(check.levels())?;
    let mut scratch = [0u8; BLOCK_LEN];
    let mut walk = Walk {
        hash: &Sha512Tree,
        cache: &mut cache,
        read: |offset: u64, out: &mut [u8]| {
            let at = usize::try_from(offset).map_err(|_| Fault::Tree)?;
            let bytes = tree
                .get(at..at.saturating_add(out.len()))
                .ok_or(Fault::Tree)?;
            out.copy_from_slice(bytes);
            Ok(())
        },
        scratch: &mut scratch,
    };
    check.open(&mut walk, tree.len() as u64)?;
    Ok((0u64..)
        .zip(file.chunks(BLOCK_LEN))
        .filter(|(index, _)| read(*index))
        .map(|(index, block)| {
            // A checked block that is not the bytes read for it answers
            // `Memory`, a fault no caller's check expects.
            let fault = check.block(&mut walk, index, block).and_then(|checked| {
                if checked.bytes().as_ptr() == block.as_ptr()
                    && checked.bytes().len() == block.len()
                {
                    Ok(())
                }
                else
                {
                    Err(Fault::Memory)
                }
            });
            (index, fault)
        })
        .collect())
}
