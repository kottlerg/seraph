// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/memmgr/free-pool/src/aa.rs

//! AA trees in arena slots: ordered indices whose nodes are the slots of what
//! they order, so a tree takes no slot of its own. A process's regions are one,
//! ordered by base address ([`crate::RegionNode`];
//! services/memmgr/docs/memory-pool.md § Per-Process Tracking).
//!
//! An AA tree is a balanced binary search tree whose shape one level per node
//! sets: a leaf is at level 1, a left child one level below its parent, a right
//! child at its parent's level or one below, and a right grandchild below its
//! grandparent. A tree of n nodes is then at most `2 * log2(n + 1)` deep, so a
//! lookup, an insert and a removal each visit O(log n) nodes whatever order the
//! keys arrive in. Nodes are ordered by key, then by slot index, so two nodes
//! may share a key.
//!
//! A payload takes part through [`AaNode`]: where it keeps its level, and which
//! of its children the slot's `next` link holds, the other being in its
//! payload. The functions take a tree by its root and return the root it has
//! after a change, which the tree's owner stores. Every change is the owner's
//! to serialise; a reader that holds the owner's lock shared reads a tree no
//! one changes meanwhile.

use crate::arena::{Arena, NODE_NULL, Node, NodeIdx, Slot, SlotStore};

/// A payload that is a node of an AA tree: its key, its level, and its two
/// children, one of which its slot's `next` link may hold.
pub trait AaNode: Copy
{
    /// The node of this kind `node` holds, if it holds one.
    fn of(node: &Node) -> Option<Self>;

    /// This node as a slot payload.
    fn into_node(self) -> Node;

    /// The key the tree orders the node by, before its slot index.
    fn key(&self) -> u64;

    /// The node's level: at least 1 in a tree.
    fn level(&self) -> u64;

    /// Set the node's level.
    fn set_level(&mut self, level: u64);

    /// The node's left and right children, given its slot's `next` link;
    /// [`NODE_NULL`] for none.
    fn children(&self, next: NodeIdx) -> (NodeIdx, NodeIdx);

    /// Set the node's children, given its slot's `next` link, returning the
    /// link the slot is to hold: the child it keeps there, or `next` as it is
    /// for a payload that holds both children itself.
    fn set_children(&mut self, left: NodeIdx, right: NodeIdx, next: NodeIdx) -> NodeIdx;
}

/// The deepest path from a root the operations record. A tree of n nodes is
/// at most `2 * log2(n + 1)` deep, and the arena holds fewer than `2^58` slots
/// of 64 bytes in a 64-bit address space, so no tree is deeper than 116.
pub const PATH_MAX: usize = 128;

// The bound above: 2 * log2 of the slots a 64-bit address space holds.
const _: () =
    assert!(2 * (u64::BITS - crate::arena::SLOT_SIZE.trailing_zeros()) as usize <= PATH_MAX);

/// The child of a node a path goes on to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side
{
    Left,
    Right,
}

/// A path from a root: the nodes passed, and for each the side the path
/// leaves it by.
pub struct Path
{
    nodes: [NodeIdx; PATH_MAX],
    right: u128,
    len: usize,
}

// One direction bit per node of a path.
const _: () = assert!(PATH_MAX == u128::BITS as usize);

impl Path
{
    /// An empty path.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            nodes: [NODE_NULL; PATH_MAX],
            right: 0,
            len: 0,
        }
    }

    /// The nodes on the path.
    #[must_use]
    pub const fn len(&self) -> usize
    {
        self.len
    }

    /// Whether the path holds no node.
    #[must_use]
    pub const fn is_empty(&self) -> bool
    {
        self.len == 0
    }

    /// Add `node` to the path, with the side the path leaves it by.
    #[expect(
        clippy::unreachable,
        reason = "an AA tree of the slots an address space holds is at most 116 deep (PATH_MAX); a deeper path means the tree's links are corrupt"
    )]
    pub fn push(&mut self, node: NodeIdx, side: Side)
    {
        let Some(slot) = self.nodes.get_mut(self.len)
        else
        {
            unreachable!("aa: tree deeper than PATH_MAX");
        };
        *slot = node;
        let bit = 1u128.wrapping_shl(u32::try_from(self.len).unwrap_or(0));
        self.right = match side
        {
            Side::Left => self.right & !bit,
            Side::Right => self.right | bit,
        };
        self.len = self.len.saturating_add(1);
    }

    /// The `i`th node of the path and the side the path leaves it by.
    #[must_use]
    pub fn get(&self, i: usize) -> (NodeIdx, Side)
    {
        let node = self.nodes.get(i).copied().unwrap_or(NODE_NULL);
        let bit = 1u128.wrapping_shl(u32::try_from(i).unwrap_or(0));
        let side = if self.right & bit == 0
        {
            Side::Left
        }
        else
        {
            Side::Right
        };
        (node, side)
    }

    /// Replace the `i`th node, keeping its side.
    pub fn replace(&mut self, i: usize, node: NodeIdx)
    {
        if let Some(slot) = self.nodes.get_mut(i)
        {
            *slot = node;
        }
    }
}

impl Default for Path
{
    fn default() -> Self
    {
        Self::new()
    }
}

/// The node of kind `N` at `idx` with its left and right children; `None` for
/// [`NODE_NULL`] or a slot that holds another payload.
#[must_use]
pub fn read<N: AaNode, S: SlotStore>(
    arena: &Arena<S>,
    idx: NodeIdx,
) -> Option<(N, NodeIdx, NodeIdx)>
{
    if idx == NODE_NULL
    {
        return None;
    }
    let slot = arena.get(idx);
    let n = N::of(&slot.node)?;
    let (left, right) = n.children(slot.next);
    Some((n, left, right))
}

/// Write `n` into slot `idx` with children `left` and `right`.
pub fn write<N: AaNode, S: SlotStore>(
    arena: &mut Arena<S>,
    idx: NodeIdx,
    mut n: N,
    left: NodeIdx,
    right: NodeIdx,
)
{
    let next = n.set_children(left, right, arena.get(idx).next);
    arena.set(
        idx,
        Slot {
            node: n.into_node(),
            next,
        },
    );
}

/// The level of the node at `idx`, 0 for none.
#[cfg(test)]
fn level_of<N: AaNode, S: SlotStore>(arena: &Arena<S>, idx: NodeIdx) -> u64
{
    read::<N, S>(arena, idx).map_or(0, |(n, _, _)| n.level())
}

/// The right child of the node at `idx`, [`NODE_NULL`] for none.
#[cfg(test)]
fn right_of<N: AaNode, S: SlotStore>(arena: &Arena<S>, idx: NodeIdx) -> NodeIdx
{
    read::<N, S>(arena, idx).map_or(NODE_NULL, |(_, _, right)| right)
}

/// Set the `side` child of the node at `parent` to `child`.
pub fn set_child<N: AaNode, S: SlotStore>(
    arena: &mut Arena<S>,
    parent: NodeIdx,
    side: Side,
    child: NodeIdx,
)
{
    let Some((n, left, right)) = read::<N, S>(arena, parent)
    else
    {
        return;
    };
    match side
    {
        Side::Left if left != child => write(arena, parent, n, child, right),
        Side::Right if right != child => write(arena, parent, n, left, child),
        Side::Left | Side::Right =>
        {}
    }
}

/// Whether the node keyed `key` at slot `idx` orders before the one keyed
/// `other` at slot `at`.
const fn before(key: u64, idx: NodeIdx, other: u64, at: NodeIdx) -> bool
{
    key < other || (key == other && idx < at)
}

/// A node a rebalance holds: its payload, its children, and the link its
/// slot held when read.
#[derive(Clone, Copy)]
struct Held<N>
{
    idx: NodeIdx,
    n: N,
    left: NodeIdx,
    right: NodeIdx,
    next: NodeIdx,
}

impl<N: AaNode> Held<N>
{
    /// The node at `idx`, read from its slot; `None` for [`NODE_NULL`] or a
    /// slot that holds another payload.
    fn fetch<S: SlotStore>(arena: &Arena<S>, idx: NodeIdx) -> Option<Self>
    {
        if idx == NODE_NULL
        {
            return None;
        }
        let slot = arena.get(idx);
        let n = N::of(&slot.node)?;
        let (left, right) = n.children(slot.next);
        Some(Self {
            idx,
            n,
            left,
            right,
            next: slot.next,
        })
    }

    /// The level of the node, 0 for none.
    fn level(held: Option<&Self>) -> u64
    {
        held.map_or(0, |h| h.n.level())
    }

    /// Write the node into its slot, with the link it was read with.
    fn store<S: SlotStore>(&mut self, arena: &mut Arena<S>)
    {
        let next = self.n.set_children(self.left, self.right, self.next);
        arena.set(
            self.idx,
            Slot {
                node: self.n.into_node(),
                next,
            },
        );
        self.next = next;
    }
}

/// The level of the node at `idx`, 0 for none, read from its slot.
fn level_at<N: AaNode, S: SlotStore>(arena: &Arena<S>, idx: NodeIdx) -> u64
{
    Held::<N>::level(Held::fetch(arena, idx).as_ref())
}

/// What an ascent of a path ends with.
#[derive(Clone, Copy)]
enum Ascent
{
    /// It rebalanced every node of the path: the tree's new root.
    Root(NodeIdx),
    /// It stopped at the path's node of this index, which it left at its
    /// level and in its parent's place, so no node above it changes.
    Stopped(usize),
}

/// Hang the subtree whose root is `child`, written, at the end of `path`,
/// after an insert below it, and rebalance the path's nodes, deepest first,
/// hanging each subtree's root in its parent's place, until the first node
/// whose new child is below its own level: nothing at or above it rotates or
/// rises. Each step reads the path's node and the one slot whose level decides
/// a split, and writes the nodes it changes.
fn insert_ascend<N: AaNode, S: SlotStore>(
    arena: &mut Arena<S>,
    path: &Path,
    mut child: Held<N>,
) -> Ascent
{
    let mut i = path.len();
    while let Some(at) = i.checked_sub(1)
    {
        let (node, side) = path.get(at);
        let Some(mut t) = Held::<N>::fetch(arena, node)
        else
        {
            return Ascent::Stopped(at);
        };
        let link = match side
        {
            Side::Left => &mut t.left,
            Side::Right => &mut t.right,
        };
        let changed = *link != child.idx;
        *link = child.idx;
        let level = t.n.level();
        if child.n.level() < level
        {
            if changed
            {
                t.store(arena);
            }
            return Ascent::Stopped(at);
        }
        // An insert raises a subtree's root by one level at most, so the
        // child is now at the node's level.
        child = match side
        {
            // A left child of the node's level is skewed over it. The node,
            // now the child's right child, is split over the child when its
            // own right child is of that level too, which leaves the child as
            // it was and raises the node with the child on its left.
            Side::Left if level_at::<N, S>(arena, t.right) == level =>
            {
                t.n.set_level(level.saturating_add(1));
                t.store(arena);
                t
            }
            Side::Left =>
            {
                t.left = child.right;
                t.store(arena);
                child.right = t.idx;
                child.store(arena);
                child
            }
            // A right child of the node's level is split over it when its own
            // right child is of that level too; the node's left child is
            // below its level, so no skew is due.
            Side::Right if level_at::<N, S>(arena, child.right) == level =>
            {
                t.right = child.left;
                t.store(arena);
                child.left = t.idx;
                child.n.set_level(level.saturating_add(1));
                child.store(arena);
                child
            }
            Side::Right =>
            {
                if changed
                {
                    t.store(arena);
                }
                t
            }
        };
        i = at;
    }
    Ascent::Root(child.idx)
}

/// Hang the subtree whose root is `child` at the end of `path` after a
/// removal below it, and rebalance the path's nodes, deepest first, hanging
/// each subtree's root in its parent's place, until the first node that keeps
/// its level: a removal lowers a subtree's root by one level at most and
/// never raises it, so at such a node no skew or split is due and no node
/// above it changes.
fn remove_ascend<N: AaNode, S: SlotStore>(
    arena: &mut Arena<S>,
    path: &Path,
    child: NodeIdx,
) -> Ascent
{
    let mut child = Held::<N>::fetch(arena, child);
    let mut i = path.len();
    while let Some(at) = i.checked_sub(1)
    {
        let (node, side) = path.get(at);
        let Some(t) = Held::<N>::fetch(arena, node)
        else
        {
            return Ascent::Stopped(at);
        };
        match remove_step(arena, t, side, child)
        {
            Some(root) => child = Some(root),
            None => return Ascent::Stopped(at),
        }
        i = at;
    }
    Ascent::Root(child.map_or(NODE_NULL, |c| c.idx))
}

/// Hang `child`, the written root of the subtree a removal changed, or none,
/// as the `side` child of `t`, and rebalance `t`. Returns `None` when `t`
/// keeps its level, and the subtree's new root, written, when it drops one.
///
/// A valid node at level L has a left child at L - 1 and a right child at L
/// or L - 1, and the removal lowered `child` by one level at most, so `t`
/// drops only when `child` is now at L - 2, and then to L - 1.
fn remove_step<N: AaNode, S: SlotStore>(
    arena: &mut Arena<S>,
    mut t: Held<N>,
    side: Side,
    child: Option<Held<N>>,
) -> Option<Held<N>>
{
    let child_idx = child.map_or(NODE_NULL, |c| c.idx);
    let link = match side
    {
        Side::Left => &mut t.left,
        Side::Right => &mut t.right,
    };
    let changed = *link != child_idx;
    *link = child_idx;
    let should = Held::level(child.as_ref()).saturating_add(1);
    if should >= t.n.level()
    {
        if changed
        {
            t.store(arena);
        }
        return None;
    }
    t.n.set_level(should);
    Some(match side
    {
        Side::Left => lowered_left(arena, t, should),
        Side::Right => lowered_right(arena, t, should),
    })
}

/// Rebalance `t`, lowered to `level` because its left subtree lost a level,
/// and return the subtree's root, every changed node written.
///
/// A right child at `t`'s old level is lowered with it; its left child,
/// then at its level, is skewed over it, and so is that child's right child
/// when it is of the level too. The chain of right links at `level` from `t`
/// is then split: its second node rises over `t`, and the next pair at
/// `level` below it splits too.
fn lowered_left<N: AaNode, S: SlotStore>(
    arena: &mut Arena<S>,
    mut t: Held<N>,
    level: u64,
) -> Held<N>
{
    let raised = level.saturating_add(1);
    let Some(mut r) = Held::<N>::fetch(arena, t.right)
    else
    {
        t.store(arena);
        return t;
    };
    if r.n.level() <= level
    {
        // The right child was below t's old level: t, it and its right child
        // may be a chain at the level, which splits.
        if level_at::<N, S>(arena, r.right) == level
        {
            t.right = r.left;
            t.store(arena);
            r.left = t.idx;
            r.n.set_level(raised);
            r.store(arena);
            return r;
        }
        t.store(arena);
        return t;
    }
    r.n.set_level(level);
    let Some(mut y) = Held::<N>::fetch(arena, r.left)
    else
    {
        t.store(arena);
        r.store(arena);
        return t;
    };
    let yr = Held::<N>::fetch(arena, y.right).filter(|yr| yr.n.level() == level);
    // The skews make the chain t, y, (yr,) r at the level, and the split of
    // t raises y over it.
    r.left = y.right;
    t.right = y.left;
    y.left = t.idx;
    y.n.set_level(raised);
    t.store(arena);
    if let Some(mut yr) = yr
    {
        r.left = yr.right;
        yr.right = r.idx;
        y.right = yr.idx;
        // yr, r and r's right child: r rises over yr.
        if level_at::<N, S>(arena, r.right) == level
        {
            yr.right = r.left;
            r.left = yr.idx;
            r.n.set_level(raised);
            y.right = r.idx;
        }
        yr.store(arena);
    }
    else
    {
        y.right = r.idx;
        // r, its right child and that child's right child: the child rises
        // over r.
        if let Some(mut rr) = Held::<N>::fetch(arena, r.right)
            && level_at::<N, S>(arena, rr.right) == level
        {
            r.right = rr.left;
            rr.left = r.idx;
            rr.n.set_level(raised);
            y.right = rr.idx;
            rr.store(arena);
        }
    }
    r.store(arena);
    y.store(arena);
    y
}

/// Rebalance `t`, lowered to `level` because its right subtree lost a
/// level, and return the subtree's root, every changed node written.
///
/// The left child, at `level`, is skewed over `t`, and so is its right
/// child when it is of the level too; that chain of three then splits, its
/// middle node rising.
fn lowered_right<N: AaNode, S: SlotStore>(
    arena: &mut Arena<S>,
    mut t: Held<N>,
    level: u64,
) -> Held<N>
{
    let Some(mut x) = Held::<N>::fetch(arena, t.left)
    else
    {
        t.store(arena);
        return t;
    };
    if let Some(mut xr) = Held::<N>::fetch(arena, x.right).filter(|xr| xr.n.level() == level)
    {
        t.left = xr.right;
        xr.right = t.idx;
        x.right = xr.left;
        xr.left = x.idx;
        xr.n.set_level(level.saturating_add(1));
        t.store(arena);
        x.store(arena);
        xr.store(arena);
        return xr;
    }
    t.left = x.right;
    x.right = t.idx;
    t.store(arena);
    x.store(arena);
    x
}

/// The tree's root after an ascent of `path` that changed no node above the
/// one it stopped at.
fn root_after(path: &Path, ascent: Ascent) -> NodeIdx
{
    match ascent
    {
        Ascent::Root(root) => root,
        Ascent::Stopped(_) => path.get(0).0,
    }
}

/// Rebalance the tree whose root `path` starts at after a leaf of level 1,
/// the node at `leaf`, was written below the path's last node, and hang it
/// there. Returns the new root, or `leaf` for an empty path.
pub fn insert_path<N: AaNode, S: SlotStore>(
    arena: &mut Arena<S>,
    path: &Path,
    leaf: NodeIdx,
) -> NodeIdx
{
    let Some(leaf_node) = Held::<N>::fetch(arena, leaf)
    else
    {
        return if path.is_empty() { leaf } else { path.get(0).0 };
    };
    let ascent = insert_ascend(arena, path, leaf_node);
    root_after(path, ascent)
}

/// Insert the node of kind `N` at `idx`, whose links and level are ignored,
/// into the tree rooted at `root` as a leaf of level 1, and rebalance the path
/// up to the first node the insert leaves as it was. Returns the new root;
/// `root`, changing nothing, when `idx` holds no node of kind `N`.
pub fn insert<N: AaNode, S: SlotStore>(arena: &mut Arena<S>, root: NodeIdx, idx: NodeIdx)
-> NodeIdx
{
    let Some(mut leaf) = Held::<N>::fetch(arena, idx)
    else
    {
        return root;
    };
    let key = leaf.n.key();
    let mut path = Path::new();
    let mut cur = root;
    while let Some((c, left, right)) = read::<N, S>(arena, cur)
    {
        if before(c.key(), cur, key, idx)
        {
            path.push(cur, Side::Right);
            cur = right;
        }
        else
        {
            path.push(cur, Side::Left);
            cur = left;
        }
    }
    leaf.n.set_level(1);
    leaf.left = NODE_NULL;
    leaf.right = NODE_NULL;
    leaf.store(arena);
    let ascent = insert_ascend(arena, &path, leaf);
    root_after(&path, ascent)
}

/// Take the node at `idx` out of the tree rooted at `root`, and rebalance the
/// path up to the first node the removal leaves as it was. Its slot keeps its
/// payload, with stale links. A node with a left child changes places with
/// its predecessor, a node of level 1, rather than take the predecessor's
/// payload, since the tree's owner names nodes by slot. Returns the new root;
/// `root`, changing nothing, when `idx` is not in the tree.
pub fn remove<N: AaNode, S: SlotStore>(arena: &mut Arena<S>, root: NodeIdx, idx: NodeIdx)
-> NodeIdx
{
    let Some((p, left, right)) = read::<N, S>(arena, idx)
    else
    {
        return root;
    };
    let key = p.key();
    let mut path = Path::new();
    let mut cur = root;
    while cur != idx
    {
        let Some((c, cl, cr)) = read::<N, S>(arena, cur)
        else
        {
            // Not in the tree: nothing to take out.
            return root;
        };
        if before(c.key(), cur, key, idx)
        {
            path.push(cur, Side::Right);
            cur = cr;
        }
        else
        {
            path.push(cur, Side::Left);
            cur = cl;
        }
    }
    if left == NODE_NULL
    {
        // A node with no left child is at level 1, its right child a leaf or
        // none, which takes its place.
        let ascent = remove_ascend::<N, S>(arena, &path, right);
        return root_after(&path, ascent);
    }
    let at = path.len();
    let parent = at.checked_sub(1).map(|i| path.get(i));
    path.push(idx, Side::Left);
    let mut pred = left;
    let mut q = loop
    {
        let Some(q) = Held::<N>::fetch(arena, pred)
        else
        {
            return root;
        };
        if q.right == NODE_NULL
        {
            break q;
        }
        path.push(pred, Side::Right);
        pred = q.right;
    };
    let orphan = q.left;
    // The predecessor takes `idx`'s place, children and level. Its own left
    // child, none in a valid tree, takes the predecessor's old place, which is
    // `idx`'s left link, now the predecessor's own, when the predecessor was
    // `idx`'s left child: the path's last step hangs it there.
    q.n.set_level(p.level());
    q.left = left;
    q.right = right;
    q.store(arena);
    path.replace(at, pred);
    match remove_ascend::<N, S>(arena, &path, orphan)
    {
        Ascent::Root(root) => root,
        // The ascent stopped at or below the predecessor's new place, so
        // that place's parent still names `idx`.
        Ascent::Stopped(stop) if stop >= at => match parent
        {
            Some((node, side)) =>
            {
                set_child::<N, S>(arena, node, side, pred);
                path.get(0).0
            }
            None => pred,
        },
        Ascent::Stopped(_) => path.get(0).0,
    }
}

/// The node of the tree rooted at `root` that a descent keeps last: at each
/// node `keep` says whether to keep it, and the descent goes to the `on_keep`
/// side of a node it keeps and to the other side of one it does not.
fn descend<N: AaNode, S: SlotStore>(
    arena: &Arena<S>,
    root: NodeIdx,
    keep: impl Fn(&N, NodeIdx) -> bool,
    on_keep: Side,
) -> Option<NodeIdx>
{
    let mut best = None;
    let mut cur = root;
    while let Some((n, left, right)) = read::<N, S>(arena, cur)
    {
        let kept = keep(&n, cur);
        if kept
        {
            best = Some(cur);
        }
        cur = match (kept, on_keep)
        {
            (true, Side::Left) | (false, Side::Right) => left,
            (true, Side::Right) | (false, Side::Left) => right,
        };
    }
    best
}

/// The first node keyed at or above `key` in the tree rooted at `root`.
#[must_use]
pub fn at_or_above<N: AaNode, S: SlotStore>(
    arena: &Arena<S>,
    root: NodeIdx,
    key: u64,
) -> Option<NodeIdx>
{
    descend::<N, S>(arena, root, |n, _| n.key() >= key, Side::Left)
}

/// The first node keyed above `key` in the tree rooted at `root`.
#[must_use]
pub fn above<N: AaNode, S: SlotStore>(arena: &Arena<S>, root: NodeIdx, key: u64)
-> Option<NodeIdx>
{
    descend::<N, S>(arena, root, |n, _| n.key() > key, Side::Left)
}

/// The last node keyed at or below `key` in the tree rooted at `root`.
#[must_use]
pub fn at_or_below<N: AaNode, S: SlotStore>(
    arena: &Arena<S>,
    root: NodeIdx,
    key: u64,
) -> Option<NodeIdx>
{
    // Kept nodes lead right, to the last one at or below the key.
    descend::<N, S>(arena, root, |n, _| n.key() <= key, Side::Right)
}

/// The first node keyed `key` in the tree rooted at `root`.
#[must_use]
pub fn find<N: AaNode, S: SlotStore>(arena: &Arena<S>, root: NodeIdx, key: u64) -> Option<NodeIdx>
{
    let at = at_or_above::<N, S>(arena, root, key)?;
    read::<N, S>(arena, at).and_then(|(n, _, _)| (n.key() == key).then_some(at))
}

/// The node after the node at `idx`, in key then slot order, in the tree
/// rooted at `root`; `None` when it is the last, or when `idx` holds no node
/// of kind `N`.
#[must_use]
pub fn after<N: AaNode, S: SlotStore>(
    arena: &Arena<S>,
    root: NodeIdx,
    idx: NodeIdx,
) -> Option<NodeIdx>
{
    let (from, _, _) = read::<N, S>(arena, idx)?;
    let key = from.key();
    descend::<N, S>(
        arena,
        root,
        |n, at| before(key, idx, n.key(), at),
        Side::Left,
    )
}

/// The first node of the tree rooted at `root`.
#[must_use]
pub fn first<N: AaNode, S: SlotStore>(arena: &Arena<S>, root: NodeIdx) -> Option<NodeIdx>
{
    descend::<N, S>(arena, root, |_, _| true, Side::Left)
}

/// Take the first node out of the tree rooted at `root` for a teardown that
/// takes every node: rotate right until the root has no left child, which is
/// then the first node. Returns that node and the root of the rest, its right
/// subtree, which is ordered but no longer balanced, so it is fit only for more
/// of the same. Each rotation moves a node off the left spine for good, so
/// taking every node of a tree of n costs O(n) in all.
pub fn pop_first<N: AaNode, S: SlotStore>(
    arena: &mut Arena<S>,
    root: NodeIdx,
) -> Option<(NodeIdx, NodeIdx)>
{
    let mut cur = root;
    loop
    {
        let (n, left, right) = read::<N, S>(arena, cur)?;
        let Some((ln, ll, lr)) = read::<N, S>(arena, left)
        else
        {
            return Some((cur, right));
        };
        write(arena, cur, n, lr, right);
        write(arena, left, ln, ll, cur);
        cur = left;
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use std::collections::BTreeSet;
    use std::vec::Vec;

    use super::*;
    use crate::arena::RegionNode;
    use crate::arena::test_store::VecStore;
    use crate::{DemandRegion, Evict};

    type A = Arena<VecStore>;

    fn arena(pages: usize) -> A
    {
        let mut a = Arena::new(VecStore::default());
        for _ in 0..pages
        {
            // SAFETY: VecStore grows on write.
            unsafe { a.add_page() };
        }
        a
    }

    fn region(key: u64) -> Node
    {
        let region = DemandRegion {
            va_base: key,
            len: 1,
            prot: 0,
            evict: Evict::Allowed,
        };
        Node::Region(RegionNode::new(region, NODE_NULL, NODE_NULL))
    }

    fn key(a: &A, idx: NodeIdx) -> u64
    {
        read::<RegionNode, VecStore>(a, idx).map_or(u64::MAX, |(n, _, _)| n.key())
    }

    /// A small xorshift generator, so the sequences repeat.
    struct Rng(u64);

    impl Rng
    {
        fn next(&mut self) -> u64
        {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    /// Check the AA invariants and the order of the subtree at `t`, appending
    /// its nodes in order to `out`. Returns its depth.
    fn check(a: &A, t: NodeIdx, out: &mut Vec<(u64, NodeIdx)>) -> usize
    {
        let Some((n, left, right)) = read::<RegionNode, VecStore>(a, t)
        else
        {
            assert_eq!(t, NODE_NULL, "a link names a slot that holds no node");
            return 0;
        };
        let level = n.level();
        assert!(level >= 1);
        if left == NODE_NULL && right == NODE_NULL
        {
            assert_eq!(level, 1, "a leaf is at level 1");
        }
        if level > 1
        {
            assert!(
                left != NODE_NULL && right != NODE_NULL,
                "a node above level 1 has two children"
            );
        }
        assert_eq!(
            level_of::<RegionNode, VecStore>(a, left),
            level - 1,
            "left child one level below"
        );
        let rl = level_of::<RegionNode, VecStore>(a, right);
        assert!(
            rl == level || rl + 1 == level,
            "right child at the level or one below"
        );
        let rr = level_of::<RegionNode, VecStore>(a, right_of::<RegionNode, VecStore>(a, right));
        assert!(rr < level, "right grandchild below its grandparent");
        let dl = check(a, left, out);
        out.push((n.key(), t));
        let dr = check(a, right, out);
        dl.max(dr) + 1
    }

    fn check_tree(a: &A, root: NodeIdx, model: &BTreeSet<(u64, NodeIdx)>)
    {
        let mut out = Vec::new();
        let depth = check(a, root, &mut out);
        let want: Vec<_> = model.iter().copied().collect();
        assert_eq!(out, want);
        let n = model.len();
        // depth <= 2 * log2(n + 1)
        let bound = 2 * (n + 1).bit_width() as usize;
        assert!(depth <= bound, "depth {depth} of {n} nodes over {bound}");
    }

    fn check_lookups(a: &A, root: NodeIdx, model: &BTreeSet<(u64, NodeIdx)>, probe: u64)
    {
        let ge = model.range((probe, 0)..).next().map(|&(_, i)| i);
        assert_eq!(at_or_above::<RegionNode, VecStore>(a, root, probe), ge);
        let gt = model
            .range((probe.saturating_add(1), 0)..)
            .next()
            .map(|&(_, i)| i);
        let gt = if probe == u64::MAX { None } else { gt };
        assert_eq!(above::<RegionNode, VecStore>(a, root, probe), gt);
        let le = model
            .range(..=(probe, NodeIdx::MAX))
            .next_back()
            .map(|&(_, i)| i);
        assert_eq!(at_or_below::<RegionNode, VecStore>(a, root, probe), le);
        let eq = ge.filter(|&i| key(a, i) == probe);
        assert_eq!(find::<RegionNode, VecStore>(a, root, probe), eq);
    }

    /// Inserts and removals in random order, with keys repeating, against an
    /// ordered set: the tree holds the set's nodes in order, keeps the AA
    /// invariants and the depth bound after every change, and its lookups
    /// agree with the set's.
    #[test]
    fn tree_matches_an_ordered_set()
    {
        for (seed, keys) in [
            (0x9e37_79b9_7f4a_7c15u64, 64u64),
            (0x2545_f491_4f6c_dd1d, 4096),
            (7, 3),
        ]
        {
            let mut a = arena(32);
            let mut rng = Rng(seed);
            let mut model = BTreeSet::new();
            let mut root = NODE_NULL;
            for _ in 0..3000
            {
                let grow = model.len() < 8 || (rng.next() % 3 != 0 && model.len() < 1500);
                if grow
                {
                    let k = rng.next() % keys;
                    let idx = a.alloc(region(k), NODE_NULL).expect("slot");
                    root = insert::<RegionNode, VecStore>(&mut a, root, idx);
                    model.insert((k, idx));
                }
                else
                {
                    let nth = usize::try_from(rng.next()).unwrap() % model.len();
                    let (k, idx) = *model.iter().nth(nth).unwrap();
                    root = remove::<RegionNode, VecStore>(&mut a, root, idx);
                    model.remove(&(k, idx));
                    a.free(idx);
                }
                check_tree(&a, root, &model);
                check_lookups(&a, root, &model, rng.next() % (keys + 1));
            }
            check_tree(&a, root, &model);
            // first and after walk the tree in order.
            let mut walked = Vec::new();
            let mut cur = first::<RegionNode, VecStore>(&a, root);
            while let Some(idx) = cur
            {
                walked.push((key(&a, idx), idx));
                cur = after::<RegionNode, VecStore>(&a, root, idx);
            }
            assert_eq!(walked, model.iter().copied().collect::<Vec<_>>());
            // pop_first takes every node, in order.
            let mut popped = Vec::new();
            while let Some((idx, rest)) = pop_first::<RegionNode, VecStore>(&mut a, root)
            {
                popped.push((key(&a, idx), idx));
                root = rest;
            }
            assert_eq!(root, NODE_NULL);
            assert_eq!(popped, model.iter().copied().collect::<Vec<_>>());
        }
    }

    /// The order a test draws keys in.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Keys
    {
        Rising,
        Random,
    }

    /// The slots one insert and one removal read and write, the most of
    /// `ops` of each on a tree of `n` nodes: keys rising (the grant tree's
    /// case, each insert after every node and each removal of the first) or
    /// drawn at random.
    fn touched(n: u64, keys: Keys, ops: u64) -> (u64, u64)
    {
        let rising = keys == Keys::Rising;
        let mut a = arena(usize::try_from((n + ops) / 64 + 2).unwrap());
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ n);
        let mut model = BTreeSet::new();
        let mut root = NODE_NULL;
        let mut next = 0u64;
        let mut draw = |rng: &mut Rng| {
            if rising
            {
                next += 1;
                next
            }
            else
            {
                rng.next() % (4 * n)
            }
        };
        for _ in 0..n
        {
            let k = draw(&mut rng);
            let idx = a.alloc(region(k), NODE_NULL).expect("slot");
            root = insert::<RegionNode, VecStore>(&mut a, root, idx);
            model.insert((k, idx));
        }
        let count = |a: &A| {
            a.store().1.load(core::sync::atomic::Ordering::Relaxed)
                + a.store().2.load(core::sync::atomic::Ordering::Relaxed)
        };
        let (mut ins, mut rem) = (0, 0);
        for _ in 0..ops
        {
            let k = draw(&mut rng);
            let idx = a.alloc(region(k), NODE_NULL).expect("slot");
            let before = count(&a);
            root = insert::<RegionNode, VecStore>(&mut a, root, idx);
            ins = ins.max(count(&a) - before);
            model.insert((k, idx));
            let (k, idx) = if rising
            {
                *model.iter().next().unwrap()
            }
            else
            {
                let nth = usize::try_from(rng.next()).unwrap() % model.len();
                *model.iter().nth(nth).unwrap()
            };
            let before = count(&a);
            root = remove::<RegionNode, VecStore>(&mut a, root, idx);
            rem = rem.max(count(&a) - before);
            model.remove(&(k, idx));
            a.free(idx);
        }
        check_tree(&a, root, &model);
        (ins, rem)
    }

    /// Slots one insert reads and writes at most per level of the tree, its
    /// descent's one read included: a level the walk back rebalances reads
    /// the node, its other child and the right grandchild a split checks, and
    /// writes the nodes a rotation moves. The most measured is 7.7 per level,
    /// keys rising at 4096 nodes. Before the walk back stopped at the first
    /// node an insert leaves as it was, an insert touched up to 13 slots per
    /// level at 2 nodes, 14 at 64 and 16 at 4096.
    const INSERT_LEVEL_TOUCHES: u64 = 8;

    /// Slots one removal reads and writes at most per level of the tree; the
    /// most measured is 4.2 per level, keys rising at 4096 nodes. Before the
    /// walk back stopped at the first node a removal leaves as it was and read
    /// each node once per step, a removal touched up to 12 slots per level at
    /// 2 nodes, 24 at 64 and 29 at 4096.
    const REMOVE_LEVEL_TOUCHES: u64 = 5;

    // The defect caught: an insert or a removal that skews and splits every
    // node of its path back to the root, or reads a node's slot again for each
    // primitive, so that a tree touches some 10 to 29 slots per level (#2279).
    #[test]
    fn an_insert_and_a_removal_touch_a_bounded_number_of_slots_per_level()
    {
        for n in [2u64, 64, 4096]
        {
            // A tree of n nodes is at most 2 * log2(n + 1) deep, and a
            // balanced one log2(n) + 1.
            let levels = u64::from(n.ilog2()) + 1;
            for keys in [Keys::Rising, Keys::Random]
            {
                let (insert, removal) = touched(n, keys, 1024);
                assert!(
                    insert <= INSERT_LEVEL_TOUCHES * levels,
                    "{n} nodes, {keys:?} keys: an insert touched {insert} slots"
                );
                assert!(
                    removal <= REMOVE_LEVEL_TOUCHES * levels,
                    "{n} nodes, {keys:?} keys: a removal touched {removal} slots"
                );
            }
        }
    }

    /// Keys inserted in rising order, the list's worst case, leave a tree of
    /// logarithmic depth; removing a node not in the tree changes nothing.
    #[test]
    fn rising_keys_stay_shallow_and_a_stranger_is_not_removed()
    {
        let mut a = arena(32);
        let mut model = BTreeSet::new();
        let mut root = NODE_NULL;
        for k in 0..1024
        {
            let idx = a.alloc(region(k), NODE_NULL).expect("slot");
            root = insert::<RegionNode, VecStore>(&mut a, root, idx);
            model.insert((k, idx));
        }
        check_tree(&a, root, &model);
        let stranger = a.alloc(region(500), NODE_NULL).expect("slot");
        assert_eq!(remove::<RegionNode, VecStore>(&mut a, root, stranger), root);
        check_tree(&a, root, &model);
        assert_eq!(
            insert::<RegionNode, VecStore>(&mut a, root, NODE_NULL),
            root
        );
    }
}
