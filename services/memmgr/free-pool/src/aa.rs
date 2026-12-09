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

/// The most nodes one step of a rebalance holds: the path's node, its
/// children, and the right spine below them that a removal's three skews and
/// two splits reach, with their left children.
const LOCAL_NODES: usize = 12;

/// A node one step of a rebalance holds: its payload, its children, the link
/// its slot held when read, and whether the step changed it.
#[derive(Clone, Copy)]
struct Held<N>
{
    idx: NodeIdx,
    n: N,
    left: NodeIdx,
    right: NodeIdx,
    next: NodeIdx,
    dirty: bool,
}

/// The nodes one step of a rebalance reads and changes: each slot is read
/// once when the step first reaches it, and written once, at the end of the
/// step, when the step changed it.
struct Local<N>
{
    held: [Option<Held<N>>; LOCAL_NODES],
}

impl<N: AaNode> Local<N>
{
    const fn new() -> Self
    {
        Self {
            held: [None; LOCAL_NODES],
        }
    }

    /// Where the node at `idx` is held, read from its slot when it is not
    /// yet; `None` for [`NODE_NULL`] or a slot that holds another payload.
    fn find<S: SlotStore>(&mut self, arena: &mut Arena<S>, idx: NodeIdx) -> Option<usize>
    {
        if idx == NODE_NULL
        {
            return None;
        }
        if let Some(i) = self
            .held
            .iter()
            .position(|h| h.is_some_and(|h| h.idx == idx))
        {
            return Some(i);
        }
        let slot = arena.get(idx);
        let n = N::of(&slot.node)?;
        let (left, right) = n.children(slot.next);
        let held = Held {
            idx,
            n,
            left,
            right,
            next: slot.next,
            dirty: false,
        };
        if !self.held.iter().any(Option::is_none)
        {
            // More nodes than a step reaches in a valid tree: write back what
            // is held and start again, which costs reads but keeps the tree.
            self.flush(arena);
            self.held = [None; LOCAL_NODES];
        }
        let i = self.held.iter().position(Option::is_none)?;
        let entry = self.held.get_mut(i)?;
        *entry = Some(held);
        Some(i)
    }

    /// The node at `idx` with its left and right children.
    fn get<S: SlotStore>(
        &mut self,
        arena: &mut Arena<S>,
        idx: NodeIdx,
    ) -> Option<(N, NodeIdx, NodeIdx)>
    {
        let i = self.find(arena, idx)?;
        self.held
            .get(i)
            .copied()
            .flatten()
            .map(|h| (h.n, h.left, h.right))
    }

    /// The level of the node at `idx`, 0 for none.
    fn level<S: SlotStore>(&mut self, arena: &mut Arena<S>, idx: NodeIdx) -> u64
    {
        self.get(arena, idx).map_or(0, |(n, _, _)| n.level())
    }

    /// The right child of the node at `idx`, [`NODE_NULL`] for none.
    fn right<S: SlotStore>(&mut self, arena: &mut Arena<S>, idx: NodeIdx) -> NodeIdx
    {
        self.get(arena, idx)
            .map_or(NODE_NULL, |(_, _, right)| right)
    }

    /// Hold `n` with children `left` and `right` as the node at `idx`, to be
    /// written at the end of the step.
    fn put<S: SlotStore>(
        &mut self,
        arena: &mut Arena<S>,
        idx: NodeIdx,
        n: N,
        left: NodeIdx,
        right: NodeIdx,
    )
    {
        let Some(i) = self.find(arena, idx)
        else
        {
            return;
        };
        if let Some(Some(h)) = self.held.get_mut(i)
        {
            h.n = n;
            h.left = left;
            h.right = right;
            h.dirty = true;
        }
    }

    /// Set the `side` child of the node at `parent` to `child`.
    fn set_child<S: SlotStore>(
        &mut self,
        arena: &mut Arena<S>,
        parent: NodeIdx,
        side: Side,
        child: NodeIdx,
    )
    {
        let Some((n, left, right)) = self.get(arena, parent)
        else
        {
            return;
        };
        match side
        {
            Side::Left if left != child => self.put(arena, parent, n, child, right),
            Side::Right if right != child => self.put(arena, parent, n, left, child),
            Side::Left | Side::Right =>
            {}
        }
    }

    /// Write every node the step changed into its slot.
    fn flush<S: SlotStore>(&mut self, arena: &mut Arena<S>)
    {
        for h in self.held.iter_mut().flatten()
        {
            if h.dirty
            {
                let next = h.n.set_children(h.left, h.right, h.next);
                arena.set(
                    h.idx,
                    Slot {
                        node: h.n.into_node(),
                        next,
                    },
                );
                h.next = next;
                h.dirty = false;
            }
        }
    }

    /// Write every changed node, and keep holding only the node at `idx`,
    /// the subtree root the next step hangs in its parent.
    fn carry<S: SlotStore>(&mut self, arena: &mut Arena<S>, idx: NodeIdx)
    {
        self.flush(arena);
        for entry in &mut self.held
        {
            if entry.is_some_and(|h| h.idx != idx)
            {
                *entry = None;
            }
        }
    }

    /// AA skew: when the node at `t` has a left child of its own level,
    /// rotate right so that the child is the subtree's root. Returns the
    /// subtree's root.
    fn skew<S: SlotStore>(&mut self, arena: &mut Arena<S>, t: NodeIdx) -> NodeIdx
    {
        let Some((tn, tl, tr)) = self.get(arena, t)
        else
        {
            return t;
        };
        let Some((ln, ll, lr)) = self.get(arena, tl)
        else
        {
            return t;
        };
        if ln.level() != tn.level()
        {
            return t;
        }
        self.put(arena, t, tn, lr, tr);
        self.put(arena, tl, ln, ll, t);
        tl
    }

    /// AA split: when the node at `t` has a right grandchild on the right of
    /// its own level, rotate left and raise the right child's level, so that
    /// the child is the subtree's root. Returns the subtree's root.
    fn split<S: SlotStore>(&mut self, arena: &mut Arena<S>, t: NodeIdx) -> NodeIdx
    {
        let Some((tn, tl, tr)) = self.get(arena, t)
        else
        {
            return t;
        };
        let Some((mut rn, rl, rr)) = self.get(arena, tr)
        else
        {
            return t;
        };
        if self.level(arena, rr) != tn.level()
        {
            return t;
        }
        self.put(arena, t, tn, tl, rl);
        rn.set_level(rn.level().saturating_add(1));
        self.put(arena, tr, rn, t, rr);
        tr
    }

    /// Whether the node at `t` on a removal's path, its new child hung, keeps
    /// its level and needs no skew or split. A removal never raises a
    /// subtree's root, so no node above such a node changes either.
    fn removal_settled<S: SlotStore>(&mut self, arena: &mut Arena<S>, t: NodeIdx) -> bool
    {
        let Some((tn, tl, tr)) = self.get(arena, t)
        else
        {
            return true;
        };
        let level = tn.level();
        let left = self.level(arena, tl);
        let should = left.min(self.level(arena, tr)).saturating_add(1);
        if should < level || left == level
        {
            return false;
        }
        let rr = self.right(arena, tr);
        self.level(arena, rr) != level
    }

    /// Rebalance the node at `t` on a removal's path: lower its level, and
    /// its right child's, to one above its lower child's; then skew it, its
    /// right child and its right grandchild, and split it and its right
    /// child. Returns the subtree's root.
    fn remove_rebalance<S: SlotStore>(&mut self, arena: &mut Arena<S>, t: NodeIdx) -> NodeIdx
    {
        let Some((mut tn, tl, tr)) = self.get(arena, t)
        else
        {
            return t;
        };
        let should = self
            .level(arena, tl)
            .min(self.level(arena, tr))
            .saturating_add(1);
        if should < tn.level()
        {
            tn.set_level(should);
            self.put(arena, t, tn, tl, tr);
            if let Some((mut rn, rl, rr)) = self.get(arena, tr)
                && should < rn.level()
            {
                rn.set_level(should);
                self.put(arena, tr, rn, rl, rr);
            }
        }
        let t = self.skew(arena, t);
        let r = self.right(arena, t);
        if r != NODE_NULL
        {
            let r = self.skew(arena, r);
            self.set_child(arena, t, Side::Right, r);
            let rr = self.right(arena, r);
            if rr != NODE_NULL
            {
                let rr = self.skew(arena, rr);
                self.set_child(arena, r, Side::Right, rr);
            }
        }
        let t = self.split(arena, t);
        let r = self.right(arena, t);
        if r != NODE_NULL
        {
            let r = self.split(arena, r);
            self.set_child(arena, t, Side::Right, r);
        }
        t
    }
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

/// The change an ascent rebalances after.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Change
{
    Insert,
    Remove,
}

/// Hang `child` at the end of `path` and rebalance the path's nodes, deepest
/// first, hanging each subtree's root in its parent's place, until a node
/// that the change leaves at its level with no skew or split due. After an
/// insert, that is the first node whose new child is below its own level:
/// nothing at or above it rotates or rises. After a removal, it is the first
/// node that keeps its level and needs neither a skew nor a split.
fn ascend<N: AaNode, S: SlotStore>(
    arena: &mut Arena<S>,
    path: &Path,
    mut child: NodeIdx,
    change: Change,
    mut local: Local<N>,
) -> Ascent
{
    let mut i = path.len();
    while let Some(at) = i.checked_sub(1)
    {
        let (node, side) = path.get(at);
        local.set_child(arena, node, side, child);
        let settled = match change
        {
            Change::Insert => local.level(arena, child) < local.level(arena, node),
            Change::Remove => local.removal_settled(arena, node),
        };
        if settled
        {
            local.flush(arena);
            return Ascent::Stopped(at);
        }
        child = match change
        {
            Change::Insert =>
            {
                let t = local.skew(arena, node);
                local.split(arena, t)
            }
            Change::Remove => local.remove_rebalance(arena, node),
        };
        local.carry(arena, child);
        i = at;
    }
    local.flush(arena);
    Ascent::Root(child)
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
    let ascent = ascend::<N, S>(arena, path, leaf, Change::Insert, Local::new());
    root_after(path, ascent)
}

/// Insert the node of kind `N` at `idx`, whose links and level are ignored,
/// into the tree rooted at `root` as a leaf of level 1, and rebalance the path
/// up to the first node the insert leaves as it was. Returns the new root;
/// `root`, changing nothing, when `idx` holds no node of kind `N`.
pub fn insert<N: AaNode, S: SlotStore>(arena: &mut Arena<S>, root: NodeIdx, idx: NodeIdx)
-> NodeIdx
{
    let mut local = Local::<N>::new();
    let Some((mut n, _, _)) = local.get(arena, idx)
    else
    {
        return root;
    };
    let key = n.key();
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
    n.set_level(1);
    local.put(arena, idx, n, NODE_NULL, NODE_NULL);
    let ascent = ascend::<N, S>(arena, &path, idx, Change::Insert, local);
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
        let ascent = ascend::<N, S>(arena, &path, right, Change::Remove, Local::new());
        return root_after(&path, ascent);
    }
    let at = path.len();
    let parent = at.checked_sub(1).map(|i| path.get(i));
    path.push(idx, Side::Left);
    let mut local = Local::<N>::new();
    let mut pred = left;
    let mut pred_node = None;
    while let Some((q, ql, qr)) = local.get(arena, pred)
    {
        pred_node = Some((q, ql));
        if qr == NODE_NULL
        {
            break;
        }
        path.push(pred, Side::Right);
        local.carry(arena, NODE_NULL);
        pred = qr;
    }
    let Some((mut q, orphan)) = pred_node
    else
    {
        return root;
    };
    // The predecessor takes `idx`'s place, children and level. Its own left
    // child, none in a valid tree, takes the predecessor's old place, which is
    // `idx`'s left link, now the predecessor's own, when the predecessor was
    // `idx`'s left child: the path's last step hangs it there.
    q.set_level(p.level());
    local.put(arena, pred, q, left, right);
    path.replace(at, pred);
    match ascend::<N, S>(arena, &path, orphan, Change::Remove, local)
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
    /// writes the nodes a rotation moves. The most measured is 9.2 per level,
    /// keys rising at 4096 nodes, where every other level splits. Before the
    /// walk back stopped at the first node an insert leaves as it was, an
    /// insert touched up to 13 slots per level at 2 nodes, 14 at 64 and 16 at
    /// 4096.
    const INSERT_LEVEL_TOUCHES: u64 = 10;

    /// Slots one removal reads and writes at most per level of the tree; the
    /// most measured is 6.4 per level, keys rising at 4096 nodes. Before the
    /// walk back stopped at the first node a removal leaves as it was and read
    /// each node once per step, a removal touched up to 12 slots per level at
    /// 2 nodes, 24 at 64 and 29 at 4096.
    const REMOVE_LEVEL_TOUCHES: u64 = 7;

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
