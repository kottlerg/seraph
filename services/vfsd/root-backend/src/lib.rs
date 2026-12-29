// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/root-backend/src/lib.rs

//! Synthetic system-root [`NamespaceBackend`] composed at boot time.
//!
//! `VfsdRootBackend` is vfsd's in-process namespace server. It owns no
//! storage; every directory entry is either the unbadged namespace
//! endpoint of a peer filesystem driver (a *terminal* mount node) or
//! a synthetic intermediate directory created on demand to host a
//! multi-component mount path (a *synthetic intermediate* node). A
//! client holding a badged SEND on vfsd's namespace endpoint at
//! `NodeId::ROOT` walks into mounts via `NS_LOOKUP`; the protocol crate
//! returns either a freshly-minted, rights-attenuated badged SEND on
//! the underlying driver's namespace endpoint (External entry,
//! terminal node) or a badged SEND on vfsd's own namespace endpoint
//! addressing the intermediate's `NodeId` (Local entry, synthetic
//! intermediate).
//!
//! A name that none of a node's visible children has *falls through*: it is
//! the root filesystem's, in its directory at the node's path, so root-fs
//! entries remain reachable unless a registered mount shadows them. The tree
//! holds one cap on the root filesystem, the root mount's, and no state for
//! the directories below it: [`VfsdRootBackend::falls_through`] gives the
//! path, and vfsd's namespace dispatcher walks the root mount to it and
//! relays the request there ([`fallthrough`]). `NS_READDIR` is consistent
//! with this: the dispatcher enumerates the node's synthetic children first,
//! then the root filesystem's directory (skipping any entry a child shadows).
//! The tree itself never answers such a name `NotFound`: what the root
//! filesystem holds is the root filesystem's to say.
//!
//! The root filesystem is FAT, where one entry has many spellings. A name
//! that is not a visible child's but may name the same entry
//! ([`may_name_same`]) is refused wherever the tree compares names: a lookup
//! answers it `NotFound`, a listing skips it, and no install, seal or keep
//! adds a second node for one directory.
//!
//! A *sealed* node ([`VfsdRootBackend::seal`]; vfsd seals `/data/owners`)
//! never reaches the root filesystem, whatever its mount's state: it is
//! visible for the life of the tree, so its name never falls through, and with
//! no mount crossed on it it is an empty synthetic directory from which nothing
//! falls through. A skipped mount, a mount being
//! removed, and a torn-down mount leave it in that one state. While its mount
//! is restarted the node stays visible and a lookup of it is answered
//! `IoError`, as of any restarting mount, never from the root filesystem; a
//! session endpoint ([`SessionTree`]) serves the empty directory then too. No
//! mount is installed below it, so nothing below it can fall through or be
//! crossed.
//!
//! A *kept* node ([`VfsdRootBackend::keep`]; vfsd keeps `/data/machine`)
//! stays on the root filesystem: no mount is installed on it, below it, or on
//! a node above it other than the root, and it is never visible on its own
//! account, so its name always falls through.
//!
//! Every mount, the root mount included, keeps its [`Mount`] record on
//! the node it is mounted on, with its state. A mount below `/` is
//! removed in two steps: [`VfsdRootBackend::begin_unmount`] stops every
//! lookup from crossing it, and [`VfsdRootBackend::remove_mount`] clears
//! its record once its driver is torn down. The root mount is never removed.
//!
//! A mount below `/` whose driver died is restarted in place: the tree
//! keeps a restart budget for each mount ([`RestartBudget`], fresh at each
//! install), [`VfsdRootBackend::begin_restart`] charges it and holds the
//! mount *restarting*, visible but crossed by no lookup, until
//! [`VfsdRootBackend::finish_restart`] stores the new driver's record or
//! [`VfsdRootBackend::abandon_restart`] turns the restart into a removal.
//!
//! The tree holds at most [`MAX_MOUNTS`] mounts, the root mount and
//! those restarting or being removed included: vfsd observes each mount's driver on one
//! wait set of `syscall_abi::WAIT_SET_MAX_MEMBERS` members, one of which is
//! its device-class watch.
//!
//! It holds at most [`MAX_NODES`] nodes, one per path component of what is
//! or was mounted, sealed or kept, on the heap. A node with none of these at
//! or below it is *vacant*: lookups, listings, and shadowing skip it, so its
//! name falls through as an absent one does. It stays, since a client may hold
//! a cap on it, through which it still reaches the root filesystem's directory
//! at its path, until an install at the bound needs its place: the node vacant
//! the longest goes first. A [`NodeId`] carries the generation of its place,
//! so one of a node that went names no other node; a request on it is answered
//! `IoError`, never `NotFound`, since its directory may be there still.
//!
//! A component follows the namespace protocol's name rule
//! ([`validate_name`], at most
//! [`MAX_NAME_LEN`](namespace_protocol::MAX_NAME_LEN) bytes).
//!
//! The tree holds cap slot numbers but makes no syscall, so the crate is
//! pure and host-tested — see
//! [coding-standards.md](../../../../docs/coding-standards.md#d-testing-invariants).

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod fallthrough;
mod spelling;

use alloc::vec::Vec;

use namespace_protocol::{
    EntryName, EntryTarget, EntryView, MemoryReply, NamespaceBackend, NamespaceRights, NodeId,
    NodeKind, NodeStat, NsError, validate_name,
};
use restart_budget::RestartBudget;

pub use crate::fallthrough::Fallthrough;
pub use crate::spelling::may_name_same;

/// Sentinel marking "no node" in `parent` / `first_child` /
/// `next_sibling` links, above every index of a pool of [`MAX_NODES`].
const NONE: u32 = u32::MAX;

/// The most nodes the tree holds, the root included
/// (`docs/limits.md` § Userspace Limits).
pub const MAX_NODES: usize = 1 << INDEX_BITS;

/// The bits of a [`NodeId`] that hold the node's pool index.
const INDEX_BITS: u32 = 12;

/// The generation a pool index is used under last. A node of it stays for the
/// life of the tree, since no later node could be told from it.
const LAST_GENERATION: u32 = (1 << 27) - 1;

/// The highest [`NodeId`] a node of the tree has: an id above it is free for
/// what a session endpoint serves beside the tree.
pub const MAX_NODE_ID: u64 = ((LAST_GENERATION as u64) << INDEX_BITS) | (MAX_NODES as u64 - 1);

/// The most mounts the tree holds at once, counting the root mount and
/// every mount restarting, or whose removal has begun and not finished: one wait-set member
/// each in vfsd's watch set beside its device-class watch
/// (`services/vfsd/docs/namespace-composition.md` § Mount record).
pub const MAX_MOUNTS: usize = 1023;

/// The record of one mount: what vfsd holds to reach its driver and to
/// tear it down. The tree stores the record and makes no syscall on it;
/// the meaning of each slot is vfsd's
/// (`services/vfsd/docs/namespace-composition.md` § Mount record).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mount
{
    /// The cap the tree resolves the mount through. Below `/`, the
    /// *unbadged* SEND on the driver's namespace endpoint: each
    /// `NS_LOOKUP` that crosses the mount mints a freshly-attenuated
    /// badged SEND from it (see `EntryTarget::External`), and it is never
    /// handed out directly. For `/`, the *badged* SEND on the root fs that
    /// unmatched lookups on the synthetic root forward to.
    pub cap: u64,
    /// The `RECEIVE` half of the driver's service endpoint, from which the
    /// cap the driver receives on derives.
    pub receive: u64,
    /// The clients' half of the driver's service endpoint, its unbadged
    /// `SEND|GRANT|IDENTIFY`, from which every other cap on it derives.
    pub clients: u64,
    /// procmgr's process handle for the driver.
    pub process: u64,
    /// `RECV` on the event queue the driver's deaths post to.
    pub death_queue: u64,
    /// The grant cap of the `REGISTER_PARTITION` reply, which ends the
    /// driver's grant of the mounted partition.
    pub grant: u64,
    /// The index, in vfsd's disk list, of the disk that holds the
    /// mounted partition.
    pub disk: usize,
    /// The first LBA of the mounted partition on its disk. With `disk`, it
    /// names the partition, which [`VfsdRootBackend::holds_partition`]
    /// matches.
    pub first_lba: u64,
    /// The mounted partition's length in blocks, with `first_lba` the range
    /// a restart registers again for its new driver.
    pub length_lba: u64,
    /// The driver instance: a number vfsd gives each driver it starts, never
    /// reused, under which it keeps each session's endpoint to that driver,
    /// so no endpoint made for a dead driver serves its successor.
    pub instance: u64,
}

/// Why [`VfsdRootBackend::begin_unmount`] refused a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnmountError
{
    /// The node is the synthetic root: the root mount is never removed.
    Root,
    /// No mount is on the node, or the id names no node of the tree.
    NotMounted,
    /// The mount is restarting, or its removal has already begun.
    InProgress,
}

/// Why [`VfsdRootBackend::begin_restart`] refused a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestartError
{
    /// The node is the synthetic root: the root mount is never restarted.
    Root,
    /// No mount is on the node, or the id names no node of the tree.
    NotMounted,
    /// The mount is already restarting, or its removal has begun.
    InProgress,
    /// The mount's restart budget is spent for the open window
    /// ([`RestartBudget::try_charge`]).
    BudgetSpent,
}

/// What a node holds besides its links.
#[derive(Clone, Copy)]
enum Slot
{
    /// No mount: a synthetic intermediate, or a vacant node.
    Empty,
    /// A mount that lookups cross, with the restart budget of its driver.
    Mounted
    {
        mount: Mount, budget: RestartBudget
    },
    /// A mount whose driver died and is being started again: the node stays
    /// visible, a lookup that would cross it is answered `NsError::IoError`,
    /// and no install may take the node until
    /// [`VfsdRootBackend::finish_restart`] or
    /// [`VfsdRootBackend::abandon_restart`]. `mount` is the dead driver's
    /// record.
    Restarting
    {
        mount: Mount, budget: RestartBudget
    },
    /// A mount whose removal has begun: no lookup crosses it, and no
    /// install may take the node until [`VfsdRootBackend::remove_mount`]
    /// or [`VfsdRootBackend::restore_mount`], which gives the mount back its
    /// budget.
    Unmounting
    {
        mount: Mount, budget: RestartBudget
    },
}

/// One node in the synthetic-root tree.
///
/// A node holding a mounted [`Slot`] is a *terminal* (a mount point); a
/// node with no mount but a mount somewhere below it is a *synthetic
/// intermediate*, which hosts a multi-component mount path; a node holding
/// nothing at or below it ([`Self::held`]) is vacant.
struct TreeNode
{
    /// Path component captured when the node was made; empty on the root.
    name: Vec<u8>,
    /// Which use of its pool index the node is, the high part of its
    /// [`NodeId`].
    generation: u32,
    parent: u32,
    first_child: u32,
    next_sibling: u32,
    /// The mount on this node, if any, with its state.
    slot: Slot,
    /// Mounts in [`Slot::Mounted`] or [`Slot::Restarting`] state in this
    /// node's subtree, the node itself included, and one for each sealed node
    /// there. A node other than the root is visible (lookups, listings, and
    /// shadowing see it) exactly when this is non-zero.
    live: u32,
    /// Whether the node is sealed ([`VfsdRootBackend::seal`]).
    sealed: bool,
    /// Sealed nodes in this node's subtree, the node itself included: a node
    /// with a non-zero count is a sealed node or one above it, whose name in
    /// any spelling gives a session no root
    /// ([`VfsdRootBackend::session_root`]).
    seals: u32,
    /// Whether the node is kept on the root filesystem
    /// ([`VfsdRootBackend::keep`]).
    kept: bool,
    /// Kept nodes in this node's subtree, the node itself included: no mount
    /// is installed on a node with a non-zero count other than the root
    /// ([`VfsdRootBackend::can_install`]).
    keeps: u32,
    /// What keeps the node in the tree: the mounts in any state, the seals and
    /// the keeps in its subtree, the node itself included, and the nodes there
    /// of [`LAST_GENERATION`]. Zero on a vacant node, whose descendants are
    /// then vacant too.
    held: u32,
    /// When the node was last left vacant, in the tree's count of such events
    /// ([`VfsdRootBackend::vacated`]). A node is left vacant after every node
    /// below it, so of the vacant nodes the one with the lowest count is a leaf.
    vacated: u64,
}

// The bytes `docs/limits.md` gives a node, its name aside.
const _: () = assert!(size_of::<TreeNode>() == 184);

impl TreeNode
{
    /// A node named `name` below `parent`, before `next_sibling` among its
    /// children, held once and holding nothing yet.
    const fn new(name: Vec<u8>, generation: u32, parent: u32, next_sibling: u32) -> Self
    {
        Self {
            name,
            generation,
            parent,
            first_child: NONE,
            next_sibling,
            slot: Slot::Empty,
            live: 0,
            sealed: false,
            seals: 0,
            kept: false,
            keeps: 0,
            held: 1,
            vacated: 0,
        }
    }

    /// The mount lookups cross on this node, if one is mounted.
    fn mounted(&self) -> Option<&Mount>
    {
        match &self.slot
        {
            Slot::Mounted { mount, .. } => Some(mount),
            Slot::Empty | Slot::Restarting { .. } | Slot::Unmounting { .. } => None,
        }
    }

    /// Whether this node holds a mount it counts in [`Self::live`]: one
    /// lookups cross, or one restarting.
    fn holds_live_mount(&self) -> bool
    {
        match self.slot
        {
            Slot::Mounted { .. } | Slot::Restarting { .. } => true,
            Slot::Empty | Slot::Unmounting { .. } => false,
        }
    }
}

/// In-process synthetic root for vfsd.
///
/// Mutated by service-loop threads when a `MOUNT` request lands; read
/// by the namespace-loop thread on each `NS_*` request. Concurrency
/// is supplied by the caller (`VfsdRuntime` wraps this backend in a
/// lock, `lock::Locked`).
pub struct VfsdRootBackend
{
    /// The synthetic root, pool index 0. Held apart from `nodes` so an
    /// empty tree needs no allocation.
    root: TreeNode,
    /// Every other node; pool index `i` (from 1) is `nodes[i - 1]`. Each is
    /// linked below its parent, and at most [`MAX_NODES`] - 1 are there.
    nodes: Vec<TreeNode>,
    /// Nodes holding a mount, mounted, restarting, or being removed; at most
    /// [`MAX_MOUNTS`].
    mounts: usize,
    /// How many times a node was left vacant.
    vacated: u64,
}

/// How a path lies in the tree, as [`VfsdRootBackend::path_plan`] reads it.
struct PathPlan
{
    /// The deepest node the path names, the root when it names none.
    deepest: u32,
    /// How many of the path's components, its last ones, name no node.
    missing: usize,
}

impl Default for VfsdRootBackend
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl VfsdRootBackend
{
    /// An empty tree: only the synthetic root, with no root mount.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            // The synthetic root has no name. Its parent is NONE, so a walk
            // up the tree ends there.
            root: TreeNode::new(Vec::new(), 0, NONE, NONE),
            nodes: Vec::new(),
            mounts: 0,
            vacated: 0,
        }
    }

    /// Install one mount.
    ///
    /// Walks `path`'s components, creating synthetic intermediates on
    /// demand, and stores `mount` on the final node, which lookups then
    /// cross through `mount.cap`. The empty path (`/`) instead stores
    /// `mount` on the synthetic root (the root mount), whose `mount.cap` is
    /// what every name that falls through is looked up on.
    ///
    /// `mount.cap`'s kind is the caller's responsibility and differs by
    /// role: a terminal mount passes the peer driver's *unbadged*
    /// namespace endpoint (each crossing `NS_LOOKUP` mints an attenuated
    /// badge from it); the root mount passes a *badged* SEND on the root
    /// fs (the fall-through forwarder pre-composes the caller's rights).
    ///
    /// A new node takes the place of a vacant one, the one vacant the longest
    /// first, when the tree holds [`MAX_NODES`]; the nodes on the path, and
    /// those with a mount, a seal or a keep at or below them, stay.
    ///
    /// Returns `false`, leaving the tree unchanged, for a path
    /// [`Self::can_install`] refuses, or when the new nodes cannot be
    /// allocated.
    pub fn install(&mut self, path: &[u8], mount: Mount) -> bool
    {
        self.try_install(path, mount).is_some()
    }

    /// [`Self::install`], `None` on a refusal.
    fn try_install(&mut self, path: &[u8], mount: Mount) -> Option<()>
    {
        let plan = self.install_plan(path)?;
        let idx = self.hold_path(path, &plan)?;
        self.node_mut(idx)?.slot = Slot::Mounted {
            mount,
            budget: RestartBudget::new(),
        };
        self.each_up(idx, |n| n.live = n.live.saturating_add(1));
        self.mounts = self.mounts.saturating_add(1);
        Some(())
    }

    /// Whether [`Self::install`] would accept `path` against the current
    /// tree: the tree holds fewer than [`MAX_MOUNTS`] mounts, the root is
    /// not yet mounted (for `/`), every component passes
    /// [`validate_name`] and is no other spelling of a child with something
    /// mounted, sealed or kept at or below it ([`may_name_same`]), the final
    /// node holds no mount (one restarting or
    /// being removed included), the path is not kept ([`Self::keep`]), below a
    /// kept node or above one, nor below a sealed one ([`Self::seal`]), and
    /// the new nodes fit [`MAX_NODES`], vacant ones making room. The MOUNT
    /// path checks this before it registers a
    /// partition or spawns a driver, so a mount `install` would reject
    /// acquires nothing; what remains to be handled after the spawn is an
    /// allocation failure in `install` itself, and another MOUNT that landed
    /// in between and took the path or the last room.
    #[must_use]
    pub fn can_install(&self, path: &[u8]) -> bool
    {
        self.install_plan(path).is_some()
    }

    /// Read-only walk behind [`Self::install`] and [`Self::can_install`]:
    /// how `path` lies in the tree, or `None` when `install` must reject it.
    fn install_plan(&self, path: &[u8]) -> Option<PathPlan>
    {
        if self.mounts >= MAX_MOUNTS
        {
            return None;
        }
        let plan = self.path_plan(path)?;
        let mut above = plan.deepest;
        if plan.missing == 0
        {
            // The path is already a mount point, restarting or being removed
            // (for `/`, a second root mount would leak the running driver), or
            // lies above a kept node, which only the root may.
            let last = self.node(plan.deepest)?;
            if !matches!(last.slot, Slot::Empty) || (plan.deepest != 0 && last.keeps != 0)
            {
                return None;
            }
            above = last.parent;
        }
        while let Some(node) = self.node(above)
        {
            // The path goes on below a sealed or a kept node.
            if node.sealed || node.kept
            {
                return None;
            }
            above = node.parent;
        }
        Some(plan)
    }

    /// Seal the node `path` names, creating it and the nodes above it as
    /// synthetic intermediates when they do not exist: from now on it is
    /// visible whatever its mount's state, nothing falls through from it, and
    /// no spelling of it or of a node above it falls through from the node
    /// that holds it. A mount may still be installed on it, never
    /// below it, and lookups cross that mount while it is mounted. A seal is
    /// never undone. vfsd seals before its first mount below `/`, so no cap on
    /// a node vacated earlier under another spelling of the path is out.
    ///
    /// Returns `true` when the node is sealed, already or now; `false`,
    /// leaving the tree unchanged, for the root, a component that fails
    /// [`validate_name`] or is another spelling of a child with something
    /// mounted, sealed or kept at or below it ([`may_name_same`]), or a tree
    /// that cannot hold the new nodes.
    pub fn seal(&mut self, path: &[u8]) -> bool
    {
        self.try_seal(path).is_some()
    }

    /// [`Self::seal`], `None` on a refusal.
    fn try_seal(&mut self, path: &[u8]) -> Option<()>
    {
        let plan = self.path_plan(path)?;
        if plan.missing == 0
        {
            if plan.deepest == 0
            {
                return None;
            }
            if self.node(plan.deepest)?.sealed
            {
                return Some(());
            }
        }
        let idx = self.hold_path(path, &plan)?;
        self.node_mut(idx)?.sealed = true;
        self.each_up(idx, |n| {
            n.live = n.live.saturating_add(1);
            n.seals = n.seals.saturating_add(1);
        });
        Some(())
    }

    /// Keep the node `path` names on the root filesystem, creating it and the
    /// nodes above it when they do not exist: from now on no
    /// mount is installed on it, below it, or on a node above it other than
    /// the root ([`Self::can_install`]), so no mount hides the root
    /// filesystem's directory at `path` or moves what is below it to another
    /// filesystem. A kept node holds no mount and counts nothing in `live`, so
    /// it is not visible on its own account and its name falls through to the
    /// root filesystem. A keep is never undone.
    ///
    /// Returns `true` when the node is kept, already or now; `false`, leaving
    /// the tree unchanged, for the root, a component that fails
    /// [`validate_name`] or is another spelling of a child with something
    /// mounted, sealed or kept at or below it ([`may_name_same`]), a path with
    /// a mount on it, below it, or on a node
    /// above it other than the root (one restarting or being removed
    /// included), or a tree that cannot hold the new nodes.
    pub fn keep(&mut self, path: &[u8]) -> bool
    {
        self.try_keep(path).is_some()
    }

    /// [`Self::keep`], `None` on a refusal.
    fn try_keep(&mut self, path: &[u8]) -> Option<()>
    {
        let plan = self.path_plan(path)?;
        if plan.missing == 0
        {
            if plan.deepest == 0 || self.holds_mount_below(plan.deepest)
            {
                return None;
            }
            if self.node(plan.deepest)?.kept
            {
                return Some(());
            }
        }
        let mut cur = plan.deepest;
        while cur != 0
        {
            let node = self.node(cur)?;
            if !matches!(node.slot, Slot::Empty)
            {
                return None;
            }
            cur = node.parent;
        }
        let idx = self.hold_path(path, &plan)?;
        self.node_mut(idx)?.kept = true;
        self.each_up(idx, |n| n.keeps = n.keeps.saturating_add(1));
        Some(())
    }

    /// Whether a node strictly below the node at `idx` holds a mount, one
    /// restarting or being removed included.
    fn holds_mount_below(&self, idx: u32) -> bool
    {
        self.nodes
            .iter()
            .filter(|n| !matches!(n.slot, Slot::Empty))
            .any(|mut node| {
                loop
                {
                    if node.parent == idx
                    {
                        return true;
                    }
                    match self.node(node.parent)
                    {
                        Some(parent) => node = parent,
                        None => return false,
                    }
                }
            })
    }

    /// How `path` lies in the tree; `None` when the tree cannot take it: a
    /// component fails [`validate_name`], or is another spelling of a child
    /// with something mounted, sealed or kept at or below it, or the tree has
    /// no room for the nodes the path lacks. Room is what [`MAX_NODES`]
    /// leaves, and every vacant node that is not on the path.
    fn path_plan(&self, path: &[u8]) -> Option<PathPlan>
    {
        let mut plan = PathPlan {
            deepest: 0,
            missing: 0,
        };
        let mut vacant_on_path = 0usize;
        for component in path_components(path)
        {
            validate_name(component).ok()?;
            if plan.missing != 0
            {
                // Bounded by the path's length.
                plan.missing = plan.missing.saturating_add(1);
                continue;
            }
            let clashes = self.children(plan.deepest).any(|(_, child)| {
                child.held != 0 && child.name != component && may_name_same(component, &child.name)
            });
            if clashes
            {
                return None;
            }
            match self.find_child(plan.deepest, component)
            {
                Some(child) =>
                {
                    plan.deepest = child;
                    if self.node(child)?.held == 0
                    {
                        vacant_on_path = vacant_on_path.saturating_add(1);
                    }
                }
                None => plan.missing = 1,
            }
        }
        let vacant = self.nodes.iter().filter(|n| n.held == 0).count();
        let room = self
            .unused()
            .saturating_add(vacant)
            .saturating_sub(vacant_on_path);
        (plan.missing <= room).then_some(plan)
    }

    /// How many nodes the pool may still grow by.
    fn unused(&self) -> usize
    {
        // The root is one of `MAX_NODES`.
        MAX_NODES.saturating_sub(self.nodes.len().saturating_add(1))
    }

    /// Hold every node of `path`, which `plan` describes, once more
    /// ([`TreeNode::held`]), and return its last one. The nodes the path
    /// lacks are made, in the pool's free room and then in the place of vacant
    /// nodes. `None`, leaving the tree unchanged, when their memory cannot be
    /// allocated.
    ///
    /// The caller made `plan` on this tree and gives the hold a mount, a seal
    /// or a keep on the node returned.
    fn hold_path(&mut self, path: &[u8], plan: &PathPlan) -> Option<u32>
    {
        let mut names: Vec<Vec<u8>> = Vec::new();
        names.try_reserve_exact(plan.missing).ok()?;
        let present = path_components(path).count().saturating_sub(plan.missing);
        for component in path_components(path).skip(present)
        {
            let mut name = Vec::new();
            name.try_reserve_exact(component.len()).ok()?;
            name.extend_from_slice(component);
            names.push(name);
        }
        self.nodes
            .try_reserve(plan.missing.min(self.unused()))
            .ok()?;

        // Nothing below allocates or fails: every push lands in reserved
        // capacity, and the plan counted a vacant node for each new one past
        // it. The nodes on the path are held first, so none of them is one.
        self.each_up(plan.deepest, |n| n.held = n.held.saturating_add(1));
        let mut current = plan.deepest;
        for name in names
        {
            current = self.add_child(current, name)?;
        }
        Some(current)
    }

    /// Make a node named `name` below the node at `parent`, held once: in the
    /// pool's reserved room while it may grow, then in the place of the node
    /// vacant the longest, under the place's next generation. `None` when
    /// there is neither.
    fn add_child(&mut self, parent: u32, name: Vec<u8>) -> Option<u32>
    {
        let idx = if self.unused() > 0
        {
            let idx = u32::try_from(self.nodes.len().saturating_add(1)).ok()?;
            let next_sibling = self.node(parent)?.first_child;
            self.nodes
                .push(TreeNode::new(name, 0, parent, next_sibling));
            idx
        }
        else
        {
            let idx = self.evict()?;
            let next_sibling = self.node(parent)?.first_child;
            let node = self.node_mut(idx)?;
            // Below `LAST_GENERATION`, whose nodes are never vacant.
            let generation = node.generation.saturating_add(1);
            *node = TreeNode::new(name, generation, parent, next_sibling);
            idx
        };
        self.node_mut(parent)?.first_child = idx;
        if self.node(idx)?.generation == LAST_GENERATION
        {
            self.each_up(idx, |n| n.held = n.held.saturating_add(1));
        }
        Some(idx)
    }

    /// Take the node vacant the longest, a leaf, out of its parent's children
    /// and return its pool index, for a new node to take; `None` when no node
    /// is vacant.
    fn evict(&mut self) -> Option<u32>
    {
        let (at, victim) = self
            .nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| n.held == 0 && n.first_child == NONE)
            .min_by_key(|(_, n)| n.vacated)?;
        let idx = u32::try_from(at.saturating_add(1)).ok()?;
        let (parent, next) = (victim.parent, victim.next_sibling);
        let before = self
            .children(parent)
            .find(|(_, n)| n.next_sibling == idx)
            .map(|(i, _)| i);
        match before
        {
            Some(before) => self.node_mut(before)?.next_sibling = next,
            None => self.node_mut(parent)?.first_child = next,
        }
        Some(idx)
    }

    /// Apply `step` to the node at `idx` and to each of its ancestors, the
    /// root included.
    fn each_up(&mut self, idx: u32, step: impl Fn(&mut TreeNode))
    {
        let mut cur = idx;
        while let Some(node) = self.node_mut(cur)
        {
            step(node);
            cur = node.parent;
        }
    }

    /// The id of the existing node `path` names (`NodeId::ROOT` for `/`),
    /// vacant nodes included, or `None` when a component names no node.
    #[must_use]
    pub fn find(&self, path: &[u8]) -> Option<NodeId>
    {
        let idx = path_components(path)
            .try_fold(0u32, |idx, component| self.find_child(idx, component))?;
        self.id_of(idx)
    }

    /// Begin removing the mount on `node`: from now on no
    /// lookup crosses it, its name falls through to the root filesystem
    /// unless a mount below it keeps the node visible as an intermediate,
    /// and no install may take the node until [`Self::remove_mount`]
    /// finishes the removal or [`Self::restore_mount`] undoes it.
    /// Returns the mount's record.
    ///
    /// # Errors
    ///
    /// [`UnmountError::Root`] for the synthetic root,
    /// [`UnmountError::NotMounted`] for a node holding no mount or an
    /// id that names no node of the tree, and [`UnmountError::InProgress`] when the
    /// mount is restarting or its removal has already begun. A refusal
    /// changes nothing.
    pub fn begin_unmount(&mut self, node: NodeId) -> Result<Mount, UnmountError>
    {
        let idx = self.index_of(node).ok_or(UnmountError::NotMounted)?;
        if idx == 0
        {
            return Err(UnmountError::Root);
        }
        let node = self.node_mut(idx).ok_or(UnmountError::NotMounted)?;
        let (mount, budget) = match node.slot
        {
            Slot::Mounted { mount, budget } => (mount, budget),
            Slot::Restarting { .. } | Slot::Unmounting { .. } =>
            {
                return Err(UnmountError::InProgress);
            }
            Slot::Empty => return Err(UnmountError::NotMounted),
        };
        node.slot = Slot::Unmounting { mount, budget };
        self.each_up(idx, |n| n.live = n.live.saturating_sub(1));
        Ok(mount)
    }

    /// Begin restarting the mount on `node`, whose driver died:
    /// charge one restart to the mount's budget at monotonic time `now_ns`
    /// and hold the mount restarting. From now on no lookup crosses it and a
    /// lookup that would is answered `NsError::IoError`, while its name
    /// stays visible, so it never falls through to the root filesystem; no
    /// install may take the node, and [`Self::begin_unmount`] refuses it,
    /// until [`Self::finish_restart`] or [`Self::abandon_restart`]. Returns
    /// the dead driver's record.
    ///
    /// # Errors
    ///
    /// [`RestartError::Root`] for the synthetic root,
    /// [`RestartError::NotMounted`] for a node holding no mount or an id that
    /// names no node of the tree, [`RestartError::InProgress`] when the mount is
    /// already restarting or its removal has begun, and
    /// [`RestartError::BudgetSpent`] when the budget's open window has no
    /// restart left. A refusal changes nothing.
    pub fn begin_restart(&mut self, node: NodeId, now_ns: u64) -> Result<Mount, RestartError>
    {
        let idx = self.index_of(node).ok_or(RestartError::NotMounted)?;
        if idx == 0
        {
            return Err(RestartError::Root);
        }
        let node = self.node_mut(idx).ok_or(RestartError::NotMounted)?;
        let (mount, mut budget) = match node.slot
        {
            Slot::Mounted { mount, budget } => (mount, budget),
            Slot::Restarting { .. } | Slot::Unmounting { .. } =>
            {
                return Err(RestartError::InProgress);
            }
            Slot::Empty => return Err(RestartError::NotMounted),
        };
        // A refused charge charges nothing (`try_charge`), so the refusal
        // leaves the slot as it was.
        if !budget.try_charge(now_ns)
        {
            return Err(RestartError::BudgetSpent);
        }
        node.slot = Slot::Restarting { mount, budget };
        Ok(mount)
    }

    /// End the restart [`Self::begin_restart`] began on `node`
    /// with the new driver's record `mount`: lookups cross it from now on,
    /// and the mount keeps the budget the restart was charged to. `false`,
    /// changing nothing, when no restart is under way on the node.
    pub fn finish_restart(&mut self, node: NodeId, mount: Mount) -> bool
    {
        let Some(node) = self.index_of(node).and_then(|idx| self.node_mut(idx))
        else
        {
            return false;
        };
        let Slot::Restarting { budget, .. } = node.slot
        else
        {
            return false;
        };
        node.slot = Slot::Mounted { mount, budget };
        true
    }

    /// Give up the restart [`Self::begin_restart`] began on
    /// `node`: the mount becomes one whose removal has begun, as after
    /// [`Self::begin_unmount`], so its name falls through to the root
    /// filesystem unless a mount below it keeps the node visible, and
    /// [`Self::remove_mount`] finishes it. Returns the dead driver's record;
    /// `None`, changing nothing, when no restart is under way on the node.
    pub fn abandon_restart(&mut self, node: NodeId) -> Option<Mount>
    {
        let idx = self.index_of(node)?;
        let node = self.node_mut(idx)?;
        let Slot::Restarting { mount, budget } = node.slot
        else
        {
            return None;
        };
        node.slot = Slot::Unmounting { mount, budget };
        self.each_up(idx, |n| n.live = n.live.saturating_sub(1));
        Some(mount)
    }

    /// Finish removing the mount whose removal [`Self::begin_unmount`]
    /// began on `node`: clear its record, which is returned; the mount no
    /// longer counts toward [`MAX_MOUNTS`]. The node, and each above it, is
    /// left vacant when nothing else is mounted, sealed or kept at or below it.
    /// `None`, changing nothing, when no removal has begun on the node.
    pub fn remove_mount(&mut self, node: NodeId) -> Option<Mount>
    {
        let idx = self.index_of(node)?;
        let node = self.node_mut(idx)?;
        let Slot::Unmounting { mount, .. } = node.slot
        else
        {
            return None;
        };
        node.slot = Slot::Empty;
        self.mounts = self.mounts.saturating_sub(1);
        let mut cur = idx;
        let mut vacated = self.vacated;
        while let Some(node) = self.node_mut(cur)
        {
            node.held = node.held.saturating_sub(1);
            if node.held == 0
            {
                // A `u64` does not run out of removals.
                vacated = vacated.saturating_add(1);
                node.vacated = vacated;
            }
            cur = node.parent;
        }
        self.vacated = vacated;
        Some(mount)
    }

    /// The node holding the first mount lookups cross whose record
    /// `matches`, the root first, then the other nodes in pool order; a
    /// mount restarting, or whose removal has begun, is skipped. vfsd finds the mount a
    /// death queue belongs to, and the mounts of a removed disk, with it.
    #[must_use]
    pub fn find_mounted(&self, matches: impl Fn(&Mount) -> bool) -> Option<NodeId>
    {
        core::iter::once(&self.root)
            .chain(self.nodes.iter())
            .position(|n| n.mounted().is_some_and(&matches))
            .and_then(|i| self.id_of(u32::try_from(i).ok()?))
    }

    /// Whether a mount in the tree, mounted, restarting or being removed, is
    /// of the partition at `first_lba` on the disk at index `disk`. vfsd
    /// refuses a second mount of a partition with it, in the hold of the
    /// install, so no two drivers serve one partition: a removal's driver may
    /// still write until the removal finishes, and a restart's new driver
    /// serves the partition when it lands.
    #[must_use]
    pub fn holds_partition(&self, disk: usize, first_lba: u64) -> bool
    {
        core::iter::once(&self.root)
            .chain(self.nodes.iter())
            .any(|n| match &n.slot
            {
                Slot::Mounted { mount: m, .. }
                | Slot::Restarting { mount: m, .. }
                | Slot::Unmounting { mount: m, .. } => m.disk == disk && m.first_lba == first_lba,
                Slot::Empty => false,
            })
    }

    /// Whether `node` holds a mount, mounted, restarting or being
    /// removed: from its install until [`Self::remove_mount`], whatever path
    /// spelled its mount point. vfsd's owners notices follow it on
    /// `/data/owners`.
    #[must_use]
    pub fn holds_mount(&self, node: NodeId) -> bool
    {
        self.index_of(node)
            .and_then(|idx| self.node(idx))
            .is_some_and(|node| !matches!(node.slot, Slot::Empty))
    }

    /// The record of the mount lookups cross on `node`; `None`
    /// for a node holding none, one restarting or being removed included.
    #[must_use]
    pub fn mounted(&self, node: NodeId) -> Option<Mount>
    {
        let idx = self.index_of(node)?;
        self.node(idx).and_then(TreeNode::mounted).copied()
    }

    /// Undo [`Self::begin_unmount`] on `node`: lookups cross the
    /// mount again and its name is visible again, as before the unmount
    /// began. Used when the driver refuses the unmount. `false`, changing
    /// nothing, when no removal has begun on the node.
    pub fn restore_mount(&mut self, node: NodeId) -> bool
    {
        let Some(idx) = self.index_of(node)
        else
        {
            return false;
        };
        let Some(node) = self.node_mut(idx)
        else
        {
            return false;
        };
        let Slot::Unmounting { mount, budget } = node.slot
        else
        {
            return false;
        };
        node.slot = Slot::Mounted { mount, budget };
        self.each_up(idx, |n| n.live = n.live.saturating_add(1));
        true
    }

    /// The absolute path of `node`: it begins with `/` and
    /// uses `/` separators. Returns `None` if the id names no node of the tree
    /// or the path cannot be allocated.
    #[must_use]
    pub fn path_of(&self, node: NodeId) -> Option<Vec<u8>>
    {
        let idx = self.index_of(node)?;
        if idx == 0
        {
            let mut root = Vec::new();
            root.try_reserve_exact(1).ok()?;
            root.push(b'/');
            return Some(root);
        }
        // Walk to the root collecting indices.
        let mut chain = Vec::new();
        let mut len = 0usize;
        let mut cur = idx;
        while cur != 0
        {
            let node = self.node(cur)?;
            chain.try_reserve(1).ok()?;
            chain.push(cur);
            len = len.saturating_add(node.name.len().saturating_add(1));
            cur = node.parent;
        }
        let mut out = Vec::new();
        out.try_reserve_exact(len).ok()?;
        // Emit components in root-first order separated by `/`.
        for &i in chain.iter().rev()
        {
            out.push(b'/');
            out.extend_from_slice(&self.node(i)?.name);
        }
        Some(out)
    }

    /// Badged SEND on the root mount's namespace endpoint, or `0` if
    /// no root mount has been installed. Consulted by mount-config
    /// parsing.
    #[must_use]
    pub fn root_mount_cap(&self) -> u64
    {
        self.root.mounted().map_or(0, |mount| mount.cap)
    }

    /// Where a name none of `node`'s visible children may have is looked up,
    /// and what a listing of `node` goes on with after them: the root
    /// filesystem's directory at the node's path, copied, so the caller asks
    /// the root filesystem with the tree unlocked. `None` for a sealed node,
    /// where the tree alone answers.
    ///
    /// # Errors
    ///
    /// What to answer the request when the directory cannot be named:
    /// `IoError` for an id whose node has left the tree, or before the root
    /// mount, and `OutOfResources` when the path cannot be allocated.
    pub fn falls_through(&self, node: NodeId) -> Result<Option<Fallthrough>, NsError>
    {
        let idx = self.index_of(node).ok_or(NsError::IoError)?;
        if self.node(idx).ok_or(NsError::IoError)?.sealed
        {
            return Ok(None);
        }
        let root = self.root.mounted().ok_or(NsError::IoError)?.cap;
        // Most walks start at `/`, whose empty path allocates nothing.
        let path = if idx == 0
        {
            Vec::new()
        }
        else
        {
            self.path_of(node).ok_or(NsError::OutOfResources)?
        };
        Ok(Some(Fallthrough { root, path }))
    }

    /// Whether a visible child of `node` has the name `name`, or may name the
    /// same entry of the root filesystem ([`may_name_same`]): such a name does
    /// not fall through, and the root filesystem's entry of it is not listed.
    /// The root filesystem would otherwise serve its own directory under a
    /// mount point, or hand out a cap on one above a sealed node, under which
    /// it serves the sealed path itself. Only the
    /// first component of a path matters: the rest is resolved inside the root
    /// filesystem's directory it names. `false` for an id whose node has left
    /// the tree, which had no visible child.
    #[must_use]
    pub fn shadows(&self, node: NodeId, name: &[u8]) -> bool
    {
        self.index_of(node)
            .is_some_and(|idx| self.shadowed(idx, name, |_| true))
    }

    /// Whether a visible child of the node at `idx` that `which` picks may
    /// have the name `name`.
    fn shadowed(&self, idx: u32, name: &[u8], which: impl Fn(&TreeNode) -> bool) -> bool
    {
        self.children(idx)
            .any(|(_, n)| n.live != 0 && which(n) && may_name_same(name, &n.name))
    }

    /// Number of visible children of `node` (vacant ones are not counted), or
    /// `None` when the id names no node of the tree. `NS_READDIR` enumerates
    /// these synthetic children first; the dispatcher serves higher indices
    /// from the directory the node falls through to.
    #[must_use]
    pub fn local_child_count(&self, node: NodeId) -> Option<u32>
    {
        let visible = self
            .children(self.index_of(node)?)
            .filter(|(_, n)| n.live != 0);
        u32::try_from(visible.count()).ok()
    }

    /// The pool index of the node `id` names: its low part, when the node
    /// there is of the generation in the high part. `None` for a node that has
    /// left the tree.
    fn index_of(&self, id: NodeId) -> Option<u32>
    {
        let raw = id.raw();
        // The mask leaves fewer than 32 bits.
        let idx = u32::try_from(raw & (MAX_NODES as u64).wrapping_sub(1)).ok()?;
        let generation = raw >> INDEX_BITS;
        (u64::from(self.node(idx)?.generation) == generation).then_some(idx)
    }

    /// The id of the node at pool index `idx`, which [`Self::index_of`] reads.
    fn id_of(&self, idx: u32) -> Option<NodeId>
    {
        let generation = u64::from(self.node(idx)?.generation);
        Some(NodeId::from_raw_truncated(
            (generation << INDEX_BITS) | u64::from(idx),
        ))
    }

    /// The node at pool index `idx`, or `None` outside the pool (`NONE`
    /// included).
    fn node(&self, idx: u32) -> Option<&TreeNode>
    {
        match idx
        {
            0 => Some(&self.root),
            i => (i as usize).checked_sub(1).and_then(|k| self.nodes.get(k)),
        }
    }

    fn node_mut(&mut self, idx: u32) -> Option<&mut TreeNode>
    {
        match idx
        {
            0 => Some(&mut self.root),
            i => (i as usize)
                .checked_sub(1)
                .and_then(|k| self.nodes.get_mut(k)),
        }
    }

    /// The children of the node at pool index `parent`, vacant ones included,
    /// each with its pool index.
    fn children(&self, parent: u32) -> impl Iterator<Item = (u32, &TreeNode)>
    {
        let mut cur = self.node(parent).map_or(NONE, |n| n.first_child);
        core::iter::from_fn(move || {
            let idx = cur;
            let node = self.node(idx)?;
            cur = node.next_sibling;
            Some((idx, node))
        })
    }

    /// The child of `parent` named `name`, vacant or not.
    fn find_child(&self, parent: u32, name: &[u8]) -> Option<u32>
    {
        self.children(parent)
            .find(|(_, n)| n.name == name)
            .map(|(idx, _)| idx)
    }

    /// The child of `parent` named `name` when it is visible: a mount
    /// point, a sealed node, or a node with one below it.
    fn find_visible_child(&self, parent: u32, name: &[u8]) -> Option<u32>
    {
        self.children(parent)
            .find(|(_, n)| n.live != 0 && n.name == name)
            .map(|(idx, _)| idx)
    }

    /// The entry a lookup that ends on a synthetic directory answers with.
    fn directory(target: EntryTarget) -> EntryView
    {
        EntryView {
            target,
            kind: NodeKind::Dir,
            size_hint: 0,
            max_rights: NamespaceRights::ALL,
            visible_requires: NamespaceRights::NONE,
        }
    }
}

/// The non-empty `/`-separated components of a mount path; `/`, the empty
/// path, and all-separator paths such as `///` yield none (the root).
fn path_components(path: &[u8]) -> impl Iterator<Item = &[u8]>
{
    path.split(|&b| b == b'/').filter(|c| !c.is_empty())
}

/// `path` in the one spelling its mount is known by, the one
/// [`VfsdRootBackend::path_of`] gives its node: each non-empty component after
/// one `/`, and `/` for the root. The tree takes any spelling of a path, but
/// what compares a path's bytes, as the storage statement's lookup does, finds
/// it under this one alone. `None` when it cannot be allocated.
#[must_use]
pub fn canonical_path(path: &[u8]) -> Option<Vec<u8>>
{
    let mut out = Vec::new();
    // One byte more than `path` for the leading separator it may lack.
    out.try_reserve_exact(path.len().saturating_add(1)).ok()?;
    for component in path_components(path)
    {
        out.push(b'/');
        out.extend_from_slice(component);
    }
    if out.is_empty()
    {
        out.push(b'/');
    }
    Some(out)
}

/// The tree as vfsd's namespace endpoint serves it. A request on a node that
/// has left the tree is `IoError`: a filesystem driver answers one on a stale
/// node `NotFound`, since it drops a node only once its entry is gone, but a
/// node leaves this tree with its directory still there.
impl NamespaceBackend for VfsdRootBackend
{
    /// The visible child of `dir` named `name`. A name that falls through
    /// ([`VfsdRootBackend::falls_through`]) is `IoError` here: the dispatcher
    /// asks the root filesystem for it and never this lookup, and the tree does
    /// not know that it is not there. `NotFound` is only for a name of a sealed
    /// node and one another child shadows ([`VfsdRootBackend::shadows`]).
    fn lookup(&mut self, dir: NodeId, name: &[u8]) -> Result<EntryView, NsError>
    {
        let parent_idx = self.index_of(dir).ok_or(NsError::IoError)?;
        let Some(child_idx) = self.find_visible_child(parent_idx, name)
        else
        {
            let sealed = self.node(parent_idx).is_some_and(|n| n.sealed);
            return Err(
                if sealed || self.shadowed(parent_idx, name, |_| true)
                {
                    NsError::NotFound
                }
                else
                {
                    NsError::IoError
                },
            );
        };
        let child = self.node(child_idx).ok_or(NsError::IoError)?;
        if matches!(child.slot, Slot::Restarting { .. })
        {
            // The mount's driver is being started again: no driver serves
            // it, and its name must not fall through to the root filesystem.
            return Err(NsError::IoError);
        }
        Ok(Self::directory(
            if let Some(mount) = child.mounted()
            {
                // Terminal mount: cross into the peer fs by minting a fresh
                // attenuated badge on its endpoint at its root. vfsd mounts
                // whole filesystems, so the peer node is always the root.
                EntryTarget::External {
                    endpoint: mount.cap,
                    node: NodeId::ROOT,
                }
            }
            else
            {
                EntryTarget::Local(self.id_of(child_idx).ok_or(NsError::IoError)?)
            },
        ))
    }

    /// The visible child of `dir` at `idx` among them. Past the last,
    /// `None` only for a sealed node, which lists nothing more; for another it
    /// is `IoError`, as a name that falls through is to
    /// [`Self::lookup`].
    fn readdir_entry(&mut self, dir: NodeId, idx: u32) -> Result<Option<EntryName>, NsError>
    {
        let parent_idx = self.index_of(dir).ok_or(NsError::IoError)?;
        let entry = self
            .children(parent_idx)
            .filter(|(_, n)| n.live != 0)
            .nth(idx as usize);
        match entry
        {
            // Matches the NONE `lookup` reports: no synthetic node is
            // hidden. `install` held the name to `MAX_NAME_LEN`.
            Some((_, n)) => Ok(EntryName::new(
                &n.name,
                NodeKind::Dir,
                NamespaceRights::NONE,
            )),
            None if self.node(parent_idx).is_some_and(|n| n.sealed) => Ok(None),
            None => Err(NsError::IoError),
        }
    }

    fn may_hide_entries(&mut self, _dir: NodeId) -> bool
    {
        // No synthetic node is hidden: every entry's `visible_requires` is NONE
        // (see `lookup` and `readdir_entry`), so `NS_READDIR` can index the
        // directory directly.
        false
    }

    fn continues_walk(&mut self, dir: NodeId) -> bool
    {
        // A name that misses the synthetic children of a node that falls
        // through is answered by the root filesystem, through the
        // dispatcher's forward, which only a request addressed to that node
        // reaches. The walk ends there and the client sends the rest of its
        // path to the node's cap.
        self.index_of(dir)
            .and_then(|idx| self.node(idx))
            .is_some_and(|n| n.sealed)
    }

    fn stat(&mut self, node: NodeId) -> Result<NodeStat, NsError>
    {
        if self.index_of(node).is_none()
        {
            return Err(NsError::IoError);
        }
        Ok(NodeStat {
            size: 0,
            mtime_us: 0,
            kind: NodeKind::Dir,
        })
    }

    fn read_inline(
        &mut self,
        _file: NodeId,
        _offset: u64,
        _max_len: usize,
        _dst: &mut [u8],
    ) -> Result<usize, NsError>
    {
        Err(NsError::NotSupported)
    }

    fn read_memory(
        &mut self,
        _file: NodeId,
        _offset: u64,
        _cookie: u64,
    ) -> Result<MemoryReply, NsError>
    {
        Err(NsError::NotSupported)
    }

    fn release_memory(&mut self, _file: NodeId, _cookie: u64) {}

    fn close(&mut self, _node: NodeId) {}
}

/// Where a walk to a path inside a filesystem enters it, as
/// [`VfsdRootBackend::walk_start`] finds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalkStart
{
    /// Nowhere yet: the mount the path meets is being restarted.
    Restarting,
    /// The root of the mount on this node: the root mount's, `NodeId::ROOT`,
    /// for a path that falls through.
    Mount(NodeId),
}

/// Where a session root at a path lies in the tree, as
/// [`VfsdRootBackend::session_root`] reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionRoot
{
    /// A synthetic node no mount is crossed on: the root is
    /// minted on the session endpoint at that node, served by
    /// [`SessionTree`].
    Local(NodeId),
    /// Inside a filesystem: a mount point, below one, or below a name that
    /// falls through to the root filesystem. The root is an anchor, a cap
    /// vfsd walks to and relays to.
    Anchor,
    /// At or below a sealed node, or at another spelling of one or of a node
    /// above one ([`may_name_same`]): only
    /// an owner directory's root reaches it.
    Sealed,
    /// The path is not absolute, or a component fails [`validate_name`].
    Invalid,
}

impl VfsdRootBackend
{
    /// Where a session root at `path` lies: walked one component at a time
    /// from `/` through the visible synthetic nodes, as a lookup on the
    /// session endpoint would walk it ([`SessionTree`]). A component that
    /// names a sealed node, or may name one or a node above one in another
    /// spelling, is [`SessionRoot::Sealed`]; one that names a node with a
    /// mount, or names no visible node, is [`SessionRoot::Anchor`], since what
    /// lies there is a filesystem's, or nothing ([`Self::walk_start`]); a path that ends on a synthetic node is
    /// [`SessionRoot::Local`].
    #[must_use]
    pub fn session_root(&self, path: &[u8]) -> SessionRoot
    {
        if path.first() != Some(&b'/')
        {
            return SessionRoot::Invalid;
        }
        if path_components(path).any(|c| validate_name(c).is_err())
        {
            return SessionRoot::Invalid;
        }
        let mut cur = 0u32;
        for component in path_components(path)
        {
            let Some(child) = self.find_visible_child(cur, component)
            else
            {
                return if self.shadowed(cur, component, |n| n.seals != 0)
                {
                    SessionRoot::Sealed
                }
                else
                {
                    SessionRoot::Anchor
                };
            };
            let Some(node) = self.node(child)
            else
            {
                return SessionRoot::Invalid;
            };
            if node.sealed
            {
                return SessionRoot::Sealed;
            }
            if node.holds_live_mount()
            {
                return SessionRoot::Anchor;
            }
            cur = child;
        }
        self.id_of(cur)
            .map_or(SessionRoot::Invalid, SessionRoot::Local)
    }
}

impl VfsdRootBackend
{
    /// Where a walk to `path`, inside a filesystem, enters it, and how many
    /// of the path's components the tree consumed to get there; the rest are
    /// the filesystem's to walk. Walked one component at a time from `/`
    /// through the visible synthetic nodes: the first node with a mount
    /// lookups cross is [`WalkStart::Mount`]; a path that falls through is
    /// the root mount's from its first component on, since the synthetic
    /// nodes on it stand for the root filesystem's directories; a mount being
    /// restarted is [`WalkStart::Restarting`]. `None` when the path ends on a
    /// synthetic node, or meets a name another node shadows
    /// ([`Self::shadows`]) or a sealed node does not have.
    #[must_use]
    pub fn walk_start(&self, path: &[u8]) -> Option<(WalkStart, usize)>
    {
        let mut cur = 0u32;
        for (consumed, component) in path_components(path).enumerate()
        {
            let Some(child) = self.find_visible_child(cur, component)
            else
            {
                let answered = self.node(cur)?.sealed || self.shadowed(cur, component, |_| true);
                return (!answered).then_some((WalkStart::Mount(NodeId::ROOT), 0));
            };
            let node = self.node(child)?;
            if node.mounted().is_some()
            {
                let mount = WalkStart::Mount(self.id_of(child)?);
                return Some((mount, consumed.saturating_add(1)));
            }
            if node.holds_live_mount()
            {
                return Some((WalkStart::Restarting, consumed.saturating_add(1)));
            }
            cur = child;
        }
        None
    }
}

/// The synthetic tree as a session endpoint serves it: as
/// [`VfsdRootBackend`]'s [`NamespaceBackend`], except that
///
/// - a sealed node is always a [`EntryTarget::Local`] empty directory,
///   never crossed into the mount on it, so no walk on a session endpoint
///   reaches owners' storage; an owner directory is reached only through
///   its own root;
/// - a lookup that crosses a mount mints on the session's own endpoint to
///   the mount's driver instance, which `endpoint_to` names, never on the
///   mount's record, so the session's end, which ends that endpoint,
///   ends the cap. When the session holds none, the lookup is answered
///   `NsError::IoError` and the mount's node kept ([`Self::wanted`]), for
///   the caller to make the endpoint and serve the request again.
pub struct SessionTree<'a>
{
    tree: &'a mut VfsdRootBackend,
    endpoint_to: &'a dyn Fn(u64) -> Option<u64>,
    wanted: Option<NodeId>,
}

impl<'a> SessionTree<'a>
{
    /// The tree `tree` as a session's endpoint serves it, the session's
    /// endpoint to a driver instance (an unbadged SEND) named by
    /// `endpoint_to`.
    pub fn new(tree: &'a mut VfsdRootBackend, endpoint_to: &'a dyn Fn(u64) -> Option<u64>) -> Self
    {
        Self {
            tree,
            endpoint_to,
            wanted: None,
        }
    }

    /// The mount node a lookup crossed for which the session held no
    /// endpoint, if one did.
    #[must_use]
    pub const fn wanted(&self) -> Option<NodeId>
    {
        self.wanted
    }
}

impl NamespaceBackend for SessionTree<'_>
{
    fn lookup(&mut self, dir: NodeId, name: &[u8]) -> Result<EntryView, NsError>
    {
        let tree = &*self.tree;
        let child = tree
            .index_of(dir)
            .and_then(|parent| tree.find_visible_child(parent, name));
        if let Some((child, node)) = child.and_then(|c| Some((tree.id_of(c)?, tree.node(c)?)))
        {
            let target = if node.sealed
            {
                EntryTarget::Local(child)
            }
            else if let Some(mount) = node.mounted()
            {
                let Some(endpoint) = (self.endpoint_to)(mount.instance)
                else
                {
                    self.wanted = Some(child);
                    return Err(NsError::IoError);
                };
                EntryTarget::External {
                    endpoint,
                    node: NodeId::ROOT,
                }
            }
            else
            {
                return self.tree.lookup(dir, name);
            };
            return Ok(VfsdRootBackend::directory(target));
        }
        self.tree.lookup(dir, name)
    }

    fn readdir_entry(&mut self, dir: NodeId, idx: u32) -> Result<Option<EntryName>, NsError>
    {
        let tree = &*self.tree;
        if tree
            .index_of(dir)
            .and_then(|i| tree.node(i))
            .is_some_and(|n| n.sealed)
        {
            // A sealed node on a session endpoint lists nothing: what the
            // mount on it holds is not served there.
            return Ok(None);
        }
        self.tree.readdir_entry(dir, idx)
    }

    fn may_hide_entries(&mut self, dir: NodeId) -> bool
    {
        self.tree.may_hide_entries(dir)
    }

    fn continues_walk(&mut self, dir: NodeId) -> bool
    {
        self.tree.continues_walk(dir)
    }

    fn stat(&mut self, node: NodeId) -> Result<NodeStat, NsError>
    {
        self.tree.stat(node)
    }

    fn read_inline(
        &mut self,
        file: NodeId,
        offset: u64,
        max_len: usize,
        dst: &mut [u8],
    ) -> Result<usize, NsError>
    {
        self.tree.read_inline(file, offset, max_len, dst)
    }

    fn read_memory(
        &mut self,
        file: NodeId,
        offset: u64,
        cookie: u64,
    ) -> Result<MemoryReply, NsError>
    {
        self.tree.read_memory(file, offset, cookie)
    }

    fn release_memory(&mut self, file: NodeId, cookie: u64)
    {
        self.tree.release_memory(file, cookie);
    }

    fn close(&mut self, node: NodeId)
    {
        self.tree.close(node);
    }
}

#[cfg(test)]
mod tests
{
    use namespace_protocol::MAX_NAME_LEN;

    use super::*;

    /// Cap value standing in for a driver endpoint; the tree only stores it.
    const CAP: u64 = 7;

    /// An id no node of the installs below has.
    const UNUSED: NodeId = NodeId::from_raw_truncated(30);

    /// A mount record resolved through `cap`, its other slots distinct
    /// values derived from it, so a test can tell two records apart.
    fn mount(cap: u64) -> Mount
    {
        Mount {
            cap,
            receive: cap + 50,
            clients: cap + 100,
            process: cap + 200,
            death_queue: cap + 300,
            grant: cap + 400,
            disk: 1,
            first_lba: cap + 500,
            length_lba: cap + 600,
            instance: cap + 700,
        }
    }

    /// Install `path` at `cap` and begin its unmount, returning its node.
    fn unmounting(b: &mut VfsdRootBackend, path: &[u8], cap: u64) -> NodeId
    {
        assert!(b.install(path, mount(cap)));
        let idx = b.find(path).expect("installed path has a node");
        assert_eq!(b.begin_unmount(idx), Ok(mount(cap)));
        idx
    }

    /// `name` falls through from `node`: to the root filesystem's directory at
    /// `path` (empty for `/`), on the root mount's cap, and the tree does not
    /// say that it is not there.
    fn assert_falls_through(b: &mut VfsdRootBackend, node: NodeId, name: &[u8], path: &[u8])
    {
        assert!(!b.shadows(node, name), "{name:?} is shadowed");
        let through = Fallthrough {
            root: b.root_mount_cap(),
            path: path.to_vec(),
        };
        assert_eq!(b.falls_through(node), Ok(Some(through)));
        assert_eq!(b.lookup(node, name).err(), Some(NsError::IoError));
        assert!(!b.continues_walk(node));
    }

    #[test]
    fn find_mounted_names_the_node_of_the_matching_crossed_mount()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/", mount(CAP)));
        assert!(b.install(b"/a/esp", mount(CAP + 1)));
        assert!(b.install(b"/data", mount(CAP + 2)));
        let esp = b.find(b"/a/esp").expect("installed path has a node");
        let data = b.find(b"/data").expect("installed path has a node");
        assert_eq!(b.find_mounted(|m| m.cap == CAP), Some(NodeId::ROOT));
        assert_eq!(b.find_mounted(|m| m.cap == CAP + 1), Some(esp));
        assert_eq!(b.mounted(esp), Some(mount(CAP + 1)));
        // Several match: the root first, then pool order.
        assert_eq!(b.find_mounted(|m| m.disk == 1), Some(NodeId::ROOT));
        assert_eq!(b.find_mounted(|m| m.cap > CAP), Some(esp));
        // A mount whose removal began is not found, and its node holds no
        // crossed mount; the intermediate above it never held one.
        assert_eq!(b.begin_unmount(data), Ok(mount(CAP + 2)));
        assert_eq!(b.find_mounted(|m| m.cap == CAP + 2), None);
        assert_eq!(b.mounted(data), None);
        assert_eq!(b.mounted(b.find(b"/a").expect("intermediate")), None);
        assert_eq!(b.find_mounted(|m| m.cap == CAP + 9), None);
    }

    #[test]
    fn a_partition_is_held_while_mounted_or_being_removed()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/", mount(CAP)));
        let held = mount(CAP + 1);
        assert!(!b.holds_partition(held.disk, held.first_lba));
        assert!(b.install(b"/data", held));
        let idx = b.find(b"/data").expect("installed path has a node");
        // The root mount's partition is held too.
        assert!(b.holds_partition(1, mount(CAP).first_lba));
        assert!(b.holds_partition(held.disk, held.first_lba));
        // Another LBA on the disk, or the LBA on another disk, is not.
        assert!(!b.holds_partition(held.disk, held.first_lba + 1));
        assert!(!b.holds_partition(held.disk + 1, held.first_lba));
        // A mount being removed still holds it: its driver may still write.
        assert_eq!(b.begin_unmount(idx), Ok(held));
        assert!(b.holds_partition(held.disk, held.first_lba));
        assert!(b.restore_mount(idx));
        assert!(b.holds_partition(held.disk, held.first_lba));
        assert_eq!(b.begin_unmount(idx), Ok(held));
        assert!(b.remove_mount(idx).is_some());
        assert!(!b.holds_partition(held.disk, held.first_lba));
    }

    #[test]
    fn the_tree_refuses_a_mount_past_max_mounts_until_a_removal_finishes()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/", mount(CAP)));
        for i in 1..MAX_MOUNTS
        {
            let path = alloc::format!("/m{i}");
            assert!(b.install(path.as_bytes(), mount(CAP)), "mount {i}");
        }
        assert!(!b.can_install(b"/over"));
        assert!(!b.install(b"/over", mount(CAP)));
        // A mount being removed still holds its place.
        let idx = b.find(b"/m1").expect("installed path has a node");
        assert_eq!(b.begin_unmount(idx), Ok(mount(CAP)));
        assert!(!b.can_install(b"/over"));
        assert!(b.restore_mount(idx));
        assert_eq!(b.begin_unmount(idx), Ok(mount(CAP)));
        assert!(b.remove_mount(idx).is_some());
        assert!(b.install(b"/over", mount(CAP)));
        assert!(!b.install(b"/over2", mount(CAP)));
    }

    #[test]
    fn unmount_returns_the_record_install_stored()
    {
        let mut b = VfsdRootBackend::new();
        let idx = unmounting(&mut b, b"/esp", CAP);
        assert_eq!(b.remove_mount(idx), Some(mount(CAP)));
    }

    #[test]
    fn the_root_mount_cannot_be_unmounted()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/", mount(CAP)));
        assert_eq!(b.find(b"/"), Some(NodeId::ROOT));
        assert_eq!(b.begin_unmount(NodeId::ROOT), Err(UnmountError::Root));
        assert_eq!(b.root_mount_cap(), CAP);
    }

    #[test]
    fn unmount_of_a_node_without_a_mount_is_refused()
    {
        let mut b = VfsdRootBackend::new();
        let a = intermediate_a(&mut b);
        assert_eq!(b.begin_unmount(a), Err(UnmountError::NotMounted));
        assert_eq!(b.begin_unmount(UNUSED), Err(UnmountError::NotMounted));
        // The refusal left the intermediate visible.
        assert!(b.shadows(NodeId::ROOT, b"a"));
    }

    #[test]
    fn a_second_unmount_of_one_mount_is_refused()
    {
        let mut b = VfsdRootBackend::new();
        let idx = unmounting(&mut b, b"/esp", CAP);
        assert_eq!(b.begin_unmount(idx), Err(UnmountError::InProgress));
        // The refusal did not count the mount out twice: a sibling stays
        // visible.
        assert!(b.install(b"/data", mount(CAP)));
        assert_eq!(b.local_child_count(NodeId::ROOT), Some(1));
    }

    #[test]
    fn an_unmounting_mount_point_is_not_crossed_and_its_name_falls_through()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/", mount(CAP + 1)));
        let _ = unmounting(&mut b, b"/esp", CAP);
        assert_falls_through(&mut b, NodeId::ROOT, b"esp", b"");
        assert_eq!(b.local_child_count(NodeId::ROOT), Some(0));
    }

    #[test]
    fn a_mount_point_is_not_installable_until_its_removal_finishes()
    {
        let mut b = VfsdRootBackend::new();
        let idx = unmounting(&mut b, b"/esp", CAP);
        assert!(!b.can_install(b"/esp"));
        assert!(!b.install(b"/esp", mount(CAP + 1)));
        assert!(b.remove_mount(idx).is_some());
        assert!(b.can_install(b"/esp"));
    }

    // Defect caught: a mount whose path was spelled with a doubled or a
    // trailing slash, or one restarting or being removed, read as no mount on
    // its node, which would tell the owners watches of a loss or a return the
    // tree did not make.
    #[test]
    fn a_node_holds_its_mount_from_install_to_removal()
    {
        let mut b = VfsdRootBackend::new();
        let idx = b.find(b"/data/owners").unwrap_or(UNUSED);
        assert!(!b.holds_mount(idx));
        assert!(b.install(b"//data/owners/", mount(CAP)));
        let idx = b.find(b"/data/owners").expect("installed");
        assert!(b.holds_mount(idx));
        b.begin_restart(idx, 0).expect("restart begun");
        assert!(b.holds_mount(idx));
        assert!(b.finish_restart(idx, mount(CAP + 1)));
        b.begin_unmount(idx).expect("unmount begun");
        assert!(b.holds_mount(idx));
        assert!(b.restore_mount(idx));
        assert!(b.holds_mount(idx));
        b.begin_unmount(idx).expect("unmount begun again");
        assert!(b.remove_mount(idx).is_some());
        assert!(!b.holds_mount(idx));
        assert!(!b.holds_mount(UNUSED));
    }

    #[test]
    fn remove_mount_finishes_only_a_begun_unmount()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/esp", mount(CAP)));
        let idx = b.find(b"/esp").expect("installed");
        assert_eq!(b.remove_mount(idx), None);
        assert_eq!(b.remove_mount(UNUSED), None);
        b.lookup(NodeId::ROOT, b"esp").unwrap();
        let idx = unmounting(&mut b, b"/data", CAP);
        assert!(b.remove_mount(idx).is_some());
        assert_eq!(b.remove_mount(idx), None);
    }

    #[test]
    fn a_restored_mount_is_crossed_and_listed_again()
    {
        let mut b = VfsdRootBackend::new();
        let idx = unmounting(&mut b, b"/a/b", CAP);
        assert!(!b.shadows(NodeId::ROOT, b"a"));
        assert!(b.restore_mount(idx));
        // The intermediate above it is visible again, and the mount point
        // crosses to its driver.
        assert_eq!(b.local_child_count(NodeId::ROOT), Some(1));
        let a = b.find(b"/a").expect("installed");
        let view = b.lookup(a, b"b").expect("crossed again");
        assert_eq!(
            view.target,
            EntryTarget::External {
                endpoint: CAP,
                node: NodeId::ROOT,
            }
        );
        // The node is mounted, not mid-removal: a fresh unmount begins and
        // returns the same record, and the restore counted the mount back
        // in once, so finishing it leaves the tree empty.
        assert!(!b.can_install(b"/a/b"));
        assert_eq!(b.begin_unmount(idx), Ok(mount(CAP)));
        assert_eq!(b.remove_mount(idx), Some(mount(CAP)));
        assert_eq!(b.local_child_count(NodeId::ROOT), Some(0));
    }

    #[test]
    fn restore_mount_undoes_only_a_begun_unmount()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/esp", mount(CAP)));
        let idx = b.find(b"/esp").expect("installed");
        assert!(!b.restore_mount(idx));
        assert!(!b.restore_mount(NodeId::ROOT));
        assert!(!b.restore_mount(UNUSED));
        // A refused restore did not count the mount in twice: one unmount
        // takes the name out of the listing.
        assert_eq!(b.begin_unmount(idx), Ok(mount(CAP)));
        assert_eq!(b.local_child_count(NodeId::ROOT), Some(0));
        assert!(b.remove_mount(idx).is_some());
        // A finished removal cannot be undone.
        assert!(!b.restore_mount(idx));
        assert_eq!(b.local_child_count(NodeId::ROOT), Some(0));
    }

    #[test]
    fn a_remount_reuses_the_node_and_crosses_to_the_new_driver()
    {
        let mut b = VfsdRootBackend::new();
        let idx = unmounting(&mut b, b"/esp", CAP);
        assert!(b.remove_mount(idx).is_some());
        assert!(b.install(b"/esp", mount(CAP + 1)));
        assert_eq!(b.find(b"/esp"), Some(idx));
        let view = b.lookup(NodeId::ROOT, b"esp").expect("remounted");
        assert_eq!(
            view.target,
            EntryTarget::External {
                endpoint: CAP + 1,
                node: NodeId::ROOT,
            }
        );
    }

    #[test]
    fn an_intermediate_with_no_mount_below_is_vacant()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/", mount(CAP + 1)));
        let idx = unmounting(&mut b, b"/a/b", CAP);
        assert!(b.remove_mount(idx).is_some());
        assert_falls_through(&mut b, NodeId::ROOT, b"a", b"");
        assert_eq!(b.local_child_count(NodeId::ROOT), Some(0));
    }

    #[test]
    fn readdir_skips_a_vacant_child_between_visible_ones()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/x", mount(CAP)));
        let _ = unmounting(&mut b, b"/y", CAP);
        assert!(b.install(b"/z", mount(CAP)));
        let mut names = Vec::new();
        for i in 0..2
        {
            let entry = b.readdir_entry(NodeId::ROOT, i).expect("root resolves");
            names.push(entry.expect("entry present").as_bytes().to_vec());
        }
        names.sort();
        assert_eq!(names, vec![b"x".to_vec(), b"z".to_vec()]);
        assert_eq!(b.local_child_count(NodeId::ROOT), Some(2));
    }

    #[test]
    fn an_unmounted_node_with_a_mount_below_stays_an_intermediate()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/a", mount(CAP)));
        assert!(b.install(b"/a/b", mount(CAP + 1)));
        let a = b.find(b"/a").expect("installed");
        b.begin_unmount(a).unwrap();
        let view = b.lookup(NodeId::ROOT, b"a").expect("still visible");
        assert_eq!(view.target, EntryTarget::Local(a));
        assert!(b.shadows(NodeId::ROOT, b"a"));
    }

    #[test]
    fn a_second_root_mount_is_rejected_and_keeps_the_first()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/", mount(CAP)));
        assert!(!b.can_install(b"/"));
        assert!(!b.can_install(b"///"));
        assert!(!b.install(b"///", mount(CAP + 1)));
        assert_eq!(b.root_mount_cap(), CAP);
    }

    #[test]
    fn mounting_on_an_existing_mount_point_is_rejected()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/esp", mount(CAP)));
        assert!(!b.can_install(b"/esp"));
        assert!(!b.install(b"/esp", mount(CAP + 1)));
        assert_eq!(b.local_child_count(NodeId::ROOT), Some(1));
    }

    #[test]
    fn a_component_is_bounded_by_the_protocol_name_limit()
    {
        let mut b = VfsdRootBackend::new();
        let mut path = vec![b'/'];
        path.extend(core::iter::repeat_n(b'a', MAX_NAME_LEN + 1));
        assert!(!b.can_install(&path));
        assert!(!b.install(&path, mount(CAP)));
        assert_eq!(b.local_child_count(NodeId::ROOT), Some(0));
        path.truncate(1 + MAX_NAME_LEN);
        assert!(b.install(&path, mount(CAP)));
        let entry = b
            .readdir_entry(NodeId::ROOT, 0)
            .expect("root resolves")
            .expect("entry present");
        assert_eq!(entry.as_bytes(), &path[1..]);
    }

    #[test]
    fn a_component_the_protocol_cannot_name_is_rejected()
    {
        let mut b = VfsdRootBackend::new();
        assert!(!b.can_install(b"/a/../b"));
        assert!(!b.install(b"/a/./b", mount(CAP)));
        assert!(!b.install(b"/a\0", mount(CAP)));
        assert_eq!(b.local_child_count(NodeId::ROOT), Some(0));
    }

    #[test]
    fn two_hundred_intermediates_are_each_found()
    {
        let mut b = VfsdRootBackend::new();
        for i in 0..200
        {
            assert!(b.install(format!("/m{i}/leaf").as_bytes(), mount(CAP)));
        }
        assert_eq!(b.local_child_count(NodeId::ROOT), Some(200));
        let view = b.lookup(NodeId::ROOT, b"m199").expect("last mount found");
        let EntryTarget::Local(m199) = view.target
        else
        {
            panic!("an intermediate is local");
        };
        b.lookup(m199, b"leaf").unwrap();
    }

    #[test]
    fn path_of_a_deep_intermediate_is_not_cut_short()
    {
        // Eight 255-byte components.
        let component = "c".repeat(MAX_NAME_LEN);
        let mut path = String::new();
        for _ in 0..8
        {
            path.push('/');
            path.push_str(&component);
        }
        let mut b = VfsdRootBackend::new();
        assert!(b.install(path.as_bytes(), mount(CAP)));
        let deepest = b.find(path.as_bytes()).expect("installed");
        assert_eq!(b.path_of(deepest).as_deref(), Some(path.as_bytes()));
    }

    #[test]
    fn an_existing_intermediate_can_become_a_mount_point()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/a/b", mount(CAP)));
        assert!(b.can_install(b"/a"));
        assert!(b.install(b"/a", mount(CAP)));
        assert!(!b.can_install(b"/a"));
    }

    /// The intermediate `/a` an install of `/a/b` creates.
    fn intermediate_a(b: &mut VfsdRootBackend) -> NodeId
    {
        assert!(b.install(b"/a/b", mount(CAP)));
        b.find(b"/a").expect("the install made /a")
    }

    #[test]
    fn lookup_of_a_mount_point_crosses_to_the_peer_root()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/esp", mount(CAP)));
        let view = b.lookup(NodeId::ROOT, b"esp").expect("mount point found");
        assert_eq!(
            view.target,
            EntryTarget::External {
                endpoint: CAP,
                node: NodeId::ROOT,
            }
        );
    }

    #[test]
    fn lookup_of_an_intermediate_stays_on_the_synthetic_root()
    {
        let mut b = VfsdRootBackend::new();
        let a = intermediate_a(&mut b);
        let view = b.lookup(NodeId::ROOT, b"a").expect("intermediate found");
        assert_eq!(view.target, EntryTarget::Local(a));
    }

    #[test]
    fn readdir_lists_each_child_and_does_not_say_that_the_listing_ends()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/esp", mount(CAP)));
        assert!(b.install(b"/data", mount(CAP)));
        let mut names = Vec::new();
        for i in 0..2
        {
            let entry = b.readdir_entry(NodeId::ROOT, i).expect("root resolves");
            names.push(entry.expect("entry present").as_bytes().to_vec());
        }
        names.sort();
        assert_eq!(names, vec![b"data".to_vec(), b"esp".to_vec()]);
        // What follows them is the root filesystem's to say.
        assert_eq!(b.readdir_entry(NodeId::ROOT, 2), Err(NsError::IoError));
    }

    #[test]
    fn stat_of_an_installed_node_is_a_directory()
    {
        let mut b = VfsdRootBackend::new();
        let a = intermediate_a(&mut b);
        let stat = b.stat(a).expect("installed node resolves");
        assert_eq!(stat.kind, NodeKind::Dir);
    }

    // Defect caught: a mount path that names the storage statement's path with
    // a leading separator missing, a doubled or a trailing one, and is not
    // found there, so another partition than the statement's is mounted.
    #[test]
    fn every_spelling_of_a_mount_path_has_one_canonical_path()
    {
        for path in [
            &b"/data/owners"[..],
            b"data/owners",
            b"//data/owners",
            b"/data//owners",
            b"/data/owners/",
            b"///data///owners//",
        ]
        {
            let canonical = canonical_path(path).expect("allocated");
            assert_eq!(canonical, b"/data/owners", "{path:?}");
            let mut b = VfsdRootBackend::new();
            assert!(b.install(path, mount(CAP)));
            let node = b.find(&canonical).expect("installed");
            assert_eq!(b.path_of(node), Some(canonical));
        }
        for path in [&b""[..], b"/", b"///"]
        {
            assert_eq!(canonical_path(path).as_deref(), Some(&b"/"[..]), "{path:?}");
        }
        // A component is not judged here: the tree refuses it.
        assert_eq!(canonical_path(b"/a/../b").as_deref(), Some(&b"/a/../b"[..]));
    }

    #[test]
    fn path_of_the_root_is_a_single_slash()
    {
        let b = VfsdRootBackend::new();
        assert_eq!(b.path_of(NodeId::ROOT).as_deref(), Some(&b"/"[..]));
    }

    /// Install `path` at `cap` and begin its restart at time 0, returning
    /// its node.
    fn restarting(b: &mut VfsdRootBackend, path: &[u8], cap: u64) -> NodeId
    {
        assert!(b.install(path, mount(cap)));
        let idx = b.find(path).expect("installed path has a node");
        assert_eq!(b.begin_restart(idx, 0), Ok(mount(cap)));
        idx
    }

    #[test]
    fn a_restarting_mount_point_shadows_the_fall_through_and_answers_io_error()
    {
        let mut b = VfsdRootBackend::new();
        let idx = restarting(&mut b, b"/data", CAP);
        assert_eq!(
            b.lookup(NodeId::ROOT, b"data").err(),
            Some(NsError::IoError)
        );
        // Still listed and still shadowing the root filesystem's name.
        assert!(b.shadows(NodeId::ROOT, b"data"));
        assert_eq!(b.local_child_count(NodeId::ROOT), Some(1));
        assert!(b.readdir_entry(NodeId::ROOT, 0).unwrap().is_some());
        // Crossed by no lookup, so no claim finds it.
        assert_eq!(b.mounted(idx), None);
        assert_eq!(b.find_mounted(|m| m.cap == CAP), None);
    }

    #[test]
    fn a_restarting_mount_keeps_its_partition_and_node_from_other_requests()
    {
        let mut b = VfsdRootBackend::new();
        let held = mount(CAP);
        let idx = restarting(&mut b, b"/data", CAP);
        assert!(b.holds_partition(held.disk, held.first_lba));
        assert!(!b.can_install(b"/data"));
        assert!(!b.install(b"/data", mount(CAP + 1)));
        assert_eq!(b.begin_unmount(idx), Err(UnmountError::InProgress));
        assert_eq!(b.begin_restart(idx, 1), Err(RestartError::InProgress));
        assert!(!b.restore_mount(idx));
        assert_eq!(b.remove_mount(idx), None);
        // The refusals left it restarting.
        assert_eq!(
            b.lookup(NodeId::ROOT, b"data").err(),
            Some(NsError::IoError)
        );
    }

    #[test]
    fn begin_restart_refuses_the_root_a_node_without_a_mount_and_a_removal()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/", mount(CAP)));
        assert_eq!(b.begin_restart(NodeId::ROOT, 0), Err(RestartError::Root));
        let a = intermediate_a(&mut b);
        assert_eq!(b.begin_restart(a, 0), Err(RestartError::NotMounted));
        assert_eq!(b.begin_restart(UNUSED, 0), Err(RestartError::NotMounted));
        let idx = unmounting(&mut b, b"/data", CAP + 1);
        assert_eq!(b.begin_restart(idx, 0), Err(RestartError::InProgress));
        // The refusals left the removal under way and the root mounted.
        assert_eq!(b.remove_mount(idx), Some(mount(CAP + 1)));
        assert_eq!(b.root_mount_cap(), CAP);
    }

    #[test]
    fn a_finished_restart_is_crossed_through_the_new_record()
    {
        let mut b = VfsdRootBackend::new();
        let idx = restarting(&mut b, b"/data", CAP);
        let new = mount(CAP + 1);
        assert!(b.finish_restart(idx, new));
        assert_eq!(b.mounted(idx), Some(new));
        assert_eq!(
            b.find_mounted(|m| m.death_queue == new.death_queue),
            Some(idx)
        );
        let view = b.lookup(NodeId::ROOT, b"data").unwrap();
        assert!(matches!(
            view.target,
            EntryTarget::External { endpoint, .. } if endpoint == new.cap
        ));
        // Only a restart under way is finished.
        assert!(!b.finish_restart(idx, mount(CAP + 2)));
        assert_eq!(b.mounted(idx), Some(new));
        assert!(!b.finish_restart(UNUSED, mount(CAP + 2)));
    }

    #[test]
    fn restarts_past_the_burst_within_a_window_are_refused_until_it_passes()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/data", mount(CAP)));
        let idx = b.find(b"/data").expect("installed path has a node");
        for i in 0..restart_budget::RESTART_BURST
        {
            assert_eq!(
                b.begin_restart(idx, u64::from(i)),
                Ok(mount(CAP)),
                "restart {i}"
            );
            assert!(b.finish_restart(idx, mount(CAP)));
        }
        let spent = u64::from(restart_budget::RESTART_BURST);
        assert_eq!(b.begin_restart(idx, spent), Err(RestartError::BudgetSpent));
        // The refusal left the mount crossed, for its removal to take.
        assert_eq!(b.mounted(idx), Some(mount(CAP)));
        assert_eq!(
            b.begin_restart(idx, restart_budget::RESTART_WINDOW_NS),
            Ok(mount(CAP))
        );
    }

    #[test]
    fn the_budget_survives_a_refused_unmount_and_is_fresh_for_a_new_mount()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/data", mount(CAP)));
        let idx = b.find(b"/data").expect("installed path has a node");
        for i in 0..restart_budget::RESTART_BURST
        {
            assert_eq!(b.begin_restart(idx, u64::from(i)), Ok(mount(CAP)));
            assert!(b.finish_restart(idx, mount(CAP)));
        }
        let spent = u64::from(restart_budget::RESTART_BURST);
        assert_eq!(b.begin_unmount(idx), Ok(mount(CAP)));
        assert!(b.restore_mount(idx));
        assert_eq!(b.begin_restart(idx, spent), Err(RestartError::BudgetSpent));
        // A mount installed after the removal starts with a whole budget.
        assert_eq!(b.begin_unmount(idx), Ok(mount(CAP)));
        assert!(b.remove_mount(idx).is_some());
        assert!(b.install(b"/data", mount(CAP)));
        assert_eq!(b.begin_restart(idx, spent), Ok(mount(CAP)));
    }

    #[test]
    fn an_abandoned_restart_is_a_removal_whose_name_falls_through()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/", mount(CAP + 1)));
        let idx = restarting(&mut b, b"/data", CAP);
        assert_eq!(b.abandon_restart(idx), Some(mount(CAP)));
        assert_falls_through(&mut b, NodeId::ROOT, b"data", b"");
        assert_eq!(b.local_child_count(NodeId::ROOT), Some(0));
        // A removal under way: only remove_mount ends it.
        assert_eq!(b.abandon_restart(idx), None);
        assert!(!b.finish_restart(idx, mount(CAP + 1)));
        assert!(!b.can_install(b"/data"));
        assert_eq!(b.remove_mount(idx), Some(mount(CAP)));
        assert!(b.can_install(b"/data"));
    }

    // Defect caught: a mount below the sealed node, where a name under
    // `/data/owners` is crossed, or falls through to the root filesystem,
    // while owners' storage is unmounted.
    #[test]
    fn a_sealed_path_refuses_a_mount_below_it_and_takes_one_on_it()
    {
        let mut b = VfsdRootBackend::new();
        let (sealed, data) = sealed_tree(&mut b);
        for mounted in [false, true]
        {
            for path in [&b"/data/owners/x"[..], b"/data/owners/x/y"]
            {
                assert!(!b.can_install(path), "{path:?}, mounted: {mounted}");
                assert!(!b.install(path, mount(CAP + 1)), "{path:?}");
            }
            assert_eq!(b.local_child_count(sealed), Some(0));
            if !mounted
            {
                assert_sealed_and_empty(&mut b, sealed, data);
                assert!(b.can_install(b"/data/owners/"));
                assert!(b.install(SEALED, mount(CAP + 2)));
            }
        }
    }

    /// The path vfsd seals in these tests, as it seals `/data/owners`.
    const SEALED: &[u8] = b"/data/owners";

    /// A tree with the root mounted at `CAP` and `SEALED` sealed before it;
    /// returns the sealed node and its parent.
    fn sealed_tree(b: &mut VfsdRootBackend) -> (NodeId, NodeId)
    {
        assert!(b.seal(SEALED));
        assert!(b.install(b"/", mount(CAP)));
        let data = b.find(b"/data").expect("the seal made /data");
        (b.find(SEALED).expect("sealed node"), data)
    }

    /// The one state of a sealed node no mount is crossed on: a visible,
    /// empty synthetic directory, with no fall-through, that a walk under it
    /// stays in (so no name under it reaches the root filesystem) and that no
    /// relay from its parent may name in any FAT spelling.
    fn assert_sealed_and_empty(b: &mut VfsdRootBackend, sealed: NodeId, parent: NodeId)
    {
        let view = b.lookup(parent, b"owners");
        assert_eq!(view.map(|v| v.target), Ok(EntryTarget::Local(sealed)));
        assert!(b.shadows(parent, b"owners"));
        assert_eq!(b.falls_through(sealed), Ok(None));
        assert!(
            b.continues_walk(sealed),
            "a walk under the seal is forwarded"
        );
        assert_eq!(b.lookup(sealed, b"x").err(), Some(NsError::NotFound));
        assert_eq!(b.readdir_entry(sealed, 0), Ok(None));
        for spelling in [
            &b"OWNERS"[..],
            b"Owners",
            b"owners.",
            b"OWNERS. ",
            b"OWNERS~1",
            b"owner~2",
        ]
        {
            assert!(b.shadows(parent, spelling), "{spelling:?} relayed");
        }
        // The parent stays visible, and other names fall through from it.
        assert!(b.shadows(NodeId::ROOT, b"data"));
        assert_falls_through(b, parent, b"machine", b"/data");
    }

    // Defect caught: `/data/owners` falling through to the root
    // filesystem's directory of that name when its mount was skipped at boot.
    #[test]
    fn a_sealed_never_mounted_is_an_empty_directory_that_never_falls_through()
    {
        let mut b = VfsdRootBackend::new();
        let (sealed, data) = sealed_tree(&mut b);
        assert_sealed_and_empty(&mut b, sealed, data);
    }

    // Defect caught: a torn-down `/data/owners` (an unmount, a spent restart
    // budget, a lost disk) falling through, or reaching another state than a
    // skipped mount leaves.
    #[test]
    fn a_sealed_whose_mount_is_torn_down_is_in_the_never_mounted_state()
    {
        let mut b = VfsdRootBackend::new();
        let (sealed, data) = sealed_tree(&mut b);
        assert!(b.install(SEALED, mount(CAP + 1)));
        let view = b.lookup(data, b"owners");
        assert_eq!(
            view.map(|v| v.target),
            Ok(EntryTarget::External {
                endpoint: CAP + 1,
                node: NodeId::ROOT
            })
        );
        // Being removed: not crossed, still sealed and empty.
        assert_eq!(b.begin_unmount(sealed), Ok(mount(CAP + 1)));
        assert_sealed_and_empty(&mut b, sealed, data);
        assert_eq!(b.remove_mount(sealed), Some(mount(CAP + 1)));
        assert_sealed_and_empty(&mut b, sealed, data);
        // A restart abandoned after a spent budget is a removal too.
        assert!(b.install(SEALED, mount(CAP + 2)));
        assert_eq!(b.begin_restart(sealed, 1), Ok(mount(CAP + 2)));
        assert_eq!(b.lookup(sealed, b"x").err(), Some(NsError::NotFound));
        assert_eq!(b.lookup(data, b"owners").err(), Some(NsError::IoError));
        assert_eq!(b.abandon_restart(sealed), Some(mount(CAP + 2)));
        assert_eq!(b.remove_mount(sealed), Some(mount(CAP + 2)));
        assert_sealed_and_empty(&mut b, sealed, data);
    }

    #[test]
    fn a_seal_is_kept_once_and_refuses_the_root_and_a_bad_name()
    {
        let mut b = VfsdRootBackend::new();
        assert!(!b.seal(b"/"));
        assert!(!b.seal(b"/a/."));
        assert!(b.find(b"/a").is_none(), "a refused seal changed the tree");
        assert!(b.seal(SEALED));
        assert!(b.seal(SEALED));
        let data = b.find(b"/data").expect("the seal made /data");
        let sealed = b.find(SEALED).expect("sealed node");
        // One seal counted once: a mount and its removal leave it visible.
        assert!(b.install(SEALED, mount(CAP)));
        assert_eq!(b.begin_unmount(sealed), Ok(mount(CAP)));
        assert!(b.shadows(data, b"owners"));
        assert!(b.shadows(NodeId::ROOT, b"data"));
    }

    /// The path vfsd keeps in these tests, as it keeps `/data/machine`.
    const KEPT: &[u8] = b"/data/machine";

    // Defect caught: a mount installed at a kept path, below it, or above it
    // (the root aside), hiding the root filesystem's directory there; a kept
    // node made visible, shadowing that directory; or a keep that refuses
    // the mounts beside it.
    #[test]
    fn a_kept_path_refuses_a_mount_on_below_and_above_it()
    {
        let mut b = VfsdRootBackend::new();
        let (sealed, data) = sealed_tree(&mut b);
        assert!(b.keep(KEPT));
        for path in [
            &b"/data"[..],
            b"/data/",
            KEPT,
            b"/data/machine/",
            b"/data/machine/log",
            b"/data/machine/state/x",
        ]
        {
            assert!(!b.can_install(path), "{path:?}");
            assert!(!b.install(path, mount(CAP + 1)), "{path:?}");
        }
        assert_falls_through(&mut b, data, b"machine", b"/data");
        assert_eq!(b.local_child_count(data), Some(1));
        for path in [
            &b"/data/machinex"[..],
            b"/data/x",
            b"/datax",
            b"/esp",
            SEALED,
        ]
        {
            assert!(b.can_install(path), "{path:?}");
        }
        assert!(b.install(SEALED, mount(CAP + 2)));
        assert_eq!(b.find(SEALED), Some(sealed));
        assert!(b.keep(KEPT), "a repeated keep holds");
    }

    // Defect caught: a keep taken over a mount it would leave installed on
    // the kept path, below it, or above it, or a refused keep that changed
    // the tree.
    #[test]
    fn a_keep_is_refused_where_a_mount_is_installed()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/", mount(CAP)));
        assert!(b.install(b"/a/b", mount(CAP + 1)));
        let nodes = b.nodes.len();
        for path in [&b"/a"[..], b"/a/b", b"/a/b/c", b"/", b"/x/."]
        {
            assert!(!b.keep(path), "{path:?}");
        }
        assert_eq!(b.nodes.len(), nodes);
        let idx = b.find(b"/a/b").expect("mount");
        assert_eq!(b.begin_unmount(idx), Ok(mount(CAP + 1)));
        assert!(!b.keep(b"/a"), "a mount being removed refuses the keep");
        assert_eq!(b.remove_mount(idx), Some(mount(CAP + 1)));
        assert!(b.keep(b"/a"));
        assert!(!b.can_install(b"/a/b"));
        assert!(b.keep(b"/x/y"));
        assert!(!b.can_install(b"/x"));
        assert!(!b.shadows(NodeId::ROOT, b"x"));
    }

    // Defect caught: a session root that reaches owners' storage by a path,
    // one minted locally inside a filesystem, or one anchored on a synthetic
    // node vfsd serves itself.
    #[test]
    fn a_session_root_is_local_on_synthetic_nodes_anchored_in_filesystems_and_sealed_at_owners()
    {
        let mut b = VfsdRootBackend::new();
        let (sealed, data) = sealed_tree(&mut b);
        assert!(b.install(b"/esp", mount(CAP + 1)));
        assert!(b.install(b"/srv/store", mount(CAP + 2)));
        let srv = b.find(b"/srv").expect("/srv");
        assert_eq!(b.session_root(b"/"), SessionRoot::Local(NodeId::ROOT));
        assert_eq!(b.session_root(b"/data"), SessionRoot::Local(data));
        assert_eq!(b.session_root(b"/data/"), SessionRoot::Local(data));
        assert_eq!(b.session_root(b"/srv"), SessionRoot::Local(srv));
        assert_eq!(b.session_root(b"/esp"), SessionRoot::Anchor);
        assert_eq!(b.session_root(b"/esp/EFI"), SessionRoot::Anchor);
        assert_eq!(b.session_root(b"/srv/store/a"), SessionRoot::Anchor);
        assert_eq!(b.session_root(b"/system/config"), SessionRoot::Anchor);
        assert_eq!(b.session_root(b"/data/machine"), SessionRoot::Anchor);
        for path in [
            SEALED,
            &b"/data/owners/"[..],
            b"/data/owners/0123",
            b"/data/OWNERS",
            b"/data/owners~1/x",
            b"/DATA/owners",
        ]
        {
            assert_eq!(b.session_root(path), SessionRoot::Sealed, "{path:?}");
        }
        // Mounted, being removed, or never mounted, the seal holds.
        assert!(b.install(SEALED, mount(CAP + 3)));
        assert_eq!(b.session_root(SEALED), SessionRoot::Sealed);
        assert_eq!(b.begin_unmount(sealed), Ok(mount(CAP + 3)));
        assert_eq!(b.session_root(b"/data/owners/x"), SessionRoot::Sealed);
        for path in [&b""[..], b"data", b"/a/../b", b"/a/./b"]
        {
            assert_eq!(b.session_root(path), SessionRoot::Invalid, "{path:?}");
        }
    }

    // Defect caught: a session endpoint that crosses into the mount on a
    // sealed node, or lists it, so that a session's root at `/` reaches every
    // owner's directory.
    #[test]
    fn a_session_tree_never_crosses_or_lists_a_sealed()
    {
        let mut b = VfsdRootBackend::new();
        let (sealed, data) = sealed_tree(&mut b);
        assert!(b.install(SEALED, mount(CAP + 1)));
        assert!(b.install(b"/esp", mount(CAP + 2)));
        let endpoint_to = |instance| Some(instance + 1000);
        let mut session = SessionTree::new(&mut b, &endpoint_to);
        assert_eq!(
            session.lookup(data, b"owners").map(|v| v.target),
            Ok(EntryTarget::Local(sealed))
        );
        assert_eq!(session.readdir_entry(sealed, 0), Ok(None));
        assert_eq!(session.lookup(sealed, b"x").err(), Some(NsError::NotFound));
        assert_eq!(
            session.lookup(NodeId::ROOT, b"esp").map(|v| v.target),
            Ok(EntryTarget::External {
                endpoint: mount(CAP + 2).instance + 1000,
                node: NodeId::ROOT
            })
        );
        assert!(
            session
                .readdir_entry(NodeId::ROOT, 0)
                .is_ok_and(|e| e.is_some())
        );
        assert_eq!(session.wanted(), None);
        // The system tree still crosses it.
        assert_eq!(
            b.lookup(data, b"owners").map(|v| v.target),
            Ok(EntryTarget::External {
                endpoint: CAP + 1,
                node: NodeId::ROOT
            })
        );
    }

    // Defect caught: a session's walk that crosses a mount minted on the
    // driver's own endpoint, so the cap outlives the session's end, or on
    // the session's endpoint to another driver instance than the mount's.
    #[test]
    fn a_session_tree_crosses_a_mount_only_on_the_sessions_endpoint_to_its_driver()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/esp", mount(CAP + 2)));
        assert!(b.install(b"/srv/store", mount(CAP + 3)));
        let esp = b.find(b"/esp").expect("/esp");
        let srv = b.find(b"/srv").expect("/srv");
        let store_instance = mount(CAP + 3).instance;
        let endpoint_to = |instance| (instance == store_instance).then_some(4242);
        let mut session = SessionTree::new(&mut b, &endpoint_to);
        assert_eq!(
            session.lookup(NodeId::ROOT, b"esp").err(),
            Some(NsError::IoError)
        );
        assert_eq!(session.wanted(), Some(esp));
        assert_eq!(
            session.lookup(srv, b"store").map(|v| v.target),
            Ok(EntryTarget::External {
                endpoint: 4242,
                node: NodeId::ROOT
            })
        );
        assert!(
            matches!(
                session.lookup(NodeId::ROOT, b"srv").map(|v| v.target),
                Ok(EntryTarget::Local(_))
            ),
            "a synthetic node is the tree's own"
        );
    }

    // Defect caught: a walk to an anchor that starts on the wrong driver, or
    // on one at all for a path the tree serves itself, a mount being
    // restarted, or a name the relay refuses.
    #[test]
    fn a_walk_starts_at_the_first_mount_or_the_fall_through()
    {
        let mut b = VfsdRootBackend::new();
        let (sealed, _) = sealed_tree(&mut b);
        assert!(b.install(b"/srv/store", mount(CAP + 3)));
        let store = b.find(b"/srv/store").expect("/srv/store");
        assert_eq!(
            b.walk_start(b"/srv/store/a/b"),
            Some((WalkStart::Mount(store), 2))
        );
        assert_eq!(
            b.walk_start(b"/srv/store"),
            Some((WalkStart::Mount(store), 2))
        );
        assert_eq!(b.walk_start(b"/srv"), None, "a synthetic node");
        assert_eq!(
            b.walk_start(b"/srv/other/x"),
            Some((WalkStart::Mount(NodeId::ROOT), 0))
        );
        assert_eq!(b.walk_start(b"/data/owners/x"), None, "sealed, unmounted");
        assert!(b.install(SEALED, mount(CAP + 4)));
        assert_eq!(
            b.walk_start(b"/data/owners/x"),
            Some((WalkStart::Mount(sealed), 2))
        );
        assert_eq!(
            b.walk_start(b"/data/machine/id"),
            Some((WalkStart::Mount(NodeId::ROOT), 0))
        );
        for spelling in [&b"/data/OWNERS"[..], b"/DATA/machine", b"/srv/STORE/a"]
        {
            assert_eq!(b.walk_start(spelling), None, "{spelling:?}");
        }
        assert_eq!(b.begin_restart(store, 0), Ok(mount(CAP + 3)));
        assert_eq!(
            b.walk_start(b"/srv/store/a"),
            Some((WalkStart::Restarting, 2)),
            "a mount being restarted read as a name nothing serves"
        );
        assert_eq!(b.begin_restart(sealed, 0), Ok(mount(CAP + 4)));
        assert_eq!(
            b.walk_start(b"/data/owners/x"),
            Some((WalkStart::Restarting, 2)),
            "the sealed mount being restarted"
        );
    }

    // Defect caught: a tree that says a name is not there, or that a listing
    // is at its end, where the root filesystem was not asked: before the root
    // mount, or by a request the dispatcher did not relay.
    #[test]
    fn a_name_that_falls_through_is_never_answered_as_absent_by_the_tree()
    {
        let mut b = VfsdRootBackend::new();
        let a = intermediate_a(&mut b);
        for node in [NodeId::ROOT, a]
        {
            assert_eq!(b.falls_through(node), Err(NsError::IoError));
            assert_eq!(b.lookup(node, b"x").err(), Some(NsError::IoError));
            assert_eq!(b.readdir_entry(node, 1), Err(NsError::IoError));
        }
        assert!(b.install(b"/", mount(CAP)));
        assert_falls_through(&mut b, NodeId::ROOT, b"x", b"");
        assert_falls_through(&mut b, a, b"x", b"/a");
        assert_eq!(b.readdir_entry(a, 1), Err(NsError::IoError));
    }

    // Defect caught: an intermediate that serves the root filesystem's entries
    // only once something was stored for it, so that a name under it is missed
    // in between, or stops serving them when its mount or its visibility goes.
    #[test]
    fn a_node_falls_through_at_its_path_whatever_is_mounted_on_or_below_it()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/", mount(CAP)));
        assert!(b.install(b"/a/b/c", mount(CAP + 1)));
        let deep = b.find(b"/a/b").expect("intermediate");
        assert_falls_through(&mut b, deep, b"x", b"/a/b");
        assert!(b.install(b"/a/b", mount(CAP + 2)));
        assert_falls_through(&mut b, deep, b"x", b"/a/b");
        let c = b.find(b"/a/b/c").expect("mounted");
        for node in [deep, c]
        {
            b.begin_unmount(node).unwrap();
            assert_falls_through(&mut b, deep, b"x", b"/a/b");
            assert!(b.remove_mount(node).is_some());
        }
        assert_falls_through(&mut b, deep, b"c", b"/a/b");
        assert_falls_through(&mut b, NodeId::ROOT, b"a", b"");
    }

    // Defect caught: a second node for one directory of the root filesystem,
    // under another spelling of its name: a mount there is not under the first
    // node, and the sealed or kept path is reached through it.
    #[test]
    fn another_spelling_of_a_held_node_is_refused_by_every_change_of_the_tree()
    {
        let mut b = VfsdRootBackend::new();
        let _ = sealed_tree(&mut b);
        assert!(b.keep(KEPT));
        assert!(b.install(b"/srv/long name.d/x", mount(CAP + 1)));
        let before = nodes_of(&b);
        for path in [
            &b"/DATA/x"[..],
            b"/data./x",
            b"/data~1/x",
            b"/data/OWNERS",
            b"/data/OWNERS/x",
            b"/data/owners .",
            b"/data/Machine",
            b"/data/MACHIN~1/log",
            b"/SRV",
            b"/srv/Long Name.d",
            b"/srv/LONGNA~1.D/y",
            b"/srv/long name.d/X",
        ]
        {
            assert!(!b.can_install(path), "{path:?} installable");
            assert!(!b.install(path, mount(CAP + 2)), "{path:?} installed");
            assert!(!b.seal(path), "{path:?} sealed");
            assert!(!b.keep(path), "{path:?} kept");
        }
        assert_eq!(nodes_of(&b), before);
        // A vacant node's name is no name in use.
        let x = b.find(b"/srv/long name.d/x").expect("mounted");
        b.begin_unmount(x).unwrap();
        assert!(
            !b.can_install(b"/SRV"),
            "a mount being removed is still there"
        );
        assert!(b.remove_mount(x).is_some());
        assert!(b.install(b"/SRV/x", mount(CAP + 2)));
        assert!(!b.can_install(b"/srv/x"));
    }

    // Defect caught: a relay or a listing that serves the root filesystem's
    // own directory under a mount point, in another spelling than the mount's,
    // or a root-fs cap on `data/` under which that filesystem serves
    // `owners/` itself.
    #[test]
    fn no_spelling_of_a_visible_child_falls_through()
    {
        let mut b = VfsdRootBackend::new();
        let _ = sealed_tree(&mut b);
        assert!(b.install(b"/esp", mount(CAP + 1)));
        for spelling in [
            &b"DATA"[..],
            b"Data",
            b"data.",
            b"DATA~1",
            b"ESP",
            b"esp ",
            b"Esp~2",
        ]
        {
            assert!(b.shadows(NodeId::ROOT, spelling), "{spelling:?} relayed");
            assert_eq!(
                b.lookup(NodeId::ROOT, spelling).err(),
                Some(NsError::NotFound),
                "{spelling:?}"
            );
        }
        for other in [&b"system"[..], b"dat", b"datum", b"~1", b"x~a"]
        {
            assert_falls_through(&mut b, NodeId::ROOT, other, b"");
        }
        let esp = b.find(b"/esp").expect("mounted");
        b.begin_unmount(esp).unwrap();
        assert_falls_through(&mut b, NodeId::ROOT, b"ESP", b"");
    }

    /// Mount and unmount at `path`, leaving its last node vacant.
    fn mount_and_leave(b: &mut VfsdRootBackend, path: &[u8]) -> NodeId
    {
        let node = unmounting(b, path, CAP);
        assert!(b.remove_mount(node).is_some());
        node
    }

    /// Every node as its path, id and counts, in no order.
    fn nodes_of(b: &VfsdRootBackend) -> Vec<(Vec<u8>, u64, [u32; 4], u64)>
    {
        let mut nodes: Vec<_> = (0..=u32::try_from(b.nodes.len()).expect("few nodes"))
            .map(|idx| {
                let (id, n) = (b.id_of(idx).expect("node"), b.node(idx).expect("node"));
                (
                    b.path_of(id).expect("path"),
                    id.raw(),
                    [n.live, n.held, n.seals, n.keeps],
                    n.vacated,
                )
            })
            .collect();
        nodes.sort();
        nodes
    }

    // Defect caught: a heap that grows with every fresh path mounted and
    // unmounted, or an id that names another node once its own has gone.
    #[test]
    fn mounts_at_fresh_paths_never_hold_more_than_max_nodes()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/", mount(CAP)));
        let first = mount_and_leave(&mut b, b"/first/leaf");
        let above = b.find(b"/first").expect("vacant");
        let mut ids = std::collections::HashSet::new();
        for i in 0..2 * MAX_NODES
        {
            // The vacant node stays while the tree has room for others.
            if i < MAX_NODES - 3
            {
                assert_falls_through(&mut b, first, b"x", b"/first/leaf");
            }
            let id = mount_and_leave(&mut b, format!("/m{i}").as_bytes());
            assert!(ids.insert(id.raw()), "id {id:?} was given twice");
            assert!(b.nodes.len() < MAX_NODES);
        }
        for gone in [first, above]
        {
            assert_eq!(b.falls_through(gone), Err(NsError::IoError));
            assert_eq!(b.lookup(gone, b"x").err(), Some(NsError::IoError));
            assert_eq!(b.readdir_entry(gone, 0), Err(NsError::IoError));
            assert_eq!(b.stat(gone).err(), Some(NsError::IoError));
            assert_eq!(b.path_of(gone), None);
            assert_eq!(b.local_child_count(gone), None);
            assert!(!b.shadows(gone, b"x"));
            assert!(!b.continues_walk(gone));
            assert_eq!(b.mounted(gone), None);
            assert!(!b.holds_mount(gone));
            assert_eq!(b.begin_unmount(gone), Err(UnmountError::NotMounted));
            assert_eq!(b.begin_restart(gone, 0), Err(RestartError::NotMounted));
            assert!(!b.finish_restart(gone, mount(CAP)));
            assert_eq!(b.abandon_restart(gone), None);
            assert_eq!(b.remove_mount(gone), None);
            assert!(!b.restore_mount(gone));
        }
    }

    /// Fill the tree to [`MAX_NODES`] with vacant nodes `/v<i>`, the first
    /// left vacant first; returns how many.
    fn fill_with_vacant(b: &mut VfsdRootBackend) -> usize
    {
        let room = MAX_NODES - 1 - b.nodes.len();
        for i in 0..room
        {
            mount_and_leave(b, format!("/v{i}").as_bytes());
        }
        assert_eq!(b.nodes.len(), MAX_NODES - 1);
        room
    }

    // Defect caught: an eviction of a node on the path being installed, of one
    // with a mount, a seal or a keep at or below it, or of one left vacant
    // after another that stays.
    #[test]
    fn an_install_at_the_bound_takes_the_nodes_vacant_the_longest_and_no_held_one()
    {
        let mut b = VfsdRootBackend::new();
        let _ = sealed_tree(&mut b);
        assert!(b.keep(KEPT));
        assert!(b.install(b"/srv/store", mount(CAP + 1)));
        let old = mount_and_leave(&mut b, b"/old/x");
        let room = fill_with_vacant(&mut b);
        let held: Vec<Option<NodeId>> = [&b"/data"[..], SEALED, KEPT, b"/srv", b"/srv/store"]
            .iter()
            .map(|p| b.find(p))
            .collect();
        // `/old` and `/old/x` have been vacant the longest, but the first is
        // on the path.
        let above = b.find(b"/old");
        assert!(b.install(b"/old/y/z", mount(CAP + 2)));
        assert_eq!(b.find(b"/old"), above);
        assert_eq!(b.falls_through(old), Err(NsError::IoError));
        assert_eq!(b.find(b"/v0"), None);
        assert!(b.find(b"/v1").is_some());
        // As many nodes as are vacant fit, and not one more.
        let deep = |n: usize| [b"/n".as_slice(), &b"/n".repeat(n - 1)].concat();
        assert!(!b.can_install(&deep(room)));
        assert!(b.install(&deep(room - 1), mount(CAP + 3)));
        assert!(!b.can_install(b"/one"));
        assert!(b.can_install(b"/n/n"));
        let now: Vec<Option<NodeId>> = [&b"/data"[..], SEALED, KEPT, b"/srv", b"/srv/store"]
            .iter()
            .map(|p| b.find(p))
            .collect();
        assert_eq!(held, now);
        assert!(held.iter().all(Option::is_some));
    }

    // Defect caught: a refused MOUNT that evicted or made a node, or a
    // second MOUNT, checked before its driver was started, that installs into
    // room a first one took meanwhile. The caller tears the second's driver
    // down on the refusal.
    #[test]
    fn the_second_of_two_mounts_checked_for_the_last_room_is_refused_and_changes_nothing()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/", mount(CAP)));
        let deep = b"/d".repeat(MAX_NODES - 3);
        assert!(b.install(&deep, mount(CAP + 1)));
        mount_and_leave(&mut b, b"/vacant");
        assert!(b.can_install(b"/first/x"));
        assert!(b.can_install(b"/second/x"));
        assert!(b.install(b"/first/x", mount(CAP + 2)));
        let before = nodes_of(&b);
        assert!(!b.install(b"/second/x", mount(CAP + 3)));
        assert!(!b.seal(b"/second/x"));
        assert!(!b.keep(b"/second/x"));
        assert_eq!(nodes_of(&b), before);
        assert_eq!(b.find_mounted(|m| m.cap == CAP + 3), None);
        // The same for two mounts of one path.
        let first = b.find(b"/first/x").expect("mounted");
        b.begin_unmount(first).unwrap();
        assert!(b.remove_mount(first).is_some());
        assert!(b.can_install(b"/first/x"));
        assert!(b.install(b"/first/x", mount(CAP + 2)));
        assert!(!b.install(b"/first/x", mount(CAP + 3)));
    }

    // Defect caught: a pool index used again after its last generation, whose
    // next node a stale id would name.
    #[test]
    fn a_node_of_the_last_generation_stays()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/", mount(CAP)));
        fill_with_vacant(&mut b);
        b.node_mut(1).expect("node").generation = LAST_GENERATION - 1;
        assert!(b.install(b"/last/x", mount(CAP)));
        let last = b.find(b"/last").expect("installed");
        assert_eq!(last.raw(), (u64::from(LAST_GENERATION) << 12) | 1);
        assert!(last.raw() <= MAX_NODE_ID);
        let x = b.find(b"/last/x").expect("installed");
        b.begin_unmount(x).unwrap();
        assert!(b.remove_mount(x).is_some());
        for i in 0..MAX_NODES
        {
            mount_and_leave(&mut b, format!("/w{i}").as_bytes());
        }
        assert_falls_through(&mut b, last, b"x", b"/last");
        assert_eq!(b.falls_through(x), Err(NsError::IoError));
    }

    /// The tree's links and counts, recomputed from each node's own state.
    fn assert_consistent(b: &VfsdRootBackend)
    {
        assert!(b.nodes.len() < MAX_NODES);
        let count = u32::try_from(b.nodes.len()).expect("few nodes");
        let mut linked = 0u32;
        let mut mounts = 0usize;
        for idx in 0..=count
        {
            let node = b.node(idx).expect("node");
            let one = |yes: bool| u32::from(yes);
            let mounted = !matches!(node.slot, Slot::Empty);
            let last = node.generation == LAST_GENERATION;
            mounts += usize::from(mounted);
            // The root is held once by its own making.
            let own = one(mounted) + one(node.sealed) + one(node.kept) + one(last) + one(idx == 0);
            let mut counts = [
                own,
                one(node.holds_live_mount()) + one(node.sealed),
                one(node.sealed),
                one(node.kept),
            ];
            let mut held = Vec::new();
            for (child_idx, child) in b.children(idx)
            {
                linked += 1;
                assert_eq!(child.parent, idx, "node {child_idx}");
                for (sum, n) in
                    counts
                        .iter_mut()
                        .zip([child.held, child.live, child.seals, child.keeps])
                {
                    *sum += n;
                }
                if child.held != 0
                {
                    held.push(&child.name);
                }
                if node.held == 0
                {
                    assert!(child.vacated < node.vacated, "node {child_idx}");
                }
            }
            assert_eq!(
                counts,
                [node.held, node.live, node.seals, node.keeps],
                "node {idx}"
            );
            for (i, a) in held.iter().enumerate()
            {
                for other in held.iter().skip(i + 1)
                {
                    assert!(!may_name_same(a, other), "{a:?} beside {other:?}");
                }
            }
        }
        assert_eq!(linked, count, "every node is one node's child");
        assert_eq!(mounts, b.mounts);
    }

    // Defect caught: any of the above in a history no other test writes down.
    // The names hold spellings of one another, and the paths are more than the
    // tree has nodes.
    #[test]
    fn the_tree_is_consistent_through_a_random_history()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.seal(SEALED));
        assert!(b.keep(KEPT));
        assert!(b.install(b"/", mount(CAP)));
        let mut state = 0x2671u64;
        let mut random = move |below: usize| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from(state >> 33).expect("31 bits") % below
        };
        let mut mounted: Vec<NodeId> = Vec::new();
        let mut paths = std::collections::HashMap::new();
        let (mut evictions, mut refusals) = (0u32, 0u32);
        for step in 0..30_000
        {
            if mounted.len() < 300 && random(2) == 0
            {
                let mut path = Vec::new();
                for _ in 0..=random(4)
                {
                    let name = match random(8)
                    {
                        0 => "data".to_owned(),
                        1 => "DATA~1".to_owned(),
                        2 => "owners".to_owned(),
                        n => format!("{}{}", ["n", "N", "n.", "m", "k"][n - 3], random(12)),
                    };
                    path.push(b'/');
                    path.extend_from_slice(name.as_bytes());
                }
                let can = b.can_install(&path);
                let before = (!can && step % 16 == 0).then(|| nodes_of(&b));
                let reused = b.nodes.iter().filter(|n| n.generation != 0).count();
                assert_eq!(b.install(&path, mount(CAP)), can, "{path:?}");
                if can
                {
                    mounted.push(b.find(&path).expect("installed"));
                }
                else
                {
                    refusals += 1;
                }
                if let Some(before) = before
                {
                    assert_eq!(nodes_of(&b), before);
                }
                evictions +=
                    u32::from(b.nodes.iter().filter(|n| n.generation != 0).count() > reused);
                let mut id = b.find(&path).and_then(|id| b.index_of(id));
                while let Some(node) = id.and_then(|idx| b.node(idx))
                {
                    let named = b.id_of(id.expect("node")).expect("node");
                    let its = b.path_of(named).expect("path");
                    assert_eq!(
                        paths.entry(named.raw()).or_insert_with(|| its.clone()),
                        &its
                    );
                    id = Some(node.parent);
                }
            }
            else if !mounted.is_empty()
            {
                let at = random(mounted.len());
                let node = mounted[at];
                match random(4)
                {
                    0 =>
                    {
                        b.begin_unmount(node).unwrap();
                        assert!(b.restore_mount(node));
                    }
                    1 if b.begin_restart(node, 0).is_ok() =>
                    {
                        assert!(b.finish_restart(node, mount(CAP)));
                    }
                    _ =>
                    {
                        b.begin_unmount(node).unwrap();
                        assert!(b.remove_mount(node).is_some());
                        mounted.swap_remove(at);
                    }
                }
            }
            if step % 64 == 0
            {
                assert_consistent(&b);
            }
        }
        assert_consistent(&b);
        assert!(evictions > 100 && refusals > 100, "{evictions} {refusals}");
    }
}
