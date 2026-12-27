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
//! Each synthetic intermediate may also carry a `fallthrough_cap` —
//! a badged SEND on the root mount's namespace endpoint addressing
//! the directory at the corresponding path in the root filesystem.
//! When a `NS_LOOKUP` against an intermediate misses every local
//! child, vfsd's namespace dispatcher forwards the request verbatim
//! to that fall-through cap, preserving the namespace-model
//! invariant that root-fs entries remain reachable unless explicitly
//! shadowed by a registered mount. `NS_READDIR` is consistent with
//! this: the dispatcher enumerates the node's synthetic children
//! first, then the fall-through directory's entries (skipping any
//! shadowed by a local child), so a listing of a synthetic node shows
//! both its mounts and the underlying root-fs contents.
//!
//! The synthetic root (`NodeId::ROOT`) is itself a tree node whose
//! `fallthrough_cap` is the root mount cap captured when
//! `MOUNT path="/"` succeeds.
//!
//! A *sealed* node ([`VfsdRootBackend::seal`]; vfsd seals `/data/owners`)
//! never reaches the root filesystem, whatever its mount's state: it is
//! visible for the life of the tree, so its name never falls through, and with
//! no mount crossed on it it is an empty synthetic directory; it never holds a
//! fall-through cap; and no relay to a fall-through directory carries a name a
//! FAT driver could resolve to it or to a node above it
//! ([`VfsdRootBackend::relay_refused`]). A skipped mount, a mount being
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
//! its record once its driver is torn down. A node no mount holds and
//! below which nothing is mounted is *vacant*: lookups, listings, and
//! shadowing skip it, so its name falls through to the root filesystem
//! as an absent one does. The root mount is never removed.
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
//! The tree grows on the heap, one node per installed path component
//! that does not yet exist, and nodes are never freed: a removed mount
//! leaves its node vacant, and a later install reuses it, so a node's
//! pool index, which is its `NodeId`, is stable for the life of the
//! process. A component follows the namespace protocol's name rule
//! ([`validate_name`], at most
//! [`MAX_NAME_LEN`](namespace_protocol::MAX_NAME_LEN) bytes).
//!
//! The tree holds cap slot numbers but makes no syscall, so the crate is
//! pure and host-tested — see
//! [coding-standards.md](../../../../docs/coding-standards.md#d-testing-invariants).

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::vec::Vec;

use namespace_protocol::{
    EntryName, EntryTarget, EntryView, MemoryReply, NamespaceBackend, NamespaceRights, NodeId,
    NodeKind, NodeStat, NsError, validate_name,
};
use restart_budget::RestartBudget;

/// Sentinel marking "no node" in `parent` / `first_child` /
/// `next_sibling` links. `u32::MAX` is unambiguous because
/// [`VfsdRootBackend::install`] refuses to grow the pool to that many
/// nodes.
const NONE: u32 = u32::MAX;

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
    /// The driver's service endpoint as vfsd created it, from which every
    /// cap on that endpoint derives.
    pub endpoint: u64,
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
    /// No mount is on the node, or the index is outside the pool.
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
    /// No mount is on the node, or the index is outside the pool.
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
/// intermediate*, which hosts a multi-component mount path; any other
/// node is vacant. Every node may carry a `fallthrough_cap` addressing
/// the corresponding directory in the root filesystem; the synthetic
/// root's `fallthrough_cap` is the root mount cap itself.
struct TreeNode
{
    /// Path component captured at install time; empty on the root.
    name: Vec<u8>,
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
    /// with a non-zero count is a sealed node or one above it, which no relay
    /// may name ([`VfsdRootBackend::relay_refused`]).
    seals: u32,
    /// Whether the node is kept on the root filesystem
    /// ([`VfsdRootBackend::keep`]).
    kept: bool,
    /// Kept nodes in this node's subtree, the node itself included: no mount
    /// is installed on a node with a non-zero count other than the root
    /// ([`VfsdRootBackend::can_install`]).
    keeps: u32,
    /// Badged SEND on the root mount's namespace endpoint addressing
    /// the directory at the path corresponding to this node, used to
    /// forward unmatched `NS_LOOKUP` requests so root-fs entries
    /// remain reachable through synthetic intermediates. Zero when no
    /// such fall-through is available (the path does not exist in the
    /// root filesystem, or the root mount has not been installed yet).
    /// On `NodeId::ROOT` this field carries the root mount cap.
    fallthrough_cap: u64,
}

impl TreeNode
{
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
    /// Every other node; pool index `i` (from 1) is `nodes[i - 1]`.
    nodes: Vec<TreeNode>,
    /// Nodes holding a mount, mounted, restarting, or being removed; at most
    /// [`MAX_MOUNTS`].
    mounts: usize,
}

/// Outcome of a successful [`VfsdRootBackend::install`] call.
///
/// Carries the indices of the synthetic intermediates the install made
/// visible (a node it created, or a vacant node it reused) that need a
/// `fallthrough_cap` ([`VfsdRootBackend::needs_fallthrough`]) so the
/// caller can compute and install it via
/// [`VfsdRootBackend::set_fallthrough_cap`] after walking the root mount
/// component-by-component. Only one install can make a node visible while
/// it stays so, which keeps two concurrent `MOUNT`s from walking for one
/// node.
pub struct InstallResult
{
    new_intermediates: Vec<u32>,
}

impl InstallResult
{
    /// Pool indices of the intermediates this install made visible that
    /// need a fall-through cap, root first.
    #[must_use]
    pub fn as_slice(&self) -> &[u32]
    {
        &self.new_intermediates
    }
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
            // The synthetic root has no name. `parent` remains NONE so a
            // stray walk never escapes upward.
            root: TreeNode {
                name: Vec::new(),
                parent: NONE,
                first_child: NONE,
                next_sibling: NONE,
                slot: Slot::Empty,
                live: 0,
                sealed: false,
                seals: 0,
                kept: false,
                keeps: 0,
                fallthrough_cap: 0,
            },
            nodes: Vec::new(),
            mounts: 0,
        }
    }

    /// Install one mount.
    ///
    /// Walks `path`'s components, creating synthetic intermediates on
    /// demand, and stores `mount` on the final node, which lookups then
    /// cross through `mount.cap`. The empty path (`/`) instead stores
    /// `mount` on the synthetic root and `mount.cap` as its
    /// `fallthrough_cap` (the root mount).
    ///
    /// `mount.cap`'s kind is the caller's responsibility and differs by
    /// role: a terminal mount passes the peer driver's *unbadged*
    /// namespace endpoint (each crossing `NS_LOOKUP` mints an attenuated
    /// badge from it); the root mount passes a *badged* SEND on the root
    /// fs (the fall-through forwarder pre-composes the caller's rights).
    ///
    /// Returns `Some(InstallResult)` listing the intermediates this
    /// install made visible that need a fall-through cap, or, for the root
    /// mount, every node that needs one (one a seal, or an install before the
    /// root mount, made visible); the caller is
    /// expected to compute
    /// and store each one's `fallthrough_cap` via
    /// [`Self::set_fallthrough_cap`].
    ///
    /// Returns `None`, leaving the tree unchanged, on a component that
    /// fails [`validate_name`], an attempt to mount on a node that holds
    /// a mount (one restarting or being removed included), a path that is kept, below
    /// a kept node or above one (see [`Self::keep`]), a re-install of the root
    /// mount (see [`Self::can_install`]), a tree that already holds
    /// [`MAX_MOUNTS`] mounts, or a failure to allocate the new nodes.
    pub fn install(&mut self, path: &[u8], mount: Mount) -> Option<InstallResult>
    {
        // Validate the whole path, and allocate every node and name the
        // walk creates, before mutating anything.
        let new_nodes = self.plan_install(path)?;
        let component_count = path_components(path).count();
        if component_count == 0
        {
            // Nodes made visible before the root mount have no fall-through
            // yet; pool order is root first, since a walk creates a parent
            // before its child.
            let waiting = || {
                (1..=self.nodes.len())
                    .filter_map(|i| u32::try_from(i).ok())
                    .filter(|&idx| self.needs_fallthrough(idx))
            };
            let mut new_intermediates = Vec::new();
            new_intermediates
                .try_reserve_exact(waiting().count())
                .ok()?;
            new_intermediates.extend(waiting());
            self.root.fallthrough_cap = mount.cap;
            self.root.slot = Slot::Mounted {
                mount,
                budget: RestartBudget::new(),
            };
            self.root.live = self.root.live.saturating_add(1);
            self.mounts = self.mounts.saturating_add(1);
            return Some(InstallResult { new_intermediates });
        }

        // The components past the last existing node are the new ones.
        let mut names: Vec<Vec<u8>> = Vec::new();
        names.try_reserve_exact(new_nodes).ok()?;
        for component in path_components(path).skip(component_count.saturating_sub(new_nodes))
        {
            let mut name = Vec::new();
            name.try_reserve_exact(component.len()).ok()?;
            name.extend_from_slice(component);
            names.push(name);
        }
        let mut new_intermediates = Vec::new();
        new_intermediates
            .try_reserve_exact(component_count.saturating_sub(1))
            .ok()?;
        self.nodes.try_reserve(new_nodes).ok()?;

        // Nothing below allocates: every push lands in reserved capacity.
        let mut names = names.into_iter();
        let mut components = path_components(path).peekable();
        let mut current: u32 = 0;
        while let Some(component) = components.next()
        {
            let is_last = components.peek().is_none();
            let next = if let Some(child) = self.find_child(current, component)
            {
                child
            }
            else
            {
                // `plan_install` counted this component among the new
                // ones, and the loop above prepared its name.
                let name = names.next()?;
                let new_idx = self.next_index()?;
                let parent_first_child = self.node(current)?.first_child;
                self.nodes.push(TreeNode {
                    name,
                    parent: current,
                    first_child: NONE,
                    next_sibling: parent_first_child,
                    slot: Slot::Empty,
                    live: 0,
                    sealed: false,
                    seals: 0,
                    kept: false,
                    keeps: 0,
                    fallthrough_cap: 0,
                });
                self.node_mut(current)?.first_child = new_idx;
                new_idx
            };
            if is_last
            {
                self.node_mut(next)?.slot = Slot::Mounted {
                    mount,
                    budget: RestartBudget::new(),
                };
            }
            else if self.node(next)?.live == 0
            {
                // The node holds no live mount at or below it yet, so this
                // install makes it visible: a node just created, or a
                // vacant one reused. An intermediate already visible was
                // listed by the install that made it so.
                new_intermediates.push(next);
            }
            current = next;
        }
        self.adjust_live(current, u32::saturating_add);
        self.mounts = self.mounts.saturating_add(1);
        // `retain` keeps the reserved capacity and does not allocate.
        new_intermediates.retain(|&idx| self.needs_fallthrough(idx));
        Some(InstallResult { new_intermediates })
    }

    /// Whether the node at `idx` is a synthetic intermediate without a
    /// fall-through cap: a node other than the root, not sealed, holding no
    /// mount lookups cross and none restarting, with a mount or a sealed node
    /// below it, and no `fallthrough_cap`.
    /// An install lists such a node when it makes it visible; a node
    /// whose own mount [`Self::begin_unmount`] stopped while a mount
    /// below it stays becomes one when it had no fall-through cap before.
    #[must_use]
    pub fn needs_fallthrough(&self, idx: u32) -> bool
    {
        idx != 0
            && self.node(idx).is_some_and(|n| {
                n.live != 0 && !n.sealed && !n.holds_live_mount() && n.fallthrough_cap == 0
            })
    }

    /// Seal the node `path` names, creating it and the nodes above it as
    /// synthetic intermediates when they do not exist: from now on it is
    /// visible whatever its mount's state, never holds a fall-through cap,
    /// and no relay may name it or a node above it
    /// ([`Self::relay_refused`]). A mount may still be installed on it, never
    /// below it, and lookups cross that mount while it is mounted. A seal is
    /// never undone.
    ///
    /// Returns `true` when the node is sealed, already or now; `false`,
    /// leaving the tree unchanged, for the root, a component that fails
    /// [`validate_name`], or a pool that cannot hold the new nodes.
    pub fn seal(&mut self, path: &[u8]) -> bool
    {
        self.try_seal(path).is_some()
    }

    /// [`Self::seal`], `None` on a refusal.
    fn try_seal(&mut self, path: &[u8]) -> Option<()>
    {
        let idx = self.make_path(path)?;
        if self.node(idx)?.sealed
        {
            return Some(());
        }
        self.node_mut(idx)?.sealed = true;
        self.adjust_live(idx, u32::saturating_add);
        let mut cur = idx;
        while let Some(node) = self.node_mut(cur)
        {
            node.seals = node.seals.saturating_add(1);
            cur = node.parent;
        }
        Some(())
    }

    /// Keep the node `path` names on the root filesystem, creating it and the
    /// nodes above it as vacant nodes when they do not exist: from now on no
    /// mount is installed on it, below it, or on a node above it other than
    /// the root ([`Self::can_install`]), so no mount hides the root
    /// filesystem's directory at `path` or moves what is below it to another
    /// filesystem. A kept node holds no mount and counts nothing in `live`, so
    /// it is not visible on its own account and its name falls through to the
    /// root filesystem. A keep is never undone.
    ///
    /// Returns `true` when the node is kept, already or now; `false`, leaving
    /// the tree unchanged, for the root, a component that fails
    /// [`validate_name`], a path with a mount on it, below it, or on a node
    /// above it other than the root (one restarting or being removed
    /// included), or a pool that cannot hold the new nodes.
    pub fn keep(&mut self, path: &[u8]) -> bool
    {
        self.try_keep(path).is_some()
    }

    /// [`Self::keep`], `None` on a refusal.
    fn try_keep(&mut self, path: &[u8]) -> Option<()>
    {
        // A mount on the path or below it refuses the keep before the walk
        // creates anything.
        let mut existing = Some(0u32);
        for component in path_components(path)
        {
            existing = existing.and_then(|idx| self.find_child(idx, component));
            if let Some(idx) = existing
                && !matches!(self.node(idx)?.slot, Slot::Empty)
            {
                return None;
            }
        }
        if let Some(idx) = existing
            && idx != 0
            && self.holds_mount_below(idx)
        {
            return None;
        }
        let idx = self.make_path(path)?;
        if self.node(idx)?.kept
        {
            return Some(());
        }
        self.node_mut(idx)?.kept = true;
        let mut cur = idx;
        while let Some(node) = self.node_mut(cur)
        {
            node.keeps = node.keeps.saturating_add(1);
            cur = node.parent;
        }
        Some(())
    }

    /// Whether a node strictly below the node at `idx` holds a mount, one
    /// restarting or being removed included.
    fn holds_mount_below(&self, idx: u32) -> bool
    {
        (1..=self.nodes.len())
            .filter_map(|i| u32::try_from(i).ok())
            .filter(|&i| i != idx && self.node(i).is_some_and(|n| !matches!(n.slot, Slot::Empty)))
            .any(|mut cur| {
                while let Some(node) = self.node(cur)
                {
                    if node.parent == idx
                    {
                        return true;
                    }
                    cur = node.parent;
                }
                false
            })
    }

    /// The node `path` names, created with the nodes above it as vacant nodes
    /// when they do not exist; `None`, leaving the tree unchanged, for the
    /// root, a component that fails [`validate_name`], or a pool that cannot
    /// hold the new nodes.
    fn make_path(&mut self, path: &[u8]) -> Option<u32>
    {
        // Validate the whole path, and allocate every node and name the
        // walk creates, before mutating anything.
        let mut existing = Some(0u32);
        let mut new_nodes = 0usize;
        let mut components = 0usize;
        for component in path_components(path)
        {
            validate_name(component).ok()?;
            components = components.saturating_add(1);
            existing = existing.and_then(|idx| self.find_child(idx, component));
            if existing.is_none()
            {
                new_nodes = new_nodes.saturating_add(1);
            }
        }
        if components == 0
        {
            return None;
        }
        if let Some(idx) = existing
        {
            return Some(idx);
        }
        let total = self.nodes.len().checked_add(new_nodes.saturating_add(1))?;
        if total > NONE as usize
        {
            return None;
        }
        let mut names: Vec<Vec<u8>> = Vec::new();
        names.try_reserve_exact(new_nodes).ok()?;
        for component in path_components(path).skip(components.saturating_sub(new_nodes))
        {
            let mut name = Vec::new();
            name.try_reserve_exact(component.len()).ok()?;
            name.extend_from_slice(component);
            names.push(name);
        }
        self.nodes.try_reserve(new_nodes).ok()?;

        // Nothing below allocates: every push lands in reserved capacity.
        let mut names = names.into_iter();
        let mut current = 0u32;
        for component in path_components(path)
        {
            current = if let Some(child) = self.find_child(current, component)
            {
                child
            }
            else
            {
                let name = names.next()?;
                let new_idx = self.next_index()?;
                let parent_first_child = self.node(current)?.first_child;
                self.nodes.push(TreeNode {
                    name,
                    parent: current,
                    first_child: NONE,
                    next_sibling: parent_first_child,
                    slot: Slot::Empty,
                    live: 0,
                    sealed: false,
                    seals: 0,
                    kept: false,
                    keeps: 0,
                    fallthrough_cap: 0,
                });
                self.node_mut(current)?.first_child = new_idx;
                new_idx
            };
        }
        Some(current)
    }

    /// Whether a path the dispatcher would relay from the node at `idx` to
    /// its fall-through directory, `first` its first component, is refused:
    /// a FAT driver could resolve `first` to a child that is sealed or lies
    /// above a sealed node ([`fat_may_name`]). The root filesystem would
    /// otherwise serve its own directory of that name, or hand out a cap on
    /// one above it, under which it serves the sealed path itself. Only the
    /// first component matters: the rest is resolved inside the root
    /// filesystem's directory `first` names, which a refused `first`
    /// never reaches. The readdir merge shadows the same names.
    #[must_use]
    pub fn relay_refused(&self, idx: u32, first: &[u8]) -> bool
    {
        let mut cur = self.node(idx).map_or(NONE, |n| n.first_child);
        while let Some(n) = self.node(cur)
        {
            if n.seals != 0 && fat_may_name(first, &n.name)
            {
                return true;
            }
            cur = n.next_sibling;
        }
        false
    }

    /// The pool index of the existing node `path` names (`0` for `/`),
    /// vacant nodes included, or `None` when a component names no node.
    #[must_use]
    pub fn find(&self, path: &[u8]) -> Option<u32>
    {
        path_components(path).try_fold(0u32, |idx, component| self.find_child(idx, component))
    }

    /// Begin removing the mount on the node at `idx`: from now on no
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
    /// index outside the pool, and [`UnmountError::InProgress`] when the
    /// mount is restarting or its removal has already begun. A refusal
    /// changes nothing.
    pub fn begin_unmount(&mut self, idx: u32) -> Result<Mount, UnmountError>
    {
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
        self.adjust_live(idx, u32::saturating_sub);
        Ok(mount)
    }

    /// Begin restarting the mount on the node at `idx`, whose driver died:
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
    /// [`RestartError::NotMounted`] for a node holding no mount or an index
    /// outside the pool, [`RestartError::InProgress`] when the mount is
    /// already restarting or its removal has begun, and
    /// [`RestartError::BudgetSpent`] when the budget's open window has no
    /// restart left. A refusal changes nothing.
    pub fn begin_restart(&mut self, idx: u32, now_ns: u64) -> Result<Mount, RestartError>
    {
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

    /// End the restart [`Self::begin_restart`] began on the node at `idx`
    /// with the new driver's record `mount`: lookups cross it from now on,
    /// and the mount keeps the budget the restart was charged to. `false`,
    /// changing nothing, when no restart is under way on the node.
    pub fn finish_restart(&mut self, idx: u32, mount: Mount) -> bool
    {
        let Some(node) = self.node_mut(idx)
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

    /// Give up the restart [`Self::begin_restart`] began on the node at
    /// `idx`: the mount becomes one whose removal has begun, as after
    /// [`Self::begin_unmount`], so its name falls through to the root
    /// filesystem unless a mount below it keeps the node visible, and
    /// [`Self::remove_mount`] finishes it. Returns the dead driver's record;
    /// `None`, changing nothing, when no restart is under way on the node.
    pub fn abandon_restart(&mut self, idx: u32) -> Option<Mount>
    {
        let node = self.node_mut(idx)?;
        let Slot::Restarting { mount, budget } = node.slot
        else
        {
            return None;
        };
        node.slot = Slot::Unmounting { mount, budget };
        self.adjust_live(idx, u32::saturating_sub);
        Some(mount)
    }

    /// Finish removing the mount whose removal [`Self::begin_unmount`]
    /// began on the node at `idx`: clear its record, which is returned,
    /// and leave the node in the tree with its index, for a later install
    /// to reuse; the mount no longer counts toward [`MAX_MOUNTS`]. `None`,
    /// changing nothing, when no removal has begun on the node.
    pub fn remove_mount(&mut self, idx: u32) -> Option<Mount>
    {
        let node = self.node_mut(idx)?;
        let Slot::Unmounting { mount, .. } = node.slot
        else
        {
            return None;
        };
        node.slot = Slot::Empty;
        self.mounts = self.mounts.saturating_sub(1);
        Some(mount)
    }

    /// The node holding the first mount lookups cross whose record
    /// `matches`, the root first, then the other nodes in pool order; a
    /// mount restarting, or whose removal has begun, is skipped. vfsd finds the mount a
    /// death queue belongs to, and the mounts of a removed disk, with it.
    #[must_use]
    pub fn find_mounted(&self, matches: impl Fn(&Mount) -> bool) -> Option<u32>
    {
        core::iter::once(&self.root)
            .chain(self.nodes.iter())
            .position(|n| n.mounted().is_some_and(&matches))
            .and_then(|i| u32::try_from(i).ok())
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

    /// Whether the node at `idx` holds a mount, mounted, restarting or being
    /// removed: from its install until [`Self::remove_mount`], whatever path
    /// spelled its mount point. vfsd's owners notices follow it on
    /// `/data/owners`.
    #[must_use]
    pub fn holds_mount(&self, idx: u32) -> bool
    {
        self.node(idx)
            .is_some_and(|node| !matches!(node.slot, Slot::Empty))
    }

    /// The record of the mount lookups cross on the node at `idx`; `None`
    /// for a node holding none, one restarting or being removed included.
    #[must_use]
    pub fn mounted(&self, idx: u32) -> Option<Mount>
    {
        self.node(idx).and_then(TreeNode::mounted).copied()
    }

    /// Undo [`Self::begin_unmount`] on the node at `idx`: lookups cross the
    /// mount again and its name is visible again, as before the unmount
    /// began. Used when the driver refuses the unmount. `false`, changing
    /// nothing, when no removal has begun on the node.
    pub fn restore_mount(&mut self, idx: u32) -> bool
    {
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
        self.adjust_live(idx, u32::saturating_add);
        true
    }

    /// Apply `step` to the live-mount count of the node at `idx` and of
    /// each of its ancestors, the root included, as a mount on that node
    /// starts or stops being crossed.
    fn adjust_live(&mut self, idx: u32, step: fn(u32, u32) -> u32)
    {
        let mut cur = idx;
        while let Some(node) = self.node_mut(cur)
        {
            node.live = step(node.live, 1);
            cur = node.parent;
        }
    }

    /// Whether [`Self::install`] would accept `path` against the current
    /// tree: the tree holds fewer than [`MAX_MOUNTS`] mounts, the root is
    /// not yet mounted (for `/`), every component passes
    /// [`validate_name`], the final node holds no mount (one restarting or
    /// being removed included), the path is not kept ([`Self::keep`]), below a
    /// kept node or above one, nor below a sealed one ([`Self::seal`]), and the pool can index every node the install would
    /// create. The MOUNT path checks this before it registers a
    /// partition or spawns a driver, so a mount `install` would reject
    /// acquires nothing; only an allocation failure in `install` itself
    /// remains to be handled after the spawn.
    #[must_use]
    pub fn can_install(&self, path: &[u8]) -> bool
    {
        self.plan_install(path).is_some()
    }

    /// Read-only walk behind [`Self::install`] and [`Self::can_install`]:
    /// the number of tree nodes installing `path` would create, or `None`
    /// when `install` must reject it.
    fn plan_install(&self, path: &[u8]) -> Option<usize>
    {
        if self.mounts >= MAX_MOUNTS
        {
            return None;
        }
        let mut components = path_components(path).peekable();
        if components.peek().is_none()
        {
            // Root mount: reject a second one rather than overwrite the
            // cap and leak the running root fs driver.
            return matches!(self.root.slot, Slot::Empty).then_some(0);
        }

        // `existing` is the node the walk is at while every component so
        // far names an existing node; once one does not, the rest are new.
        let mut existing = Some(0u32);
        let mut new_nodes = 0usize;
        for component in components
        {
            validate_name(component).ok()?;
            // The path goes on below a sealed node.
            if existing
                .and_then(|idx| self.node(idx))
                .is_some_and(|node| node.sealed)
            {
                return None;
            }
            existing = existing.and_then(|idx| self.find_child(idx, component));
            match existing
            {
                // The path is kept or lies below a kept node.
                Some(idx) if self.node(idx)?.kept => return None,
                Some(_) =>
                {}
                // `new_nodes` counts components, so it is below `usize::MAX`.
                None => new_nodes = new_nodes.saturating_add(1),
            }
        }
        if let Some(last) = existing
        {
            let node = self.node(last)?;
            // The path is already a mount point, restarting or being removed,
            // or lies above a kept node.
            if !matches!(node.slot, Slot::Empty) || node.keeps != 0
            {
                return None;
            }
        }
        // Every index, the root's included, stays below `NONE`.
        let total = self.nodes.len().checked_add(new_nodes.saturating_add(1))?;
        (total <= NONE as usize).then_some(new_nodes)
    }

    /// Set a synthetic intermediate's `fallthrough_cap`. Called by the
    /// MOUNT path after walking the root mount to the corresponding
    /// directory.
    ///
    /// Stores `cap` and returns `true` only while the node still
    /// [`Self::needs_fallthrough`]. Returns `false`, changing nothing, for
    /// an index outside the pool or a node that no longer needs one (it
    /// has a fall-through cap, holds a mount, or has no mount below it):
    /// the caller then still owns `cap` and deletes it, so a cap is never
    /// overwritten.
    #[must_use]
    pub fn set_fallthrough_cap(&mut self, node_idx: u32, cap: u64) -> bool
    {
        if !self.needs_fallthrough(node_idx)
        {
            return false;
        }
        self.node_mut(node_idx)
            .map(|node| node.fallthrough_cap = cap)
            .is_some()
    }

    /// The absolute path of the node at `idx`: it begins with `/` and
    /// uses `/` separators. Returns `None` if `idx` is outside the pool
    /// or the path cannot be allocated.
    #[must_use]
    pub fn path_of(&self, idx: u32) -> Option<Vec<u8>>
    {
        // Walk to the root collecting indices; each step moves to a
        // lower index, so the walk ends.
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
        if idx == 0
        {
            len = 1;
        }
        let mut out = Vec::new();
        out.try_reserve_exact(len).ok()?;
        if idx == 0
        {
            out.push(b'/');
        }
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
    /// parsing and the install-time fall-through walk.
    #[must_use]
    pub fn root_mount_cap(&self) -> u64
    {
        self.root.fallthrough_cap
    }

    /// Resolve `node` to its tree-pool index, returning `None` if
    /// the `NodeId` is outside the pool.
    #[must_use]
    pub fn resolve(&self, node: NodeId) -> Option<u32>
    {
        let idx = u32::try_from(node.raw()).ok()?;
        self.node(idx).map(|_| idx)
    }

    /// Whether the directory at pool index `idx` has a visible child
    /// matching `name`, one that is a mount point or has a mount below it.
    /// Used by the namespace dispatcher to decide whether to fall through
    /// to `fallthrough_cap`; a vacant child's name falls through.
    #[must_use]
    pub fn has_local_child(&self, idx: u32, name: &[u8]) -> bool
    {
        self.find_visible_child(idx, name).is_some()
    }

    /// Fall-through cap stored on the node at pool index `idx`, or `0`.
    #[must_use]
    pub fn fallthrough_of(&self, idx: u32) -> u64
    {
        self.node(idx).map_or(0, |n| n.fallthrough_cap)
    }

    /// Number of visible children of the directory at pool index `idx`
    /// (vacant ones are not counted). `NS_READDIR` enumerates these
    /// synthetic children first; the dispatcher's fall-through readdir
    /// serves higher indices from the node's `fallthrough_cap`.
    #[must_use]
    pub fn local_child_count(&self, idx: u32) -> u32
    {
        let mut count = 0u32;
        let mut cur = self.node(idx).map_or(NONE, |n| n.first_child);
        while let Some(n) = self.node(cur)
        {
            if n.live != 0
            {
                count = count.saturating_add(1);
            }
            cur = n.next_sibling;
        }
        count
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

    /// Pool index the next pushed node takes; `plan_install` bounded the
    /// pool below `NONE`.
    fn next_index(&self) -> Option<u32>
    {
        u32::try_from(self.nodes.len().saturating_add(1)).ok()
    }

    /// The child of `parent` named `name`, vacant or not.
    fn find_child(&self, parent: u32, name: &[u8]) -> Option<u32>
    {
        let mut cur = self.node(parent)?.first_child;
        while let Some(n) = self.node(cur)
        {
            if n.name == name
            {
                return Some(cur);
            }
            cur = n.next_sibling;
        }
        None
    }

    /// The child of `parent` named `name` when it is visible: a mount
    /// point, or a node with a mount below it.
    fn find_visible_child(&self, parent: u32, name: &[u8]) -> Option<u32>
    {
        self.find_child(parent, name)
            .filter(|&idx| self.node(idx).is_some_and(|n| n.live != 0))
    }
}

/// The non-empty `/`-separated components of a mount path; `/`, the empty
/// path, and all-separator paths such as `///` yield none (the root).
fn path_components(path: &[u8]) -> impl Iterator<Item = &[u8]>
{
    path.split(|&b| b == b'/').filter(|c| !c.is_empty())
}

/// Whether a FAT driver may resolve the path component `component` to an
/// entry named `name`, read conservatively: `component` without its
/// trailing dots and spaces equals `name` ignoring ASCII case, as a long
/// name or as the 8.3 short name it spells match
/// (`services/fs/fat/fat-parse`, `LfnAccum::matches` and `name_matches`);
/// or it has the form of a numbered short-name alias, `<base>~<digit>...`,
/// whose `<base>` begins `name` ignoring ASCII case, which a FAT writer
/// may have given the entry. A component the driver would resolve to
/// another entry may also pass: [`VfsdRootBackend::relay_refused`] refuses
/// it, a refusal that costs only a case or alias variant of a synthetic name.
#[must_use]
pub fn fat_may_name(component: &[u8], name: &[u8]) -> bool
{
    let trimmed = component
        .iter()
        .rposition(|&b| b != b'.' && b != b' ')
        .and_then(|last| component.get(..=last))
        .unwrap_or_default();
    if !trimmed.is_empty() && trimmed.eq_ignore_ascii_case(name)
    {
        return true;
    }
    let Some(tilde) = trimmed.iter().rposition(|&b| b == b'~')
    else
    {
        return false;
    };
    let (base, rest) = trimmed.split_at(tilde);
    let numbered = rest.get(1).is_some_and(u8::is_ascii_digit);
    numbered
        && !base.is_empty()
        && name
            .get(..base.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(base))
}

impl NamespaceBackend for VfsdRootBackend
{
    fn lookup(&mut self, dir: NodeId, name: &[u8]) -> Result<EntryView, NsError>
    {
        let Some(parent_idx) = self.resolve(dir)
        else
        {
            return Err(NsError::NotADirectory);
        };
        let Some(child_idx) = self.find_visible_child(parent_idx, name)
        else
        {
            return Err(NsError::NotFound);
        };
        let Some(child) = self.node(child_idx)
        else
        {
            return Err(NsError::NotFound);
        };
        if matches!(child.slot, Slot::Restarting { .. })
        {
            // The mount's driver is being started again: no driver serves
            // it, and its name must not fall through to the root filesystem.
            return Err(NsError::IoError);
        }
        let target = if let Some(mount) = child.mounted()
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
            EntryTarget::Local(NodeId::from_raw_truncated(u64::from(child_idx)))
        };
        Ok(EntryView {
            target,
            kind: NodeKind::Dir,
            size_hint: 0,
            max_rights: NamespaceRights::ALL,
            visible_requires: NamespaceRights::NONE,
        })
    }

    fn readdir_entry(&mut self, dir: NodeId, idx: u32) -> Result<Option<EntryName>, NsError>
    {
        let Some(parent_idx) = self.resolve(dir)
        else
        {
            return Err(NsError::NotADirectory);
        };
        let mut cur = self.node(parent_idx).map_or(NONE, |n| n.first_child);
        let mut visible = 0u32;
        while let Some(n) = self.node(cur)
        {
            if n.live == 0
            {
                // Vacant: its name, if the fall-through directory holds
                // it, is listed from there.
                cur = n.next_sibling;
                continue;
            }
            if visible == idx
            {
                // Matches the NONE `lookup` reports: no synthetic node is
                // hidden. `install` held the name to `MAX_NAME_LEN`.
                return Ok(EntryName::new(
                    &n.name,
                    NodeKind::Dir,
                    NamespaceRights::NONE,
                ));
            }
            visible = visible.saturating_add(1);
            cur = n.next_sibling;
        }
        Ok(None)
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
        // A name that misses the synthetic children of a node with a
        // fall-through is answered by the root filesystem, through the
        // dispatcher's forward, which only a request addressed to that node
        // reaches. The walk ends there and the client sends the rest of its
        // path to the node's cap.
        self.resolve(dir)
            .is_some_and(|idx| self.fallthrough_of(idx) == 0)
    }

    fn stat(&mut self, node: NodeId) -> Result<NodeStat, NsError>
    {
        if self.resolve(node).is_none()
        {
            return Err(NsError::NotFound);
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
    /// The root of the mount on the node at this pool index.
    Mount(u32),
    /// The root filesystem's directory the node at this pool index falls
    /// through to ([`VfsdRootBackend::fallthrough_of`]).
    Fallthrough(u32),
}

/// Where a session root at a path lies in the tree, as
/// [`VfsdRootBackend::session_root`] reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionRoot
{
    /// A synthetic node no mount is crossed on, by pool index: the root is
    /// minted on the session endpoint at that node, served by
    /// [`SessionTree`].
    Local(u32),
    /// Inside a filesystem: a mount point, below one, or below a name that
    /// falls through to the root filesystem. The root is an anchor, a cap
    /// vfsd walks to and relays to.
    Anchor,
    /// At or below a sealed node, or at a name a relay to the root
    /// filesystem would refuse ([`VfsdRootBackend::relay_refused`]): only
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
    /// names a sealed node, or a name the fall-through relay refuses, is
    /// [`SessionRoot::Sealed`]; one that names a node with a mount, or
    /// names no visible node, is [`SessionRoot::Anchor`], since what lies
    /// there is a filesystem's; a path that ends on a synthetic node is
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
                return if self.relay_refused(cur, component)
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
        SessionRoot::Local(cur)
    }
}

impl VfsdRootBackend
{
    /// Where a walk to `path`, inside a filesystem, enters it, and how many
    /// of the path's components the tree consumed to get there; the rest are
    /// the filesystem's to walk. Walked one component at a time from `/`
    /// through the visible synthetic nodes: the first node with a mount
    /// lookups cross is [`WalkStart::Mount`]; a name no visible node has,
    /// on a node with a fall-through, is [`WalkStart::Fallthrough`] unless
    /// the relay refuses it ([`Self::relay_refused`]); a mount being
    /// restarted is [`WalkStart::Restarting`]. `None` when the path ends on a
    /// synthetic node or meets a name nothing serves.
    #[must_use]
    pub fn walk_start(&self, path: &[u8]) -> Option<(WalkStart, usize)>
    {
        let mut cur = 0u32;
        for (consumed, component) in path_components(path).enumerate()
        {
            let Some(child) = self.find_visible_child(cur, component)
            else
            {
                let falls = self.fallthrough_of(cur) != 0 && !self.relay_refused(cur, component);
                return falls.then_some((WalkStart::Fallthrough(cur), consumed));
            };
            let node = self.node(child)?;
            if node.mounted().is_some()
            {
                return Some((WalkStart::Mount(child), consumed.saturating_add(1)));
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
///   mount's record, so the session's end, which revokes that endpoint,
///   ends the cap. When the session holds none, the lookup is answered
///   `NsError::IoError` and the mount's node kept ([`Self::wanted`]), for
///   the caller to make the endpoint and serve the request again.
pub struct SessionTree<'a>
{
    tree: &'a mut VfsdRootBackend,
    endpoint_to: &'a dyn Fn(u64) -> Option<u64>,
    wanted: Option<u32>,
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

    /// The pool index of the mount node a lookup crossed for which the
    /// session held no endpoint, if one did.
    #[must_use]
    pub const fn wanted(&self) -> Option<u32>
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
            .resolve(dir)
            .and_then(|parent| tree.find_visible_child(parent, name));
        if let Some((child, node)) = child.and_then(|c| Some((c, tree.node(c)?)))
        {
            let target = if node.sealed
            {
                EntryTarget::Local(NodeId::from_raw_truncated(u64::from(child)))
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
            return Ok(EntryView {
                target,
                kind: NodeKind::Dir,
                size_hint: 0,
                max_rights: NamespaceRights::ALL,
                visible_requires: NamespaceRights::NONE,
            });
        }
        self.tree.lookup(dir, name)
    }

    fn readdir_entry(&mut self, dir: NodeId, idx: u32) -> Result<Option<EntryName>, NsError>
    {
        let tree = &*self.tree;
        if tree
            .resolve(dir)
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

    /// A pool index no install below creates.
    const UNUSED_IDX: u32 = 30;

    /// A mount record resolved through `cap`, its other slots distinct
    /// values derived from it, so a test can tell two records apart.
    fn mount(cap: u64) -> Mount
    {
        Mount {
            cap,
            endpoint: cap + 100,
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
    fn unmounting(b: &mut VfsdRootBackend, path: &[u8], cap: u64) -> u32
    {
        assert!(b.install(path, mount(cap)).is_some());
        let idx = b.find(path).expect("installed path has a node");
        assert_eq!(b.begin_unmount(idx), Ok(mount(cap)));
        idx
    }

    #[test]
    fn find_mounted_names_the_node_of_the_matching_crossed_mount()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/", mount(CAP)).is_some());
        assert!(b.install(b"/a/esp", mount(CAP + 1)).is_some());
        assert!(b.install(b"/data", mount(CAP + 2)).is_some());
        let esp = b.find(b"/a/esp").expect("installed path has a node");
        let data = b.find(b"/data").expect("installed path has a node");
        assert_eq!(b.find_mounted(|m| m.cap == CAP), Some(0));
        assert_eq!(b.find_mounted(|m| m.cap == CAP + 1), Some(esp));
        assert_eq!(b.mounted(esp), Some(mount(CAP + 1)));
        // Several match: the root first, then pool order.
        assert_eq!(b.find_mounted(|m| m.disk == 1), Some(0));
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
        assert!(b.install(b"/", mount(CAP)).is_some());
        let held = mount(CAP + 1);
        assert!(!b.holds_partition(held.disk, held.first_lba));
        assert!(b.install(b"/data", held).is_some());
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
        assert!(b.install(b"/", mount(CAP)).is_some());
        for i in 1..MAX_MOUNTS
        {
            let path = alloc::format!("/m{i}");
            assert!(
                b.install(path.as_bytes(), mount(CAP)).is_some(),
                "mount {i}"
            );
        }
        assert!(!b.can_install(b"/over"));
        assert!(b.install(b"/over", mount(CAP)).is_none());
        // A mount being removed still holds its place.
        let idx = b.find(b"/m1").expect("installed path has a node");
        assert_eq!(b.begin_unmount(idx), Ok(mount(CAP)));
        assert!(!b.can_install(b"/over"));
        assert!(b.restore_mount(idx));
        assert_eq!(b.begin_unmount(idx), Ok(mount(CAP)));
        assert!(b.remove_mount(idx).is_some());
        assert!(b.install(b"/over", mount(CAP)).is_some());
        assert!(b.install(b"/over2", mount(CAP)).is_none());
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
        assert!(b.install(b"/", mount(CAP)).is_some());
        assert_eq!(b.find(b"/"), Some(0));
        assert_eq!(b.begin_unmount(0), Err(UnmountError::Root));
        assert_eq!(b.root_mount_cap(), CAP);
        assert_eq!(b.fallthrough_of(0), CAP);
    }

    #[test]
    fn unmount_of_a_node_without_a_mount_is_refused()
    {
        let mut b = VfsdRootBackend::new();
        let a = intermediate_a(&mut b);
        assert_eq!(b.begin_unmount(a), Err(UnmountError::NotMounted));
        assert_eq!(b.begin_unmount(UNUSED_IDX), Err(UnmountError::NotMounted));
        assert_eq!(b.begin_unmount(NONE), Err(UnmountError::NotMounted));
        // The refusal left the intermediate visible.
        assert!(b.has_local_child(0, b"a"));
    }

    #[test]
    fn a_second_unmount_of_one_mount_is_refused()
    {
        let mut b = VfsdRootBackend::new();
        let idx = unmounting(&mut b, b"/esp", CAP);
        assert_eq!(b.begin_unmount(idx), Err(UnmountError::InProgress));
        // The refusal did not count the mount out twice: a sibling stays
        // visible.
        assert!(b.install(b"/data", mount(CAP)).is_some());
        assert_eq!(b.local_child_count(0), 1);
    }

    #[test]
    fn an_unmounting_mount_point_is_not_crossed_and_its_name_falls_through()
    {
        let mut b = VfsdRootBackend::new();
        let _ = unmounting(&mut b, b"/esp", CAP);
        assert_eq!(
            b.lookup(NodeId::ROOT, b"esp").err(),
            Some(NsError::NotFound)
        );
        assert!(!b.has_local_child(0, b"esp"));
        assert_eq!(b.local_child_count(0), 0);
        assert_eq!(b.readdir_entry(NodeId::ROOT, 0), Ok(None));
    }

    #[test]
    fn a_mount_point_is_not_installable_until_its_removal_finishes()
    {
        let mut b = VfsdRootBackend::new();
        let idx = unmounting(&mut b, b"/esp", CAP);
        assert!(!b.can_install(b"/esp"));
        assert!(b.install(b"/esp", mount(CAP + 1)).is_none());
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
        let idx = b.find(b"/data/owners").unwrap_or(UNUSED_IDX);
        assert!(!b.holds_mount(idx));
        assert!(b.install(b"//data/owners/", mount(CAP)).is_some());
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
        assert!(!b.holds_mount(UNUSED_IDX));
    }

    #[test]
    fn remove_mount_finishes_only_a_begun_unmount()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/esp", mount(CAP)).is_some());
        let idx = b.find(b"/esp").expect("installed");
        assert_eq!(b.remove_mount(idx), None);
        assert_eq!(b.remove_mount(UNUSED_IDX), None);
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
        assert_eq!(b.lookup(NodeId::ROOT, b"a").err(), Some(NsError::NotFound));
        assert!(b.restore_mount(idx));
        // The intermediate above it is visible again, and the mount point
        // crosses to its driver.
        assert_eq!(b.local_child_count(0), 1);
        let a = b.find(b"/a").expect("installed");
        let view = b
            .lookup(NodeId::from_raw_truncated(u64::from(a)), b"b")
            .expect("crossed again");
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
        assert_eq!(b.local_child_count(0), 0);
    }

    #[test]
    fn restore_mount_undoes_only_a_begun_unmount()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/esp", mount(CAP)).is_some());
        let idx = b.find(b"/esp").expect("installed");
        assert!(!b.restore_mount(idx));
        assert!(!b.restore_mount(0));
        assert!(!b.restore_mount(UNUSED_IDX));
        // A refused restore did not count the mount in twice: one unmount
        // takes the name out of the listing.
        assert_eq!(b.begin_unmount(idx), Ok(mount(CAP)));
        assert_eq!(b.local_child_count(0), 0);
        assert!(b.remove_mount(idx).is_some());
        // A finished removal cannot be undone.
        assert!(!b.restore_mount(idx));
        assert_eq!(b.local_child_count(0), 0);
    }

    #[test]
    fn a_remount_reuses_the_node_and_crosses_to_the_new_driver()
    {
        let mut b = VfsdRootBackend::new();
        let idx = unmounting(&mut b, b"/esp", CAP);
        assert!(b.remove_mount(idx).is_some());
        assert!(b.install(b"/esp", mount(CAP + 1)).is_some());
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
        let idx = unmounting(&mut b, b"/a/b", CAP);
        assert!(b.remove_mount(idx).is_some());
        assert_eq!(b.lookup(NodeId::ROOT, b"a").err(), Some(NsError::NotFound));
        assert_eq!(b.local_child_count(0), 0);
        assert_eq!(b.readdir_entry(NodeId::ROOT, 0), Ok(None));
    }

    #[test]
    fn readdir_skips_a_vacant_child_between_visible_ones()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/x", mount(CAP)).is_some());
        let _ = unmounting(&mut b, b"/y", CAP);
        assert!(b.install(b"/z", mount(CAP)).is_some());
        let mut names = Vec::new();
        for i in 0..2
        {
            let entry = b.readdir_entry(NodeId::ROOT, i).expect("root resolves");
            names.push(entry.expect("entry present").as_bytes().to_vec());
        }
        names.sort();
        assert_eq!(names, vec![b"x".to_vec(), b"z".to_vec()]);
        assert_eq!(b.readdir_entry(NodeId::ROOT, 2), Ok(None));
    }

    #[test]
    fn an_unmounted_node_with_a_mount_below_stays_an_intermediate()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/a", mount(CAP)).is_some());
        assert!(b.install(b"/a/b", mount(CAP + 1)).is_some());
        let a = b.find(b"/a").expect("installed");
        assert!(!b.needs_fallthrough(a));
        b.begin_unmount(a).unwrap();
        let view = b.lookup(NodeId::ROOT, b"a").expect("still visible");
        assert_eq!(
            view.target,
            EntryTarget::Local(NodeId::from_raw_truncated(u64::from(a)))
        );
        // It became an intermediate with no fall-through cap.
        assert!(b.needs_fallthrough(a));
        assert!(b.set_fallthrough_cap(a, CAP));
        assert!(!b.needs_fallthrough(a));
    }

    #[test]
    fn a_vacant_node_reused_as_an_intermediate_is_reported_for_its_fallthrough()
    {
        let mut b = VfsdRootBackend::new();
        let a = unmounting(&mut b, b"/a", CAP);
        assert!(b.remove_mount(a).is_some());
        let result = b.install(b"/a/b", mount(CAP)).expect("install fits");
        assert_eq!(result.as_slice(), &[a]);
        assert!(matches!(
            b.lookup(NodeId::ROOT, b"a").map(|v| v.target),
            Ok(EntryTarget::Local(_))
        ));
    }

    #[test]
    fn a_second_root_mount_is_rejected_and_keeps_the_first()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/", mount(CAP)).is_some());
        assert!(!b.can_install(b"/"));
        assert!(!b.can_install(b"///"));
        assert!(b.install(b"///", mount(CAP + 1)).is_none());
        assert_eq!(b.root_mount_cap(), CAP);
    }

    #[test]
    fn mounting_on_an_existing_mount_point_is_rejected()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/esp", mount(CAP)).is_some());
        assert!(!b.can_install(b"/esp"));
        assert!(b.install(b"/esp", mount(CAP + 1)).is_none());
        assert_eq!(b.local_child_count(0), 1);
    }

    #[test]
    fn a_component_is_bounded_by_the_protocol_name_limit()
    {
        let mut b = VfsdRootBackend::new();
        let mut path = vec![b'/'];
        path.extend(core::iter::repeat_n(b'a', MAX_NAME_LEN + 1));
        assert!(!b.can_install(&path));
        assert!(b.install(&path, mount(CAP)).is_none());
        assert_eq!(b.local_child_count(0), 0);
        path.truncate(1 + MAX_NAME_LEN);
        assert!(b.install(&path, mount(CAP)).is_some());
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
        assert!(b.install(b"/a/./b", mount(CAP)).is_none());
        assert!(b.install(b"/a\0", mount(CAP)).is_none());
        assert_eq!(b.local_child_count(0), 0);
    }

    #[test]
    fn the_tree_grows_past_the_former_fixed_pool()
    {
        let mut b = VfsdRootBackend::new();
        for i in 0..200
        {
            assert!(
                b.install(format!("/m{i}/leaf").as_bytes(), mount(CAP))
                    .is_some()
            );
        }
        assert_eq!(b.local_child_count(0), 200);
        let view = b.lookup(NodeId::ROOT, b"m199").expect("last mount found");
        let EntryTarget::Local(m199) = view.target
        else
        {
            panic!("an intermediate is local");
        };
        b.lookup(m199, b"leaf").unwrap();
    }

    #[test]
    fn a_multi_component_install_reports_its_new_intermediates()
    {
        let mut b = VfsdRootBackend::new();
        let result = b.install(b"/a/b/c", mount(CAP)).expect("install fits");
        let mut paths: Vec<Vec<u8>> = result
            .as_slice()
            .iter()
            .map(|&idx| b.path_of(idx).expect("intermediate has a path"))
            .collect();
        paths.sort();
        assert_eq!(paths, vec![b"/a".to_vec(), b"/a/b".to_vec()]);
        for &idx in result.as_slice()
        {
            assert!(b.set_fallthrough_cap(idx, CAP));
        }
        // A sibling under intermediates that are already visible reports
        // none.
        assert_eq!(
            b.install(b"/a/b/d", mount(CAP)).map(|r| r.as_slice().len()),
            Some(0)
        );
    }

    #[test]
    fn path_of_a_deep_intermediate_is_not_cut_short()
    {
        // Eight 255-byte components: a path well past the 256-byte buffer
        // the fall-through walk once used.
        let component = "c".repeat(MAX_NAME_LEN);
        let mut path = String::new();
        for _ in 0..8
        {
            path.push('/');
            path.push_str(&component);
        }
        let mut b = VfsdRootBackend::new();
        let result = b
            .install(path.as_bytes(), mount(CAP))
            .expect("install fits");
        let deepest = *result.as_slice().last().expect("seven intermediates");
        let expected = &path.as_bytes()[..7 * (1 + MAX_NAME_LEN)];
        assert_eq!(b.path_of(deepest).as_deref(), Some(expected));
    }

    #[test]
    fn an_existing_intermediate_can_become_a_mount_point()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/a/b", mount(CAP)).is_some());
        assert!(b.can_install(b"/a"));
        assert!(b.install(b"/a", mount(CAP)).is_some());
        assert!(!b.can_install(b"/a"));
    }

    /// Pool index of the intermediate `/a` an install of `/a/b` creates.
    fn intermediate_a(b: &mut VfsdRootBackend) -> u32
    {
        let result = b.install(b"/a/b", mount(CAP)).expect("install fits");
        result.as_slice()[0]
    }

    #[test]
    fn lookup_of_a_mount_point_crosses_to_the_peer_root()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/esp", mount(CAP)).is_some());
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
        assert_eq!(
            view.target,
            EntryTarget::Local(NodeId::from_raw_truncated(u64::from(a)))
        );
    }

    #[test]
    fn a_walk_continues_only_into_a_synthetic_node_without_a_fall_through()
    {
        let mut b = VfsdRootBackend::new();
        let a = intermediate_a(&mut b);
        let node = NodeId::from_raw_truncated(u64::from(a));
        assert!(b.needs_fallthrough(a));
        assert!(b.continues_walk(node));
        assert!(b.set_fallthrough_cap(a, CAP));
        assert!(!b.continues_walk(node));
        let unused = NodeId::from_raw_truncated(u64::from(UNUSED_IDX));
        assert!(!b.continues_walk(unused));
    }

    #[test]
    fn lookup_of_a_missing_name_is_not_found()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/esp", mount(CAP)).is_some());
        assert_eq!(
            b.lookup(NodeId::ROOT, b"data").err(),
            Some(NsError::NotFound)
        );
    }

    #[test]
    fn lookup_in_an_unresolvable_directory_is_not_a_directory()
    {
        let mut b = VfsdRootBackend::new();
        let unused = NodeId::from_raw_truncated(u64::from(UNUSED_IDX));
        assert_eq!(b.lookup(unused, b"x").err(), Some(NsError::NotADirectory));
    }

    #[test]
    fn readdir_lists_each_child_then_ends()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/esp", mount(CAP)).is_some());
        assert!(b.install(b"/data", mount(CAP)).is_some());
        let mut names = Vec::new();
        for i in 0..2
        {
            let entry = b.readdir_entry(NodeId::ROOT, i).expect("root resolves");
            names.push(entry.expect("entry present").as_bytes().to_vec());
        }
        names.sort();
        assert_eq!(names, vec![b"data".to_vec(), b"esp".to_vec()]);
        assert_eq!(b.readdir_entry(NodeId::ROOT, 2), Ok(None));
    }

    #[test]
    fn readdir_of_an_unresolvable_directory_is_not_a_directory()
    {
        let mut b = VfsdRootBackend::new();
        let unused = NodeId::from_raw_truncated(u64::from(UNUSED_IDX));
        assert_eq!(b.readdir_entry(unused, 0), Err(NsError::NotADirectory));
    }

    #[test]
    fn resolve_accepts_only_indices_inside_the_pool()
    {
        let mut b = VfsdRootBackend::new();
        let a = intermediate_a(&mut b);
        assert_eq!(b.resolve(NodeId::from_raw_truncated(u64::from(a))), Some(a));
        // `/a/b` created two nodes, indices 1 and 2.
        assert_eq!(b.resolve(NodeId::from_raw_truncated(3)), None);
        assert_eq!(b.resolve(NodeId::from_raw_truncated(u64::from(NONE))), None);
        assert_eq!(
            b.resolve(NodeId::from_raw_truncated(u64::from(NONE) + 1)),
            None
        );
    }

    #[test]
    fn path_of_an_index_outside_the_pool_is_none()
    {
        let mut b = VfsdRootBackend::new();
        let _ = intermediate_a(&mut b);
        assert_eq!(b.path_of(UNUSED_IDX), None);
        assert_eq!(b.path_of(NONE), None);
    }

    #[test]
    fn stat_of_an_installed_node_is_a_directory()
    {
        let mut b = VfsdRootBackend::new();
        let a = intermediate_a(&mut b);
        let stat = b
            .stat(NodeId::from_raw_truncated(u64::from(a)))
            .expect("installed node resolves");
        assert_eq!(stat.kind, NodeKind::Dir);
    }

    #[test]
    fn stat_of_an_unresolvable_node_is_not_found()
    {
        let mut b = VfsdRootBackend::new();
        assert_eq!(
            b.stat(NodeId::from_raw_truncated(u64::from(UNUSED_IDX)))
                .err(),
            Some(NsError::NotFound)
        );
    }

    #[test]
    fn local_child_count_outside_the_pool_is_zero()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/esp", mount(CAP)).is_some());
        assert_eq!(b.local_child_count(UNUSED_IDX), 0);
    }

    #[test]
    fn path_of_the_root_is_a_single_slash()
    {
        let b = VfsdRootBackend::new();
        assert_eq!(b.path_of(0).as_deref(), Some(&b"/"[..]));
    }

    #[test]
    fn set_fallthrough_cap_applies_only_inside_the_pool()
    {
        let mut b = VfsdRootBackend::new();
        let a = intermediate_a(&mut b);
        assert!(b.set_fallthrough_cap(a, CAP));
        assert_eq!(b.fallthrough_of(a), CAP);
        assert!(!b.set_fallthrough_cap(UNUSED_IDX, CAP));
        assert_eq!(b.fallthrough_of(UNUSED_IDX), 0);
    }

    #[test]
    fn set_fallthrough_cap_never_overwrites_a_cap()
    {
        let mut b = VfsdRootBackend::new();
        let a = intermediate_a(&mut b);
        assert!(b.set_fallthrough_cap(a, CAP));
        assert!(!b.set_fallthrough_cap(a, CAP + 1));
        assert_eq!(b.fallthrough_of(a), CAP);
    }

    #[test]
    fn set_fallthrough_cap_refuses_a_terminal_and_a_vacant_node()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/esp", mount(CAP)).is_some());
        let esp = b.find(b"/esp").expect("installed");
        assert!(!b.set_fallthrough_cap(esp, CAP + 1));
        b.begin_unmount(esp).unwrap();
        assert!(b.remove_mount(esp).is_some());
        assert!(!b.set_fallthrough_cap(esp, CAP + 1));
        assert_eq!(b.fallthrough_of(esp), 0);
    }

    #[test]
    fn concurrent_installs_below_one_intermediate_list_it_once()
    {
        // Two MOUNTs below a new intermediate: the second install comes
        // before the first has walked for the intermediate's fall-through
        // cap, so the node still has none, and still only the first lists
        // it.
        let mut b = VfsdRootBackend::new();
        let first = b.install(b"/a/b", mount(CAP)).expect("install fits");
        let a = b.find(b"/a").expect("installed");
        assert_eq!(first.as_slice(), &[a]);
        assert!(b.needs_fallthrough(a));
        let second = b.install(b"/a/c", mount(CAP + 1)).expect("install fits");
        assert_eq!(second.as_slice().len(), 0);
    }

    /// Install `path` at `cap` and begin its restart at time 0, returning
    /// its node.
    fn restarting(b: &mut VfsdRootBackend, path: &[u8], cap: u64) -> u32
    {
        assert!(b.install(path, mount(cap)).is_some());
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
        assert!(b.has_local_child(0, b"data"));
        assert_eq!(b.local_child_count(0), 1);
        assert!(b.readdir_entry(NodeId::ROOT, 0).unwrap().is_some());
        // Crossed by no lookup, so no claim finds it.
        assert_eq!(b.mounted(idx), None);
        assert_eq!(b.find_mounted(|m| m.cap == CAP), None);
        // Neither an intermediate needing a fall-through cap.
        assert!(!b.needs_fallthrough(idx));
        assert!(!b.set_fallthrough_cap(idx, CAP + 1));
    }

    #[test]
    fn a_restarting_mount_keeps_its_partition_and_node_from_other_requests()
    {
        let mut b = VfsdRootBackend::new();
        let held = mount(CAP);
        let idx = restarting(&mut b, b"/data", CAP);
        assert!(b.holds_partition(held.disk, held.first_lba));
        assert!(!b.can_install(b"/data"));
        assert!(b.install(b"/data", mount(CAP + 1)).is_none());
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
        assert!(b.install(b"/", mount(CAP)).is_some());
        assert_eq!(b.begin_restart(0, 0), Err(RestartError::Root));
        let a = intermediate_a(&mut b);
        assert_eq!(b.begin_restart(a, 0), Err(RestartError::NotMounted));
        assert_eq!(
            b.begin_restart(UNUSED_IDX, 0),
            Err(RestartError::NotMounted)
        );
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
        assert!(!b.finish_restart(UNUSED_IDX, mount(CAP + 2)));
    }

    #[test]
    fn restarts_past_the_burst_within_a_window_are_refused_until_it_passes()
    {
        let mut b = VfsdRootBackend::new();
        assert!(b.install(b"/data", mount(CAP)).is_some());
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
        assert!(b.install(b"/data", mount(CAP)).is_some());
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
        assert!(b.install(b"/data", mount(CAP)).is_some());
        assert_eq!(b.begin_restart(idx, spent), Ok(mount(CAP)));
    }

    #[test]
    fn an_abandoned_restart_is_a_removal_whose_name_falls_through()
    {
        let mut b = VfsdRootBackend::new();
        let idx = restarting(&mut b, b"/data", CAP);
        assert_eq!(b.abandon_restart(idx), Some(mount(CAP)));
        assert_eq!(
            b.lookup(NodeId::ROOT, b"data").err(),
            Some(NsError::NotFound)
        );
        assert!(!b.has_local_child(0, b"data"));
        assert_eq!(b.local_child_count(0), 0);
        // A removal under way: only remove_mount ends it.
        assert_eq!(b.abandon_restart(idx), None);
        assert!(!b.finish_restart(idx, mount(CAP + 1)));
        assert!(!b.can_install(b"/data"));
        assert_eq!(b.remove_mount(idx), Some(mount(CAP)));
        assert!(b.can_install(b"/data"));
    }

    #[test]
    fn an_abandoned_restart_below_a_kept_mount_leaves_an_intermediate_needing_a_fall_through()
    {
        let mut b = VfsdRootBackend::new();
        let a = restarting(&mut b, b"/a", CAP);
        assert!(b.install(b"/a/b", mount(CAP + 1)).is_some());
        assert!(!b.needs_fallthrough(a));
        assert_eq!(b.abandon_restart(a), Some(mount(CAP)));
        assert!(b.needs_fallthrough(a));
        assert!(b.has_local_child(0, b"a"));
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
                assert!(b.install(path, mount(CAP + 1)).is_none(), "{path:?}");
            }
            assert_eq!(b.local_child_count(sealed), 0);
            if !mounted
            {
                assert_sealed_and_empty(&mut b, sealed, data);
                assert!(b.can_install(b"/data/owners/"));
                assert!(b.install(SEALED, mount(CAP + 2)).is_some());
            }
        }
    }

    /// The path vfsd seals in these tests, as it seals `/data/owners`.
    const SEALED: &[u8] = b"/data/owners";

    /// A tree with the root mounted at `CAP`, `SEALED` sealed before it,
    /// and `/data` given the fall-through cap `CAP + 50` the root install
    /// asked for; returns the sealed node and its parent.
    fn sealed_tree(b: &mut VfsdRootBackend) -> (u32, u32)
    {
        assert!(b.seal(SEALED));
        let installed = b.install(b"/", mount(CAP)).expect("root mount");
        let data = b.find(b"/data").expect("the seal made /data");
        assert_eq!(installed.as_slice(), &[data]);
        assert!(b.set_fallthrough_cap(data, CAP + 50));
        (b.find(SEALED).expect("sealed node"), data)
    }

    /// The one state of a sealed node no mount is crossed on: a visible,
    /// empty synthetic directory, with no fall-through, that a walk under it
    /// stays in (so no name under it reaches the root filesystem) and that no
    /// relay from its parent may name in any FAT spelling.
    fn assert_sealed_and_empty(b: &mut VfsdRootBackend, sealed: u32, parent: u32)
    {
        let node = NodeId::from_raw_truncated(u64::from(sealed));
        let view = b.lookup(NodeId::from_raw_truncated(u64::from(parent)), b"owners");
        assert_eq!(view.map(|v| v.target), Ok(EntryTarget::Local(node)));
        assert!(b.has_local_child(parent, b"owners"));
        assert_eq!(b.fallthrough_of(sealed), 0);
        assert!(!b.needs_fallthrough(sealed));
        assert!(!b.set_fallthrough_cap(sealed, CAP + 60));
        assert!(b.continues_walk(node), "a walk under the seal is forwarded");
        assert_eq!(b.lookup(node, b"x").err(), Some(NsError::NotFound));
        assert_eq!(b.readdir_entry(node, 0), Ok(None));
        for spelling in [
            &b"OWNERS"[..],
            b"Owners",
            b"owners.",
            b"OWNERS. ",
            b"OWNERS~1",
            b"owner~2",
        ]
        {
            assert!(b.relay_refused(parent, spelling), "{spelling:?} relayed");
        }
        // The parent stays visible, with its fall-through for other names.
        assert!(b.has_local_child(0, b"data"));
        assert!(!b.relay_refused(parent, b"machine"));
    }

    // Defect caught: `/data/owners` falling through to the root
    // filesystem's directory of that name when its mount was skipped at boot.
    #[test]
    fn a_sealed_node_never_mounted_is_an_empty_directory_that_never_falls_through()
    {
        let mut b = VfsdRootBackend::new();
        let (sealed, data) = sealed_tree(&mut b);
        assert_sealed_and_empty(&mut b, sealed, data);
    }

    // Defect caught: a torn-down `/data/owners` (an unmount, a spent restart
    // budget, a lost disk) falling through, or reaching another state than a
    // skipped mount leaves.
    #[test]
    fn a_sealed_node_whose_mount_is_torn_down_is_in_the_never_mounted_state()
    {
        let mut b = VfsdRootBackend::new();
        let (sealed, data) = sealed_tree(&mut b);
        let installed = b
            .install(SEALED, mount(CAP + 1))
            .expect("mount on the seal");
        assert_eq!(installed.as_slice(), &[] as &[u32]);
        let node = NodeId::from_raw_truncated(u64::from(sealed));
        let view = b.lookup(NodeId::from_raw_truncated(u64::from(data)), b"owners");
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
        assert!(b.install(SEALED, mount(CAP + 2)).is_some());
        assert_eq!(b.begin_restart(sealed, 1), Ok(mount(CAP + 2)));
        assert_eq!(b.lookup(node, b"x").err(), Some(NsError::NotFound));
        assert_eq!(
            b.lookup(NodeId::from_raw_truncated(u64::from(data)), b"owners")
                .err(),
            Some(NsError::IoError)
        );
        assert_eq!(b.abandon_restart(sealed), Some(mount(CAP + 2)));
        assert_eq!(b.remove_mount(sealed), Some(mount(CAP + 2)));
        assert_sealed_and_empty(&mut b, sealed, data);
    }

    // Defect caught: a relay from the root naming `/data` in another case,
    // which would hand out a root-fs cap on `data/` under which the root
    // filesystem serves `owners/` itself.
    #[test]
    fn no_relay_from_the_root_names_a_node_above_the_seal()
    {
        let mut b = VfsdRootBackend::new();
        let _ = sealed_tree(&mut b);
        for spelling in [&b"DATA"[..], b"Data", b"data.", b"DATA~1"]
        {
            assert!(b.relay_refused(0, spelling), "{spelling:?} relayed");
        }
        for other in [&b"system"[..], b"dat", b"datum", b"~1", b"x~a"]
        {
            assert!(!b.relay_refused(0, other), "{other:?} refused");
        }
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
        assert!(b.install(SEALED, mount(CAP)).is_some());
        assert_eq!(b.begin_unmount(sealed), Ok(mount(CAP)));
        assert!(b.has_local_child(data, b"owners"));
        assert!(b.has_local_child(0, b"data"));
    }

    #[test]
    fn fat_may_name_reads_case_trailing_dots_and_numbered_aliases()
    {
        assert!(fat_may_name(b"owners", b"owners"));
        assert!(fat_may_name(b"OwNeRs", b"owners"));
        assert!(fat_may_name(b"owners.. .", b"owners"));
        assert!(fat_may_name(b"OWNERS~1", b"owners"));
        assert!(fat_may_name(b"OWN~12", b"owners"));
        assert!(!fat_may_name(b"owner", b"owners"));
        assert!(!fat_may_name(b" owners", b"owners"));
        assert!(!fat_may_name(b"...", b"owners"));
        assert!(!fat_may_name(b"", b"owners"));
        assert!(!fat_may_name(b"~1", b"owners"));
        assert!(!fat_may_name(b"own~", b"owners"));
        assert!(!fat_may_name(b"ox~1", b"owners"));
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
            assert!(b.install(path, mount(CAP + 1)).is_none(), "{path:?}");
        }
        assert!(!b.has_local_child(data, b"machine"));
        assert!(!b.relay_refused(data, b"machine"));
        assert_eq!(b.local_child_count(data), 1);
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
        assert!(b.install(SEALED, mount(CAP + 2)).is_some());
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
        assert!(b.install(b"/", mount(CAP)).is_some());
        assert!(b.install(b"/a/b", mount(CAP + 1)).is_some());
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
        assert!(!b.has_local_child(0, b"x"));
    }
    // Defect caught: a session root that reaches owners' storage by a path,
    // one minted locally inside a filesystem, or one anchored on a synthetic
    // node vfsd serves itself.
    #[test]
    fn a_session_root_is_local_on_synthetic_nodes_anchored_in_filesystems_and_sealed_at_owners()
    {
        let mut b = VfsdRootBackend::new();
        let (sealed, data) = sealed_tree(&mut b);
        assert!(b.install(b"/esp", mount(CAP + 1)).is_some());
        assert!(b.install(b"/srv/store", mount(CAP + 2)).is_some());
        let srv = b.find(b"/srv").expect("/srv");
        assert_eq!(b.session_root(b"/"), SessionRoot::Local(0));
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
        assert!(b.install(SEALED, mount(CAP + 3)).is_some());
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
    fn a_session_tree_never_crosses_or_lists_a_sealed_node()
    {
        let mut b = VfsdRootBackend::new();
        let (sealed, data) = sealed_tree(&mut b);
        assert!(b.install(SEALED, mount(CAP + 1)).is_some());
        assert!(b.install(b"/esp", mount(CAP + 2)).is_some());
        let data_node = NodeId::from_raw_truncated(u64::from(data));
        let sealed_node = NodeId::from_raw_truncated(u64::from(sealed));
        let endpoint_to = |instance| Some(instance + 1000);
        let mut session = SessionTree::new(&mut b, &endpoint_to);
        assert_eq!(
            session.lookup(data_node, b"owners").map(|v| v.target),
            Ok(EntryTarget::Local(sealed_node))
        );
        assert_eq!(session.readdir_entry(sealed_node, 0), Ok(None));
        assert_eq!(
            session.lookup(sealed_node, b"x").err(),
            Some(NsError::NotFound)
        );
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
            b.lookup(data_node, b"owners").map(|v| v.target),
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
        assert!(b.install(b"/esp", mount(CAP + 2)).is_some());
        assert!(b.install(b"/srv/store", mount(CAP + 3)).is_some());
        let esp = b.find(b"/esp").expect("/esp");
        let srv = NodeId::from_raw_truncated(u64::from(b.find(b"/srv").expect("/srv")));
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
        let (sealed, data) = sealed_tree(&mut b);
        assert!(b.install(b"/srv/store", mount(CAP + 3)).is_some());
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
        assert_eq!(b.walk_start(b"/srv/other"), None, "no fall-through on /srv");
        assert_eq!(b.walk_start(b"/data/owners/x"), None, "sealed, unmounted");
        assert!(b.install(SEALED, mount(CAP + 4)).is_some());
        assert_eq!(
            b.walk_start(b"/data/owners/x"),
            Some((WalkStart::Mount(sealed), 2))
        );
        assert_eq!(
            b.walk_start(b"/data/machine/id"),
            Some((WalkStart::Fallthrough(data), 1))
        );
        assert_eq!(
            b.walk_start(b"/data/OWNERS"),
            None,
            "a name the relay refuses"
        );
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
}
