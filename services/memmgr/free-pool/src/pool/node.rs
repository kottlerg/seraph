// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/memmgr/free-pool/src/pool/node.rs

//! The NUMA node classes of the free pool's runs, and a receive thread's order
//! of them (`services/memmgr/docs/memory-pool.md` § Free-Pool Data Structure
//! and § Per-CPU caches).
//!
//! Every pooled run belongs to one class: the node the kernel places its
//! memory on (`CAP_INFO_MEMORY_NODE`), or [`NODE_NONE`] for a region no one
//! node holds. Each class has a size tree of its own, so a search within one
//! node is one descent. A receive thread refills its cache from the
//! classes in the order of its [`NodeOrder`]: its own CPU's node, then the
//! others by their distance from it, then [`NODE_NONE`].

use syscall_abi::MEMORY_NODE_NONE;

/// The NUMA nodes memmgr tells apart: as many as the kernel reports at most
/// (`SystemInfoType::NodeCount`, bounded by the boot protocol's
/// `MAX_NUMA_NODES`, 256). A node the kernel numbers at or past it is
/// classed as [`NODE_NONE`].
pub const MAX_NODES: usize = 256;

/// The class of a run whose region no one node holds (`MEMORY_NODE_NONE`: a
/// region across a node boundary, or outside every range the firmware gives
/// a node), ordered after every node's class.
pub const NODE_NONE: u16 = 256;

// Every node's class lies below the none class, which fits the class bits.
const _: () = assert!(NODE_NONE as usize == MAX_NODES);

/// The class of a run whose region the kernel places on `node`
/// (`CAP_INFO_MEMORY_NODE`): the node itself, or [`NODE_NONE`] for
/// `MEMORY_NODE_NONE` and any node at or past [`MAX_NODES`].
#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    reason = "the node is below `MAX_NODES`, so it fits a `u16`; `try_from` is not const"
)]
pub const fn node_class(node: u64) -> u16
{
    if node < MAX_NODES as u64 && node != MEMORY_NODE_NONE
    {
        node as u16
    }
    else
    {
        NODE_NONE
    }
}

/// The order in which a receive thread takes the classes of free runs for its
/// cache: its own CPU's node, then every other node by its distance from that
/// one (the ACPI SLIT's, `SystemInfoType::NodeDistance`), the lower index
/// first among equals, then [`NODE_NONE`]. Made once when the thread starts
/// to serve, so a refill reads no distance and makes no kernel call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeOrder
{
    /// The nodes, nearest first; the first `len` are valid.
    nodes: [u8; MAX_NODES],
    /// Nodes in the order, `1..=MAX_NODES`.
    len: u16,
}

impl NodeOrder
{
    /// The order of a machine of one node: node 0, then [`NODE_NONE`].
    pub const ONE_NODE: Self = Self {
        nodes: [0; MAX_NODES],
        len: 1,
    };

    /// The order from node `home` of a machine of `count` nodes, the distance
    /// from one node to another read through `distance(from, to)`. `count` is
    /// taken as at least 1 and at most [`MAX_NODES`]; a `home` at or past it
    /// as node 0.
    #[must_use]
    pub fn by_distance(home: u32, count: u32, distance: impl Fn(u32, u32) -> u32) -> Self
    {
        let len = count.clamp(1, u32::try_from(MAX_NODES).unwrap_or(u32::MAX));
        let home = if home < len { home } else { 0 };
        let mut order = Self {
            nodes: [0; MAX_NODES],
            // At most `MAX_NODES`, so it fits a `u16`.
            len: u16::try_from(len).unwrap_or(NODE_NONE),
        };
        // Each node with its sort key: the home node first, then by distance
        // and index. The distance is clamped to a byte, the SLIT's width.
        let mut keyed = [(0u16, 0u8); MAX_NODES];
        for (node, slot) in (0..len).zip(keyed.iter_mut())
        {
            let rank = if node == home
            {
                0
            }
            else
            {
                u16::try_from(distance(home, node).min(u32::from(u8::MAX)))
                    .unwrap_or(u16::from(u8::MAX))
                    .saturating_add(1)
            };
            // Below `MAX_NODES`, so it fits a `u8`.
            *slot = (rank, u8::try_from(node).unwrap_or(u8::MAX));
        }
        let keyed = keyed.get_mut(..usize::from(order.len)).unwrap_or(&mut []);
        keyed.sort_unstable();
        for (slot, &(_, node)) in order.nodes.iter_mut().zip(keyed.iter())
        {
            *slot = node;
        }
        order
    }

    /// The first class of the order: the thread's own CPU's node's.
    #[must_use]
    pub fn home(&self) -> u16
    {
        self.nodes.first().map_or(NODE_NONE, |&n| u16::from(n))
    }

    /// The classes in order: the nodes, nearest first, then [`NODE_NONE`].
    pub fn classes(&self) -> impl Iterator<Item = u16> + '_
    {
        self.nodes
            .get(..usize::from(self.len))
            .unwrap_or(&[])
            .iter()
            .map(|&n| u16::from(n))
            .chain(core::iter::once(NODE_NONE))
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn classes(order: &NodeOrder) -> Vec<u16>
    {
        order.classes().collect()
    }

    // Defect caught: a refill that falls back to the lowest node index rather
    // than the nearest, or that tries no node before its own.
    #[test]
    fn the_home_node_leads_then_the_nearest_then_the_none_class()
    {
        // Four nodes on a ring of distances: 1 and 3 are 20 from 2, 0 is 30.
        let ring = |from: u32, to: u32| match from.abs_diff(to)
        {
            0 => 10,
            1 | 3 => 20,
            _ => 30,
        };
        assert_eq!(
            classes(&NodeOrder::by_distance(2, 4, ring)),
            [2, 1, 3, 0, NODE_NONE]
        );
        assert_eq!(
            classes(&NodeOrder::by_distance(0, 4, ring)),
            [0, 1, 3, 2, NODE_NONE]
        );
        // The home node leads even when a distance to another reads lower.
        let odd = |_: u32, to: u32| if to == 1 { 5 } else { 10 };
        assert_eq!(
            classes(&NodeOrder::by_distance(0, 2, odd)),
            [0, 1, NODE_NONE]
        );
    }

    #[test]
    fn one_node_and_counts_out_of_range_are_clamped()
    {
        assert_eq!(classes(&NodeOrder::ONE_NODE), [0, NODE_NONE]);
        assert_eq!(NodeOrder::by_distance(0, 1, |_, _| 10), NodeOrder::ONE_NODE);
        assert_eq!(NodeOrder::by_distance(0, 0, |_, _| 10), NodeOrder::ONE_NODE);
        // A home past the count is node 0.
        assert_eq!(
            classes(&NodeOrder::by_distance(5, 2, |_, _| 20)),
            [0, 1, NODE_NONE]
        );
        let all = NodeOrder::by_distance(7, u32::MAX, |_, _| 1000);
        let got = classes(&all);
        assert_eq!(got.len(), MAX_NODES + 1);
        assert_eq!(got[0], 7);
        assert_eq!(got[1..8], [0, 1, 2, 3, 4, 5, 6]);
    }

    #[test]
    fn a_node_the_kernel_places_nowhere_or_past_the_bound_is_the_none_class()
    {
        assert_eq!(node_class(0), 0);
        assert_eq!(node_class(255), 255);
        assert_eq!(node_class(256), NODE_NONE);
        assert_eq!(node_class(MEMORY_NODE_NONE), NODE_NONE);
    }
}
