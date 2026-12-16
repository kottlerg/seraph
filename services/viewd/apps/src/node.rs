// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/apps/src/node.rs

//! The node id of a node of an app tree ([`AppNode`]): the app's index in
//! the session's view and the node's number in the app's index, in the 40
//! bits of a node badge (`namespace_protocol::NODE_ID_BITS`).
//!
//! The low [`NODE_BITS`] bits are the node, the bits above them the app's
//! index plus one, so no node of an app tree is `NodeId::ROOT`.

/// The bits of a node id that hold the node's number in its app's index.
pub const NODE_BITS: u32 = 24;

/// The most apps an id names: the index plus one in the 16 bits above
/// [`NODE_BITS`].
pub const APPS_LIMIT: usize = (1 << (namespace_protocol::NODE_ID_BITS - NODE_BITS)) - 1;

/// One past the highest node number an id holds.
const NODE_LIMIT: u32 = 1 << NODE_BITS;

/// The bits of a node id below the app's.
const NODE_MASK: u64 = (1 << NODE_BITS) - 1;

/// A node of an app tree: the app's index in the session's view and the
/// node's number in its index (`crate::Index`), 0 the app's directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppNode
{
    pub app: usize,
    pub node: u32,
}

impl AppNode
{
    /// The node id; `None` when the app or the node is past what an id
    /// holds.
    #[must_use]
    pub const fn pack(self) -> Option<u64>
    {
        if self.app >= APPS_LIMIT || self.node >= NODE_LIMIT
        {
            return None;
        }
        let app = (self.app as u64).wrapping_add(1);
        Some((app << NODE_BITS) | self.node as u64)
    }

    /// The node `raw` names; `None` for an id no [`Self::pack`] gives.
    #[must_use]
    pub const fn unpack(raw: u64) -> Option<Self>
    {
        let app = raw >> NODE_BITS;
        if app == 0 || app > APPS_LIMIT as u64
        {
            return None;
        }
        Some(Self {
            app: app.wrapping_sub(1) as usize,
            node: (raw & NODE_MASK) as u32,
        })
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: an id that loses the app or the node on its way to the
    // badge, so a walk reaches another app's node.
    #[test]
    fn a_node_id_names_its_app_and_node()
    {
        for node in [
            AppNode { app: 0, node: 0 },
            AppNode {
                app: 255,
                node: NODE_LIMIT - 1,
            },
            AppNode {
                app: APPS_LIMIT - 1,
                node: 7,
            },
        ]
        {
            let raw = node.pack().unwrap();
            assert!(raw != 0 && raw >> namespace_protocol::NODE_ID_BITS == 0);
            assert_eq!(AppNode::unpack(raw), Some(node));
        }
    }

    // Defect caught: an id past the bounds packed into another node's id, or
    // a raw id that names no app read as one.
    #[test]
    fn an_id_past_the_bounds_names_no_node()
    {
        assert_eq!(
            AppNode {
                app: APPS_LIMIT,
                node: 0
            }
            .pack(),
            None
        );
        assert_eq!(
            AppNode {
                app: 0,
                node: NODE_LIMIT
            }
            .pack(),
            None
        );
        assert_eq!(AppNode::unpack(0), None);
        assert_eq!(AppNode::unpack(u64::from(NODE_LIMIT) - 1), None);
        assert_eq!(AppNode::unpack(1 << namespace_protocol::NODE_ID_BITS), None);
    }
}

#[cfg(kani)]
mod proofs
{
    use super::*;

    /// Every id an app node packs to reads back as that node, and every id
    /// that reads as a node is the one that node packs to.
    #[kani::proof]
    fn a_node_id_reads_back_as_its_node()
    {
        let app: usize = kani::any();
        let node: u32 = kani::any();
        let raw: u64 = kani::any();
        if let Some(packed) = (AppNode { app, node }).pack()
        {
            assert!(packed != 0 && packed >> namespace_protocol::NODE_ID_BITS == 0);
            assert!(AppNode::unpack(packed) == Some(AppNode { app, node }));
        }
        if let Some(read) = AppNode::unpack(raw)
        {
            assert!(read.pack() == Some(raw));
        }
    }
}
