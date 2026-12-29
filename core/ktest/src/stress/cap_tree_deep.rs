// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/cap_tree_deep.rs

//! Stress test: deep capability derivation chains.
//!
//! Derives a chain 8 levels deep from a root notification, verifies each level
//! can operate, then revokes at the root and verifies cascading invalidation.

use syscall::{cap_create_notification, cap_delete, cap_derive, cap_revoke_all, notification_send};

use crate::{TestContext, TestResult};

const CHAIN_DEPTH: usize = 8;
const PASSES: usize = 500;
const RIGHTS_NOTIFY: u64 = syscall_abi::RIGHTS_NTF_NOTIFY;

pub fn run(ctx: &TestContext) -> TestResult
{
    for _pass in 0..PASSES
    {
        let root = cap_create_notification(ctx.memory_base)
            .map_err(|_| "cap_tree_deep: create_notification failed")?;

        // Build chain: root → level[0] → level[1] → ... → level[7]
        let mut chain = [0u64; CHAIN_DEPTH];
        let mut parent = root;
        for slot in &mut chain
        {
            let derived = cap_derive(parent, RIGHTS_NOTIFY)
                .map_err(|_| "cap_tree_deep: cap_derive failed")?;
            *slot = derived;
            parent = derived;
        }

        // Verify every level can send.
        for (i, &cap) in chain.iter().enumerate()
        {
            if notification_send(cap, 0x1).is_err()
            {
                crate::log_u64("cap_tree_deep: send failed at level ", i as u64);
                return Err("cap_tree_deep: derived cap not functional");
            }
        }
        // Drain accumulated bits.
        syscall::notification_wait(root).ok();

        // Revoke at root — all descendants must become invalid.
        cap_revoke_all(root).map_err(|_| "cap_tree_deep: cap_revoke failed")?;

        for (i, &cap) in chain.iter().enumerate()
        {
            if notification_send(cap, 0x1).is_ok()
            {
                crate::log_u64("cap_tree_deep: cap still valid at level ", i as u64);
                return Err("cap_tree_deep: cascading revocation incomplete");
            }
        }

        // Root must still be valid.
        notification_send(root, 0x1).map_err(|_| "cap_tree_deep: root invalid after revoke")?;
        syscall::notification_wait(root).ok();

        cap_delete(root).map_err(|_| "cap_tree_deep: cap_delete root failed")?;
    }
    Ok(())
}
