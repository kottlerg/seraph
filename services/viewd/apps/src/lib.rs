// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/apps/src/lib.rs

//! The app trees of the view service, as pure host-tested logic
//! (services/viewd/docs/apps.md).
//!
//! An app tree is `/apps/<identifier>` of a session's view: the app's files,
//! served read-only from its store directory by seal hash, each block checked
//! against the seal's line before it is handed over. The parts:
//!
//! - [`Index`]: the tree an app's seal names, its directories and files,
//!   built from the seal's lines once procmgr has verified the seal.
//! - [`AppNode`]: the node id of a node of one app's tree.
//! - [`FileCheck`]: the check of a file's blocks against its line, each by
//!   its path in the file's hash tree, whose nodes it reads from the tree
//!   file beside the file and checks before it keeps them ([`NodeCache`]);
//!   the only way to the [`Checked`] form a block of such a file is handed
//!   over in. A file of the seal itself is checked whole ([`SealFile::check`]).
//! - [`FileCache`]: the store's files the reads go through, held open
//!   between requests, the last [`FILES_HELD`] used by any client.
//! - [`action`]: what the app-tree endpoint does with each request the
//!   fs-driver request gate admits: every operation that would change a tree
//!   is refused.
//! - [`wait_admitted`]: a request of the view service's sent to procmgr again
//!   while procmgr refuses it `BUSY`, for [`PROCMGR_BUSY_WAIT_MS`] at most.
//!
//! Nothing here makes a syscall.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod admit;
mod cache;
mod check;
mod index;
mod node;
#[cfg(any(test, kani, fuzzing))]
pub mod property;
mod serve;

pub use admit::{
    First, PROCMGR_BUSY_WAIT_MS, Precedence, REQUEST_DEADLINE_MS, Unadmitted, wait_admitted,
};
pub use cache::{FILES_HELD, Failed, FileCache};
pub use check::{
    Checked, Fault, FileCheck, HeapCache, NodeCache, Sha512Tree, TreeHash, Walk, hash_at,
};
pub use index::{FileLine, Index, IndexError, Kind, LINES_MAX, Miss, NODES_MAX, SealFile};
pub use node::{APPS_LIMIT, AppNode, NODE_BITS};
pub use serve::{Action, Held, action, mutates};

/// A SHA-512 digest.
pub type Digest = objsig::app::Digest;

#[cfg(test)]
mod tests
{
    use super::*;

    /// The checked-in inputs under fuzz/viewd-apps/ of each of `kinds`.
    fn fuzz_inputs(kinds: &[&str]) -> Vec<Vec<u8>>
    {
        let mut inputs = Vec::new();
        for kind in kinds
        {
            let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("fuzz/viewd-apps")
                .join(kind);
            let Ok(entries) = std::fs::read_dir(&dir)
            else
            {
                continue;
            };
            for entry in entries
            {
                inputs.push(std::fs::read(entry.unwrap().path()).unwrap());
            }
        }
        inputs
    }

    // Defect caught: a change that breaks the contract on an input the fuzz
    // target once found or started from; `cargo xtask test` replays every
    // checked-in input of fuzz/viewd-apps/ on each change.
    #[test]
    fn every_checked_in_fuzz_input_holds_the_contract()
    {
        let inputs = fuzz_inputs(&["seeds", "regressions"]);
        assert!(
            !inputs.is_empty(),
            "no checked-in input under fuzz/viewd-apps"
        );
        for bytes in &inputs
        {
            property::viewd_apps_holds(bytes);
        }
    }

    // Defect caught: seeds that no longer reach a request the gate admits
    // and the endpoint refuses as a change, so the search starts from no
    // read-only refusal.
    #[test]
    fn a_seed_is_a_change_the_gate_admits()
    {
        let admitted_change = fuzz_inputs(&["seeds"]).iter().any(|bytes| {
            let words: Vec<u64> = bytes
                .chunks(8)
                .map(|chunk| {
                    let mut le = [0u8; 8];
                    le[..chunk.len()].copy_from_slice(chunk);
                    u64::from_le_bytes(le)
                })
                .collect();
            let word = |at: usize| words.get(at).copied().unwrap_or(0);
            let data = words.get(2..).unwrap_or_default();
            let mut msg = ipc::IpcMessage::builder(word(0)).words(0, data).build();
            msg.badge = word(1);
            ipc::gate::gate(&namespace_protocol::driver::TABLE, &msg)
                .is_ok_and(|admitted| mutates(admitted.op()))
        });
        assert!(admitted_change);
    }
}
