// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/session_scratch.rs

//! A session's in-memory trees, a step of the `sessiond_operator` phase
//! (services/viewd/docs/tmpfs.md): `/temp`, `/runtime` and the leader's
//! `/scratch`, which every session's view holds, and the owner storage of a
//! profile with `persist = none`, which its view keeps in memory.
//!
//! The leader fixture, as the session's leader, acts on them through
//! `std::fs` on its own namespace root, its session's view
//! (services/fixtures/leader/README.md § Behaviour); svctest holds the view's
//! root through `HOLD_ROOTS` and walks it to each tree's root.

use std::time::Instant;

use super::sessiond::{POLL, ROOT_DEATH_WAIT, Session, answers, hold_roots, serves_a_directory};

/// The services layer's profile whose sessions keep their owner's storage in
/// memory (`rootfs/system/config/sessiond/tests/scratch.profile`).
const IN_MEMORY_PROFILE: &[u8] = b"scratch";

/// The trees of the session's view held in memory, in the order its root
/// lists them.
const TREES: [&[u8]; 3] = [b"temp", b"runtime", b"scratch"];

/// The step: [`trees_apart`], then [`owner_in_memory`].
pub(super) fn scratch_trees(operator: u64, phase: &str)
{
    trees_apart(operator, phase);
    owner_in_memory(operator, phase);
}

/// Run `line` on the leader of `session` and read the line it prints.
fn run(session: &mut Session, line: &str, printed: &str, phase: &str)
{
    session.send(line, phase);
    session.expect(printed, phase);
}

/// A session of the operator profile, whose owner storage is on disk:
///
/// - its leader writes a file in `/temp` and reads it back, writes one in
///   `/scratch` and one in `/runtime`, and each tree lists its own file
///   alone, so no tree is another's directory; the `/temp` file removed
///   reads as missing;
/// - the root of each tree, walked to from the view's root, serves a
///   directory while the session runs, and none answers once the session
///   has ended: sessiond revoked the original of the view service's tmpfs
///   endpoint, on which every capability of the trees is minted.
fn trees_apart(operator: u64, phase: &str)
{
    let mut session = Session::open(operator, phase);
    let [root, owner_root, view, resolver] = hold_roots(operator, session.key, phase);
    for cap in [root, owner_root, resolver]
    {
        let _ = syscall::cap_delete(cap);
    }
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let rights = u64::from(namespace_protocol::NamespaceRights::ALL.raw());
    let roots = TREES.map(|tree| {
        let (cap, kind, _) = crate::ipc_util::ns::ns_lookup(view, tree, rights, ipc_buf)
            .unwrap_or_else(|e| {
                panic!(
                    "{phase}: NS_LOOKUP of {} on the view replied {e:#x}",
                    String::from_utf8_lossy(tree)
                )
            });
        assert_eq!(
            kind,
            1,
            "{phase}: {} on the view is no directory",
            String::from_utf8_lossy(tree)
        );
        cap
    });
    let _ = syscall::cap_delete(view);
    run(
        &mut session,
        "write /temp/notes temp-bytes",
        "wrote /temp/notes\n",
        phase,
    );
    run(
        &mut session,
        "read /temp/notes",
        "read /temp/notes temp-bytes\n",
        phase,
    );
    run(
        &mut session,
        "write /scratch/work scratch-bytes",
        "wrote /scratch/work\n",
        phase,
    );
    run(
        &mut session,
        "write /runtime/meet runtime-bytes",
        "wrote /runtime/meet\n",
        phase,
    );
    run(&mut session, "ls /temp", "ls /temp: notes\n", phase);
    run(&mut session, "ls /scratch", "ls /scratch: work\n", phase);
    run(&mut session, "ls /runtime", "ls /runtime: meet\n", phase);
    run(
        &mut session,
        "read /scratch/work",
        "read /scratch/work scratch-bytes\n",
        phase,
    );
    run(
        &mut session,
        "rm /temp/notes",
        "removed /temp/notes\n",
        phase,
    );
    run(
        &mut session,
        "read /temp/notes",
        "read /temp/notes missing\n",
        phase,
    );
    for (tree, &cap) in TREES.iter().zip(&roots)
    {
        assert!(
            serves_a_directory(cap),
            "{phase}: the root of {} does not serve a directory while its session runs",
            String::from_utf8_lossy(tree)
        );
    }
    session.close(phase);
    let start = Instant::now();
    while roots.iter().any(|&cap| answers(cap))
    {
        assert!(
            start.elapsed() < ROOT_DEATH_WAIT,
            "{phase}: a root of the ended session's in-memory trees still answers"
        );
        std::thread::sleep(POLL);
    }
    for cap in roots
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// Two sessions of the `scratch` profile, `persist = none`, one after the
/// other: the first's leader writes `/files/kept` and reads it back, and
/// the second's finds it missing, since each session's owner storage is its
/// view's own, in memory, and ends with it.
fn owner_in_memory(operator: u64, phase: &str)
{
    let mut first = Session::open_profile(operator, IN_MEMORY_PROFILE, phase);
    run(
        &mut first,
        "write /files/kept kept-bytes",
        "wrote /files/kept\n",
        phase,
    );
    run(
        &mut first,
        "read /files/kept",
        "read /files/kept kept-bytes\n",
        phase,
    );
    first.close(phase);
    let mut second = Session::open_profile(operator, IN_MEMORY_PROFILE, phase);
    run(
        &mut second,
        "read /files/kept",
        "read /files/kept missing\n",
        phase,
    );
    second.close(phase);
}
