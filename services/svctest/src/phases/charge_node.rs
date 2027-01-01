// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/charge_node.rs

//! Grants charged to a donated node: a server charging its per-client state to
//! a node its client hands it (services/memmgr/docs/ipc-interface.md § Node
//! Handles, § Label 1 `REQUEST_CHARGE_NODE`, § Label 33, § Label 34).
//!
//! The phase stands in for both sides first. Under a sub-node of its own it
//! makes two sub-nodes, takes a charge-only handle to one, and checks that a
//! grant charged through it lands on that node and nowhere else, that the
//! node's max refuses with `LIMIT` while the sibling still takes its grant,
//! that the charge returns on release, that the handle serves only the
//! charge-only labels and is no charge node to procmgr, and that a node
//! released while a grant is charged to it keeps the charge, inside its
//! owner's subtree, until the holder releases it, the holder being signalled.
//! It then checks the two deaths with a child each: a `charge-holder`
//! ([`charge_holder_main`]) that takes a grant charged to the phase's node,
//! lends the phase a copy of it, from which the phase derives many more, and
//! exits holding it, whose death ends every copy and returns the charge, and
//! leaves the only CPU of a one-CPU machine to the threads below procmgr
//! meanwhile; and a child created with
//! `CREATE_NODE_HANDLE`, never started, whose own node the phase charges
//! a grant to, whose destroy signals the phase and leaves the charge on the
//! node until the phase releases it.

use std::os::seraph::startup_info;
use std::os::seraph::thread::BuilderExt;
use std::time::{Duration, Instant};

use ipc::{IpcMessage, memmgr_errors, memmgr_labels, procmgr_errors, procmgr_labels};

use crate::bootstrap::Caps;
use crate::phases::budget;
use crate::phases::destroy_share::MEASURE_LEVEL;
use crate::phases::memmgr::refuses_by_table;
use crate::phases::node_handle::{
    call, expect, handle_copy, handle_of, node_usage, notification, release_refused,
};
use crate::phases::progress::Progress;
use crate::phases::unmount::{
    LARGE_TREE, assert_copies_end, assert_end_shared_the_cpu, derive_many, fund_copies,
    left_at_first_end,
};
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: "memmgr_charge_node",
        run: charge_node_phase,
    }]
}

/// Child-mode dispatch for the argv token this module owns. A match
/// diverges; on a miss control returns to the caller.
pub fn reentry_main(role: &str)
{
    if role == HOLDER_ROLE
    {
        charge_holder_main();
    }
}

/// argv[1] of the child that holds a grant charged to the phase's node.
const HOLDER_ROLE: &str = "charge-holder";
/// argv[1] of the child whose own node the phase charges, which is never
/// started.
const OWNER_ROLE: &str = "charge-owner";
/// The max of each donated sub-node, in pages.
const DONATED_MAX: u64 = 16;
/// Pages of the grant the phase charges first.
const FIRST_PAGES: u32 = 4;
/// Pages of each other charged grant.
const GRANT_PAGES: u32 = 2;
/// Copies between two that the phase reads of the [`LARGE_TREE`] it derives from
/// the one the holder lends it. A `PROCESS_DIED` call makes one revoke that the
/// kernel cuts short, after at most 256 capabilities
/// (core/kernel/docs/syscalls.md § `SYS_CAP_REVOKE`), so the teardown takes four
/// calls for each copy read.
const LENT_STEP: usize = 1024;
/// The pause between two looks of the reading thread above the fair class: each
/// timer tick, so that the child and procmgr's calls below it have the CPU.
const LOOK_PAUSE: Duration = Duration::from_millis(1);
/// How long the copies' end must have taken for the fair thread's count to be
/// judged: ten of the turns after which procmgr's teardown thread yields
/// (`process_table::teardowns::TEARDOWN_TURN_NS`, 20 ms). A shorter end may fit
/// into one turn, and the fair class then waits for all of it, as it may.
const TEN_TURNS: Duration = Duration::from_millis(200);
/// The bits the phase registers for the donation-end event.
const DONATION_END_BIT: u64 = 1 << 6;
/// How long the phase waits for an event or for the holder's call. A test
/// wait bound.
const EVENT_WAIT: Duration = Duration::from_secs(60);
/// The badge of the holder's creator endpoint.
const HOLDER_BADGE: u64 = 0xC4A5;
/// `max` word of a node with no max.
const NO_MAX: u64 = u64::MAX;

/// Exit code: the holder has no creator endpoint.
const HOLDER_NO_ENDPOINT: i32 = 2;
/// Exit code: the phase's reply carried no handle.
const HOLDER_NO_HANDLE: i32 = 3;
/// Exit code: the grant charged through the handle was refused.
const HOLDER_REFUSED: i32 = 4;
/// Exit code: the holder's copy for the phase, or its second call to it, failed.
const HOLDER_REPORT_FAILED: i32 = 5;

/// Grants charged to donated nodes end to end.
fn charge_node_phase(caps: &Caps)
{
    let (sig, notify) = notification();
    register_donation_end(notify);
    let top = sub_node(startup_info().memmgr_endpoint, NO_MAX, "CREATE_SUB_NODE");
    charged_on_one_node(top, sig);
    released_keeps_the_charge(top, sig);
    holder_death(top, caps.logd_query);
    owner_death(top, sig, caps.logd_query);
    release_refused(top, "the phase's sub-node");
    let _ = syscall::cap_delete(sig);
}

/// Register `notify` as svctest's donation-end Notification with
/// [`DONATION_END_BIT`], after checking that zero bits are refused.
fn register_donation_end(notify: u64)
{
    let memmgr = startup_info().memmgr_endpoint;
    let spare = syscall::cap_derive(notify, syscall::RIGHTS_NTF_NOTIFY).expect("cap_derive");
    let reply = call(
        memmgr,
        &IpcMessage::builder(memmgr_labels::REGISTER_DONATION_END)
            .word(0, 0)
            .cap(spare)
            .build(),
        "REGISTER_DONATION_END with zero bits",
    );
    // The same refusal answers a request whose cap transfer was refused: the
    // copy is gone whatever the outcome (docs/ipc-design.md § Message Format).
    let _ = syscall::cap_delete(spare);
    assert_eq!(
        reply.label,
        memmgr_errors::INVALID_ARGUMENT,
        "REGISTER_DONATION_END with zero bits"
    );
    let reply = call(
        memmgr,
        &IpcMessage::builder(memmgr_labels::REGISTER_DONATION_END)
            .word(0, DONATION_END_BIT)
            .cap(notify)
            .build(),
        "REGISTER_DONATION_END",
    );
    assert_eq!(
        reply.label,
        memmgr_errors::SUCCESS,
        "REGISTER_DONATION_END: memmgr replied {}",
        reply.label
    );
}

/// A sub-node with the max `max` under the node `target` names: svctest's
/// own over its memmgr endpoint (`CREATE_SUB_NODE`), or a node handle's
/// (`NODE_CREATE`). Its handle.
fn sub_node(target: u64, max: u64, what: &str) -> u64
{
    let label = if target == startup_info().memmgr_endpoint
    {
        memmgr_labels::CREATE_SUB_NODE
    }
    else
    {
        memmgr_labels::NODE_CREATE
    };
    let reply = expect(target, label, &[max, 0], memmgr_errors::SUCCESS, what);
    assert_eq!(reply.word(0), max, "{what}: the sub-node took another max");
    handle_of(&reply, what)
}

/// A charge-only handle to the node of the handle `handle`.
fn charge_handle(handle: u64, what: &str) -> u64
{
    let reply = expect(
        handle,
        memmgr_labels::NODE_CHARGE_HANDLE,
        &[],
        memmgr_errors::SUCCESS,
        what,
    );
    handle_of(&reply, what)
}

/// Ask memmgr over the caller's own endpoint for a contiguous grant of
/// `pages` pages charged to the node of `handle` (`REQUEST_CHARGE_NODE`), a
/// copy of which the request moves: `Ok((grant cap, region id))`, or `Err`
/// with memmgr's label.
fn request_charged(handle: u64, pages: u32) -> Result<(u64, u64), u64>
{
    let flags = memmgr_labels::REQUIRE_CONTIGUOUS | memmgr_labels::REQUEST_CHARGE_NODE;
    let copy = syscall::cap_copy(handle, startup_info().self_cspace, syscall::RIGHTS_EP_SEND)
        .map_err(|_| memmgr_errors::QUOTA)?;
    let msg = IpcMessage::builder(memmgr_labels::REQUEST_MEMORY_CAPS)
        .word(0, u64::from(pages) | (u64::from(flags) << 32))
        .cap(copy)
        .build();
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let reply = unsafe {
        ipc::ipc_call(
            startup_info().memmgr_endpoint,
            &msg,
            std::os::seraph::current_ipc_buf(),
        )
    };
    // A copy a failed call or a refused transfer left here is freed; a moved
    // one's handle is stale (docs/ipc-design.md § Message Format).
    let _ = syscall::cap_delete(copy);
    let reply = reply.map_err(|_| memmgr_errors::QUOTA)?;
    if reply.label != memmgr_errors::SUCCESS
    {
        return Err(reply.label);
    }
    match reply.caps()
    {
        // One cap: data[1] is its page count, data[2] its region id.
        &[grant] => Ok((grant, reply.word(2))),
        _ => Err(memmgr_errors::QUOTA),
    }
}

/// Wait up to [`EVENT_WAIT`] for [`DONATION_END_BIT`] on `sig`.
fn await_donation_end(sig: u64, what: &str)
{
    let ms = u64::try_from(EVENT_WAIT.as_millis()).unwrap_or(u64::MAX - 1);
    let bits = syscall::notification_wait_timeout(sig, ms)
        .unwrap_or_else(|e| panic!("{what}: no donation-end event in {EVENT_WAIT:?} ({e})"));
    assert_eq!(
        bits & DONATION_END_BIT,
        DONATION_END_BIT,
        "{what}: donation-end event bits {bits:#x}"
    );
}

/// Wait until the subtree of the node of `handle` reads `pages`, each read
/// after a recheck of memmgr's deferred list, on which a dead process's runs
/// the kernel still held wait: procmgr's teardown of the process, which takes
/// as long as the host makes it. A charge that moves is a step of it, as a new
/// entry of logd's history is, read through `query` ([`Progress`]); once none
/// comes, panic with `left`.
fn await_charge(query: u64, handle: u64, pages: u64, what: &str, left: &str)
{
    let mut progress = Progress::new(query);
    let mut seen = None;
    loop
    {
        crate::phases::memmgr::recheck_deferred();
        let charged = node_usage(handle, what).2;
        if charged == pages
        {
            return;
        }
        if seen.replace(charged) != Some(charged)
        {
            progress.step();
        }
        progress.look();
        if let Some(why) = progress.ended()
        {
            panic!("{left}: {charged} pages, not {pages}: {why}");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// svctest as client and server: a grant charged through a charge-only
/// handle to one sub-node of `top` lands there only; that node's max refuses
/// with `LIMIT` while its sibling still takes a grant; the charge returns on
/// release; the charge-only handle serves only its own labels and is refused
/// as a charge node by procmgr.
fn charged_on_one_node(top: u64, sig: u64)
{
    let a = sub_node(top, DONATED_MAX, "NODE_CREATE of node A");
    let b = sub_node(top, DONATED_MAX, "NODE_CREATE of node B");
    let charge = charge_handle(a, "NODE_CHARGE_HANDLE of node A");
    let (own, _, _) = crate::phases::memmgr::memory_usage();
    let (grant, id) = request_charged(charge, FIRST_PAGES)
        .unwrap_or_else(|l| panic!("a grant charged to node A refused ({l})"));
    let (own_after, _, _) = crate::phases::memmgr::memory_usage();
    let first = u64::from(FIRST_PAGES);
    assert_eq!(
        node_usage(charge, "NODE_QUERY_USAGE over the charge-only handle"),
        (first, DONATED_MAX, first),
        "the grant's charge is not on node A"
    );
    assert_eq!(
        own_after, own,
        "the charged grant was charged to svctest's own node"
    );
    assert_eq!(
        node_usage(b, "NODE_QUERY_USAGE of node B"),
        (0, DONATED_MAX, 0)
    );
    // The phase's node is charged a page for the slots of its sub-nodes.
    assert_eq!(
        node_usage(top, "NODE_QUERY_USAGE of the phase's node").2,
        first + 1
    );

    // Node A's max refuses what it has not left; node B is not held to it.
    let over =
        u32::try_from(DONATED_MAX.saturating_sub(first).saturating_add(1)).unwrap_or(u32::MAX);
    assert_eq!(
        request_charged(charge, over).map(|_| ()),
        Err(memmgr_errors::LIMIT),
        "a grant past node A's max"
    );
    let (b_grant, b_id) = request_charged(b, over)
        .unwrap_or_else(|l| panic!("a grant charged to node B refused ({l})"));
    assert_eq!(
        node_usage(b, "NODE_QUERY_USAGE of node B").0,
        u64::from(over)
    );
    assert_eq!(node_usage(a, "NODE_QUERY_USAGE of node A").0, first);

    charge_only_refusals(charge);

    crate::phases::memmgr::release_grant(grant, id);
    crate::phases::memmgr::release_grant(b_grant, b_id);
    assert_eq!(
        node_usage(a, "NODE_QUERY_USAGE of node A after the release"),
        (0, DONATED_MAX, 0)
    );
    // Nodes A and B live on: their slots' page is all the phase's node holds.
    assert_eq!(node_usage(top, "NODE_QUERY_USAGE of the phase's node").2, 1);
    // No donation ended: the phase holds no grant on a node whose state went.
    assert!(
        syscall::notification_try_wait(sig).unwrap_or(0) & DONATION_END_BIT == 0,
        "a donation-end event with no state ended"
    );
    let _ = syscall::cap_delete(charge);
    release_refused(a, "node A");
    release_refused(b, "node B");
}

/// The charge-only handle `charge` is served `NODE_QUERY_USAGE` and
/// `NODE_CHARGE_HANDLE` and refused every other label by memmgr's gate, and
/// procmgr takes it as no charge node.
fn charge_only_refusals(charge: u64)
{
    refuses_by_table(
        charge,
        memmgr_labels::NODE_HANDLE,
        memmgr_labels::NODE_CHARGE_ONLY,
        "memmgr_charge_node",
    );
    let again = charge_handle(charge, "NODE_CHARGE_HANDLE over a charge-only handle");
    let (grant, id) = request_charged(again, GRANT_PAGES)
        .unwrap_or_else(|l| panic!("a grant charged through a second charge-only handle ({l})"));
    crate::phases::memmgr::release_grant(grant, id);
    let _ = syscall::cap_delete(again);
    // memmgr refuses procmgr the child's registration under a charge-only
    // handle, which procmgr reports as `OUT_OF_MEMORY`.
    let reply = budget::try_create_role(
        OWNER_ROLE,
        0,
        None,
        Some(handle_copy(charge)),
        None,
        "a child charged to a charge-only handle",
    );
    assert_eq!(
        reply.label,
        procmgr_errors::OUT_OF_MEMORY,
        "procmgr took a charge-only handle as the child's charge node"
    );
}

/// A node released while a grant is charged to it keeps the charge, inside
/// its owner's subtree, and the holder is signalled; the charge-only handle
/// is refused from then on, and the charge returns on the holder's release.
fn released_keeps_the_charge(top: u64, sig: u64)
{
    let node = sub_node(top, DONATED_MAX, "NODE_CREATE of the released node");
    let charge = charge_handle(node, "NODE_CHARGE_HANDLE of the released node");
    let (grant, id) = request_charged(charge, GRANT_PAGES)
        .unwrap_or_else(|l| panic!("a grant charged to the released node ({l})"));
    let pages = u64::from(GRANT_PAGES);
    let _ = syscall::notification_try_wait(sig);
    expect(
        node,
        memmgr_labels::NODE_RELEASE,
        &[],
        memmgr_errors::SUCCESS,
        "NODE_RELEASE of a node with a charged grant",
    );
    await_donation_end(sig, "NODE_RELEASE of a node with a charged grant");
    expect(
        charge,
        memmgr_labels::NODE_QUERY_USAGE,
        &[],
        memmgr_errors::INVALID_ARGUMENT,
        "NODE_QUERY_USAGE over the released node's charge-only handle",
    );
    assert_eq!(
        request_charged(charge, 1).map(|_| ()),
        Err(memmgr_errors::INVALID_ARGUMENT),
        "a grant charged to a released node"
    );
    assert_eq!(
        node_usage(
            top,
            "NODE_QUERY_USAGE of the phase's node after the release"
        )
        .2,
        pages + 1,
        "the released node's charge, or the page of its slots, left its owner's subtree"
    );
    crate::phases::memmgr::release_grant(grant, id);
    assert_eq!(node_usage(top, "NODE_QUERY_USAGE of the phase's node").2, 0);
    let _ = syscall::cap_delete(charge);
    let _ = syscall::cap_delete(node);
}

/// A `charge-holder` child takes a grant charged to a sub-node of `top`
/// through the charge-only handle the phase hands it, reports it with a copy
/// lent to the phase, and exits holding it: the charge is on the node while the
/// child lives, and the child's death ends every one of the [`LARGE_TREE`] the
/// phase derived from its copy and returns the charge.
fn holder_death(top: u64, query: u64)
{
    let what = "the charge-holder child";
    let node = sub_node(top, DONATED_MAX, "NODE_CREATE of the holder's node");
    let endpoint = std::os::seraph::create_endpoint().expect("endpoint retype");
    let send = syscall::cap_derive_badge(endpoint, syscall::RIGHTS_EP_SEND_GRANT, HOLDER_BADGE)
        .expect("cap_derive_badge");
    let reply = budget::try_create_role(HOLDER_ROLE, 0, None, None, Some(send), what);
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "CREATE_FROM_FILE of {what}"
    );
    let &[process, thread] = reply.caps()
    else
    {
        panic!(
            "CREATE_FROM_FILE of {what} replied {} caps",
            reply.caps().len()
        )
    };
    budget::start(process, what);
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let ms = u64::try_from(EVENT_WAIT.as_millis()).unwrap_or(u64::MAX - 1);
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_recv_timeout(endpoint, ipc_buf, ms) }
        .unwrap_or_else(|e| panic!("{what} never asked for its handle ({e})"));
    let charge = charge_handle(node, "NODE_CHARGE_HANDLE for the holder");
    let handed = IpcMessage::builder(memmgr_errors::SUCCESS)
        .cap(charge)
        .build();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_reply(&handed, ipc_buf) }.expect("handing the holder its handle");
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    let report = unsafe { ipc::ipc_recv_timeout(endpoint, ipc_buf, ms) }
        .unwrap_or_else(|e| panic!("{what} never reported its grant ({e})"));
    let &[lent] = report.caps()
    else
    {
        panic!("{what} reported {} caps, not one", report.caps().len())
    };
    assert_eq!(
        node_usage(node, "NODE_QUERY_USAGE of the holder's node"),
        (u64::from(GRANT_PAGES), DONATED_MAX, u64::from(GRANT_PAGES)),
        "the holder's grant is not charged to the phase's node"
    );
    end_holder(process, thread, lent, what);
    await_charge(
        query,
        node,
        0,
        "NODE_QUERY_USAGE of the dead holder's node",
        "the dead holder's grant is still charged to the phase's node",
    );
    let _ = syscall::cap_delete(endpoint);
    release_refused(node, "the holder's node");
}

/// Answer the report of the `charge-holder` child `what`, whose process and
/// thread `process` and `thread` name and which waits for the answer to exit,
/// once [`LARGE_TREE`] copies are derived from `lent`, its copy of its grant;
/// then assert that it exited as it should, and that every copy ended with it.
///
/// Two threads read the copies from before the child exits, each counting what is
/// left when it sees the first gone ([`assert_end_shared_the_cpu`]). On one CPU
/// each runs once the teardown has begun only when procmgr and memmgr let a thread
/// of its level. So a teardown whose calls follow each other at their levels has
/// ended every copy by then, whatever the host does:
///
/// - One at [`MEASURE_LEVEL`], above the fair class, looks on each timer tick, and
///   goes ahead of the call after it.
/// - One at svctest's own level, in the fair class, looks without a pause. It
///   waits for the teardown's turn, so its count is judged only where the end
///   took [`TEN_TURNS`].
#[inline(never)]
fn end_holder(process: u64, thread: u64, lent: u64, what: &'static str)
{
    fund_copies(LARGE_TREE, what);
    let mut copies = derive_many(lent, syscall::RIGHTS_MEM_MAP, LARGE_TREE, what);
    let sample: Vec<u64> = copies.iter().copied().step_by(LENT_STEP).collect();
    let read = sample.len();
    copies.push(lent);
    let looked = sample.clone();
    let above = std::thread::Builder::new()
        .spawn_at_priority(MEASURE_LEVEL, move || {
            let standing = left_at_first_end(&looked, Some(LOOK_PAUSE), what);
            let begun = Instant::now();
            assert_copies_end(&looked, what);
            (standing, begun.elapsed())
        })
        .unwrap_or_else(|e| panic!("{what}: spawning the reading thread ({e})"));
    let fair = std::thread::spawn(move || left_at_first_end(&sample, None, what));
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_reply(&IpcMessage::new(memmgr_errors::SUCCESS), ipc_buf) }
        .expect("answering the holder's report");
    let reason = budget::finish(process, what);
    let _ = syscall::cap_delete(thread);
    let _ = syscall::cap_delete(process);
    assert_eq!(
        reason, 0,
        "{what} exit reason {reason:#x}: {HOLDER_NO_ENDPOINT}=no creator endpoint, \
         {HOLDER_NO_HANDLE}=no handle in the reply, {HOLDER_REFUSED}=the charged grant refused, \
         {HOLDER_REPORT_FAILED}=the copy or the report failed, a fault reason=the child was killed"
    );
    let (standing, took) = above
        .join()
        .unwrap_or_else(|_| panic!("{what}: the reading thread panicked"));
    let fair_standing = fair
        .join()
        .unwrap_or_else(|_| panic!("{what}: the fair reading thread panicked"));
    std::os::seraph::log!(
        "{what}: its copies ended {} us after the first was seen gone; a fair thread saw \
         {fair_standing} of {read} left",
        took.as_micros()
    );
    assert_end_shared_the_cpu(standing, read, "procmgr", what);
    if took >= TEN_TURNS
    {
        assert_end_shared_the_cpu(fair_standing, read, "the strict-priority class", what);
    }
    assert_copies_end(&copies, what);
}

/// A child created with `CREATE_NODE_HANDLE` under a sub-node of `top`, never
/// started: the phase charges a grant to the child's own node through a
/// charge-only handle, destroys the child, and is signalled on `sig`; the
/// charge stays on the node, inside `top`'s subtree, until the phase
/// releases the grant.
fn owner_death(top: u64, sig: u64, query: u64)
{
    let what = "the charge-owner child";
    let parent = sub_node(top, NO_MAX, "NODE_CREATE of the owner's parent");
    let reply = budget::create_role(
        OWNER_ROLE,
        procmgr_labels::CREATE_NODE_HANDLE,
        None,
        Some(handle_copy(parent)),
        what,
    );
    let &[process, thread, node] = reply.caps()
    else
    {
        panic!(
            "CREATE_FROM_FILE of {what} replied {} caps",
            reply.caps().len()
        )
    };
    let charge = charge_handle(node, "NODE_CHARGE_HANDLE of the owner's node");
    let (_, _, before) = node_usage(parent, "NODE_QUERY_USAGE of the owner's parent");
    let (grant, id) = request_charged(charge, GRANT_PAGES)
        .unwrap_or_else(|l| panic!("a grant charged to the owner's node ({l})"));
    let pages = u64::from(GRANT_PAGES);
    assert_eq!(
        node_usage(parent, "NODE_QUERY_USAGE of the owner's parent").2,
        before.saturating_add(pages)
    );
    let _ = syscall::notification_try_wait(sig);
    let destroyed = call(
        process,
        &IpcMessage::new(procmgr_labels::DESTROY_PROCESS),
        "DESTROY_PROCESS of the charge-owner child",
    );
    assert_eq!(
        destroyed.label,
        procmgr_errors::SUCCESS,
        "DESTROY_PROCESS of {what}"
    );
    let _ = syscall::cap_delete(thread);
    let _ = syscall::cap_delete(process);
    await_donation_end(sig, "the death of the node's owner");
    expect(
        charge,
        memmgr_labels::NODE_QUERY_USAGE,
        &[],
        memmgr_errors::INVALID_ARGUMENT,
        "NODE_QUERY_USAGE over the dead owner's charge-only handle",
    );
    await_charge(
        query,
        parent,
        pages,
        "NODE_QUERY_USAGE of the dead owner's parent",
        "the charge on the dead owner's node did not stay, alone, in its parent's subtree",
    );
    crate::phases::memmgr::release_grant(grant, id);
    assert_eq!(
        node_usage(parent, "NODE_QUERY_USAGE of the dead owner's parent").2,
        0,
        "the charge did not return on the release"
    );
    let _ = syscall::cap_delete(charge);
    let _ = syscall::cap_delete(node);
    release_refused(parent, "the owner's parent");
}

// ── The charge-holder child ──────────────────────────────────────────────────

/// Child role: ask the phase on the creator endpoint for a charge-only
/// handle, take a grant of [`GRANT_PAGES`] charged through it, report it to
/// the phase with a copy lent to it, and exit 0 holding the grant; else exit
/// with the step's code.
fn charge_holder_main() -> !
{
    use std::process::exit;

    let creator = startup_info().creator_endpoint;
    if creator == 0
    {
        exit(HOLDER_NO_ENDPOINT);
    }
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    let handle = match unsafe { ipc::ipc_call(creator, &IpcMessage::new(1), ipc_buf) }
    {
        Ok(reply) => match reply.caps()
        {
            &[handle] => handle,
            _ => exit(HOLDER_NO_HANDLE),
        },
        Err(_) => exit(HOLDER_NO_HANDLE),
    };
    let Ok((grant, _)) = request_charged(handle, GRANT_PAGES)
    else
    {
        exit(HOLDER_REFUSED);
    };
    let Ok(lent) = syscall::cap_derive(grant, syscall::RIGHTS_MEM_MAP)
    else
    {
        exit(HOLDER_REPORT_FAILED);
    };
    let report = IpcMessage::builder(2).cap(lent).build();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    if unsafe { ipc::ipc_call(creator, &report, ipc_buf) }.is_err()
    {
        exit(HOLDER_REPORT_FAILED);
    }
    exit(0);
}
