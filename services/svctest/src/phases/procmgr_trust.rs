// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/procmgr_trust.rs

//! procmgr's verified-index handle on a provisioning statement and the anchor
//! set of a process tree (docs/signing.md § Scopes;
//! services/procmgr/docs/ipc-interface.md § Label 54 to § Label 58), on the
//! test statement and the refusal statements the build writes
//! (`svctest_fixtures::statements`).
//!
//! The phase opens the test statement under the build root's pin, reads the
//! machine set through the handle, and shows the opens and reads procmgr
//! refuses. Through the `session-launcher` fixture, which relays each request
//! to procmgr on its session creator (`ipc::session_launcher_labels`), it
//! builds the set of the statement's one trust file, whose root seals the
//! machine app: the app is refused to svctest and on the session creator,
//! which hold no set, and created on the tree creator, whose child creates it
//! again, its tree holding the set. Under a set that does not stage the
//! fixture, those checks are skipped; an image whose build identity held no
//! machine test root carries no test statement, and the phase is skipped.

use ipc::gate::Refusal;
use ipc::{IpcMessage, memmgr_errors, memmgr_labels, procmgr_errors, procmgr_labels};
use objsig::app::Set;
use objsig::app::listing::Location;
use std::os::seraph::{namespace_lookup_dir, root_dir_cap, startup_info};
use svctest_fixtures::statements::{self as fixture, MACHINE_APP, MACHINE_ENTRY};

use super::app_create::{Creator, Launch, Reply, create_app_at, hex, run_in_view};
use super::app_read::{App, AppFile, DIRECTORY_RIGHTS};
use super::app_view::{View, Views};
use super::node_handle::{call, expect, handle_copy, handle_of, release_refused};
use crate::bootstrap::Caps;
use crate::runner::Phase;

/// The phase's name, in its messages and skip lines.
const PHASE: &str = "procmgr_trust";

/// The max of the sub-node the phase charges the set to, in pages.
const SET_NODE_MAX: u64 = 16;

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: procmgr_trust_phase,
    }]
}

/// The install path of the refusal statement `name`.
fn refusal_dir(name: &str) -> String
{
    format!("{}/{name}", fixture::REFUSALS_DIR)
}

/// A pin of no root: `pin` with its first byte changed.
fn other_pin(pin: &[u8; 64]) -> [u8; 64]
{
    let mut other = *pin;
    other[0] ^= 0xff;
    other
}

/// `msg` sent to procmgr on `target`, its caps deleted afterwards whatever
/// the outcome; procmgr's reply.
fn send(target: u64, msg: &IpcMessage, what: &str) -> IpcMessage
{
    let reply = crate::ipc_util::procmgr_call(target, msg);
    // A cap the call moved has a stale handle, whose delete fails, and one a
    // failed call or a refused transfer left here is freed
    // (docs/ipc-design.md § Message Format).
    for &cap in msg.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    reply.unwrap_or_else(|e| panic!("{PHASE}: {what}: ipc_call failed ({e})"))
}

/// Assert `reply` (to `what`) is procmgr's refusal `want`, with no cap.
fn expect_refused(reply: &IpcMessage, want: u64, what: &str)
{
    assert!(
        reply.label == want && reply.caps().is_empty(),
        "{PHASE}: {what}: procmgr replied {} with {} caps, not {want}",
        reply.label,
        reply.caps().len()
    );
}

/// `OPEN_INDEX` of the statement in `dir` under the machine count `count`
/// and the pins `pins`: procmgr's reply.
fn open(dir: &str, count: u64, pins: &[[u8; 64]], what: &str) -> IpcMessage
{
    let cap = namespace_lookup_dir(root_dir_cap(), dir, DIRECTORY_RIGHTS)
        .unwrap_or_else(|e| panic!("{PHASE}: look up {dir}: {e}"));
    let request = procmgr_labels::OpenIndexRequest::new(count, 0, pins)
        .unwrap_or_else(|| panic!("{PHASE}: {what}: the request does not encode"));
    let mut words = [0u64; procmgr_labels::OPEN_INDEX_MAX_WORDS];
    let len = request.encode(&mut words);
    let msg = IpcMessage::builder(procmgr_labels::OPEN_INDEX)
        .words(0, words.get(..len).unwrap_or(&[]))
        .cap(cap)
        .build();
    send(startup_info().procmgr_endpoint, &msg, what)
}

/// [`open`], required to succeed: the handle and the reply's words.
fn opened(
    dir: &str,
    count: u64,
    pins: &[[u8; 64]],
    what: &str,
) -> (u64, procmgr_labels::OpenIndexReply)
{
    let reply = open(dir, count, pins, what);
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "{PHASE}: OPEN_INDEX of {what} refused"
    );
    let answer = procmgr_labels::OpenIndexReply::decode(&reply);
    let (Some(answer), &[handle]) = (answer, reply.caps())
    else
    {
        panic!("{PHASE}: OPEN_INDEX of {what}: a malformed reply");
    };
    (handle, answer)
}

/// `CLOSE_INDEX` on `handle`, required to succeed; the handle is deleted.
fn close(handle: u64, what: &str)
{
    let reply = call(
        handle,
        &IpcMessage::new(procmgr_labels::CLOSE_INDEX),
        "CLOSE_INDEX",
    );
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "{PHASE}: CLOSE_INDEX of {what}"
    );
    let _ = syscall::cap_delete(handle);
}

/// `READ_MEMBER` of `name` through a copy of `handle`: the file, or
/// procmgr's refusal.
fn read_member(handle: u64, name: &str) -> Result<AppFile, u64>
{
    let request = procmgr_labels::ReadMemberRequest {
        name: name.as_bytes(),
    };
    let msg = request
        .builder()
        .unwrap_or_else(|| panic!("{PHASE}: {name} does not fit READ_MEMBER"))
        .cap(handle_copy(handle))
        .build();
    let reply = send(startup_info().procmgr_endpoint, &msg, "READ_MEMBER");
    if reply.label != procmgr_errors::SUCCESS
    {
        expect_refused(&reply, reply.label, &format!("READ_MEMBER of {name}"));
        return Err(reply.label);
    }
    let answer = procmgr_labels::ReadVerifiedReply::decode(reply.words());
    let (Some(answer), &[cap]) = (answer, reply.caps())
    else
    {
        panic!("{PHASE}: READ_MEMBER of {name}: a malformed reply");
    };
    Ok(AppFile { reply: answer, cap })
}

/// The machine app's row, read from the machine set through `handle`, which
/// the build root's key signed (`root_pin`).
fn machine_app(handle: u64, root_pin: &[u8; 64]) -> App
{
    let file = read_member(handle, fixture::SET_NAME)
        .unwrap_or_else(|code| panic!("{PHASE}: READ_MEMBER of the machine set refused {code}"));
    assert_eq!(
        &file.reply.pin, root_pin,
        "{PHASE}: the root pin reported for the machine set"
    );
    let body = file.body();
    let set = Set::parse(&body)
        .unwrap_or_else(|e| panic!("{PHASE}: the machine set does not parse ({e:?})"));
    let Location::Item(row) = set.locate(MACHINE_APP.as_bytes())
    else
    {
        panic!("{PHASE}: the machine set holds no row of {MACHINE_APP}");
    };
    App {
        pin: *row.pin,
        seal_hash: *row.seal_hash,
        store: fixture::STORE_DIR,
    }
}

/// 1. The test statement opens under the build root's pin among others,
///    answering its sequence and that pin; its machine set reads back
///    through the handle, and a name its index does not hold is refused
///    `NOT_IN_INDEX`.
/// 2. The opens procmgr refuses: under no pin of its root `NOT_ADMITTED`,
///    an unsigned index `SIGNATURE_REFUSED`, and a third handle `LIMIT`.
/// 3. The tree's set, through the fixture ([`extend`]).
/// 4. Once closed, the handle is refused `INVALID_BADGE`.
fn procmgr_trust_phase(caps: &Caps)
{
    let index = format!("{}/index", fixture::CONFIG_DIR);
    if std::fs::metadata(&index).is_err()
    {
        std::os::seraph::log!(
            "phase={PHASE} skipped: {index} absent: the build's identity holds no machine test root"
        );
        return;
    }
    let root_pin = super::verified_read::build_root_pin();
    let other = other_pin(&root_pin);
    let (handle, answer) = opened(
        fixture::CONFIG_DIR,
        1,
        &[other, root_pin],
        "the test statement",
    );
    assert_eq!(
        answer.sequence,
        fixture::SEQUENCE,
        "{PHASE}: the test statement's sequence"
    );
    assert_eq!(
        answer.pin, root_pin,
        "{PHASE}: the pin of the test statement's root"
    );
    let machine = machine_app(handle, &root_pin);
    let unnamed = read_member(handle, "trust/none").map(drop);
    assert_eq!(
        unnamed,
        Err(procmgr_errors::NOT_IN_INDEX),
        "{PHASE}: READ_MEMBER of a name the index does not hold"
    );
    for malformed in [
        "/apps.set",
        "trust//machine-test",
        "trust/../apps.set",
        "trust/",
    ]
    {
        let refused = read_member(handle, malformed).map(drop);
        assert_eq!(
            refused,
            Err(procmgr_errors::INVALID_ARGUMENT),
            "{PHASE}: READ_MEMBER of {malformed}, not a relative path"
        );
    }
    expect_refused(
        &open(fixture::CONFIG_DIR, 1, &[other], "under another pin"),
        procmgr_errors::NOT_ADMITTED,
        "OPEN_INDEX under another pin",
    );
    expect_refused(
        &open(
            &refusal_dir(fixture::UNSIGNED),
            1,
            &[root_pin],
            "an unsigned index",
        ),
        procmgr_errors::SIGNATURE_REFUSED,
        "OPEN_INDEX of an unsigned index",
    );
    let (zero, _) = opened(
        fixture::CONFIG_DIR,
        0,
        &[root_pin],
        "the test statement under a count of 0",
    );
    expect_refused(
        &open(fixture::CONFIG_DIR, 1, &[root_pin], "a third handle"),
        procmgr_errors::LIMIT,
        "OPEN_INDEX of a third handle",
    );
    extend(Views::of(caps, PHASE), handle, zero, &machine, &root_pin);
    let copy = handle_copy(handle);
    close(handle, "the test statement's handle");
    let closed = read_member(copy, fixture::SET_NAME).map(drop);
    let _ = syscall::cap_delete(copy);
    assert_eq!(
        closed,
        Err(procmgr_errors::INVALID_BADGE),
        "{PHASE}: READ_MEMBER through a closed handle"
    );
}

/// `TRUST_EXTEND` of the machine directory through `handle` and the
/// charge-only handle `charge`, sent on `target`: procmgr's reply.
pub(super) fn trust_extend(target: u64, handle: u64, charge: u64) -> IpcMessage
{
    let msg = IpcMessage::builder(procmgr_labels::TRUST_EXTEND)
        .word(0, procmgr_labels::TRUST_DIR_MACHINE)
        .cap(handle_copy(handle))
        .cap(handle_copy(charge))
        .build();
    send(target, &msg, "TRUST_EXTEND")
}

/// `CREATE_FROM_APP` of the machine app on `endpoint`, the child's argv
/// `args`.
fn create_machine(endpoint: u64, machine: &App, args: &[&str]) -> Reply
{
    create_machine_with(endpoint, machine, None, args)
}

/// [`create_machine`], with `creator`, when given, the child's creator
/// endpoint.
fn create_machine_with(
    endpoint: u64,
    machine: &App,
    creator: Option<&Creator>,
    args: &[&str],
) -> Reply
{
    let launch = Launch {
        app: *machine,
        identifier: MACHINE_APP,
        entry: MACHINE_ENTRY,
    };
    create_app_at(
        endpoint,
        machine,
        &launch.target(),
        (0, None, creator),
        args,
    )
}

/// Assert the create `reply` (`what`) was refused `want`.
fn expect_create_refused(reply: &Reply, want: u64, what: &str)
{
    assert!(
        reply.label() == want && reply.caps().is_empty(),
        "{PHASE}: {what}: procmgr replied {}, not {want}",
        reply.label()
    );
}

/// Through the fixture's session creator, charged to a sub-node of svctest's:
///
/// 1. `TRUST_EXTEND` through `zero`, a handle whose machine count is 0, is
///    refused `LIMIT`, and `zero` is closed; through a handle on a statement whose trust file
///    holds a root of the app and data roles `TRUST_REFUSED`.
/// 2. Through `handle`, it answers a tree creator and the set's one root;
///    the tree creator's gate refuses `TRUST_EXTEND`, so it widens no set.
/// 3. The machine app is refused `SIGNATURE_REFUSED` to svctest's own
///    procmgr cap and on the session creator, neither of which holds a set,
///    and created on the tree creator; its child, in the tree, creates it
///    again, and the grandchild reports its identity.
/// 4. Once released, the tree creator is refused `INVALID_BADGE`.
fn extend(views: Views, handle: u64, zero: u64, machine: &App, root_pin: &[u8; 64])
{
    let Some(launcher) = views.launcher()
    else
    {
        Views::skip(PHASE, "TRUST_EXTEND");
        close(zero, "the handle under a count of 0");
        return;
    };
    let node = handle_of(
        &expect(
            startup_info().memmgr_endpoint,
            memmgr_labels::CREATE_SUB_NODE,
            &[SET_NODE_MAX],
            memmgr_errors::SUCCESS,
            "CREATE_SUB_NODE for the set",
        ),
        "CREATE_SUB_NODE for the set",
    );
    let charge = handle_of(
        &expect(
            node,
            memmgr_labels::NODE_CHARGE_HANDLE,
            &[],
            memmgr_errors::SUCCESS,
            "NODE_CHARGE_HANDLE for the set",
        ),
        "NODE_CHARGE_HANDLE for the set",
    );
    expect_refused(
        &trust_extend(launcher, zero, charge),
        procmgr_errors::LIMIT,
        "TRUST_EXTEND past the machine count",
    );
    // The process holds two handles at most, so `zero` is closed before the
    // open of the bad statement.
    close(zero, "the handle under a count of 0");
    let (bad, _) = opened(
        &refusal_dir(fixture::BAD_USAGE),
        1,
        &[*root_pin],
        "a statement of a data-role trust file",
    );
    expect_refused(
        &trust_extend(launcher, bad, charge),
        procmgr_errors::TRUST_REFUSED,
        "TRUST_EXTEND of a data-role trust file",
    );
    close(bad, "the handle on the data-role trust file");
    let reply = trust_extend(launcher, handle, charge);
    let &[tree] = reply.caps()
    else
    {
        panic!(
            "{PHASE}: TRUST_EXTEND: procmgr replied {} with {} caps",
            reply.label,
            reply.caps().len()
        );
    };
    assert!(
        reply.label == procmgr_errors::SUCCESS && reply.word(0) == 1,
        "{PHASE}: TRUST_EXTEND replied {} with {} roots, not one",
        reply.label,
        reply.word(0)
    );
    let widened = call(
        tree,
        &IpcMessage::builder(procmgr_labels::TRUST_EXTEND)
            .word(0, procmgr_labels::TRUST_DIR_MACHINE)
            .build(),
        "TRUST_EXTEND on a tree creator",
    );
    assert_eq!(
        ipc::gate::refusal_of(&widened),
        Some(Refusal::WrongKind),
        "{PHASE}: TRUST_EXTEND on a tree creator was answered {}",
        widened.label
    );
    create_in_tree(views, launcher, tree, machine);
    release_tree(tree, machine);
    let _ = syscall::cap_delete(charge);
    release_refused(node, "the set's sub-node");
}

/// Step 4 of [`extend`]: `tree` released, then refused `INVALID_BADGE`, to a
/// second release and to a create of the machine app.
fn release_tree(tree: u64, machine: &App)
{
    for want in [procmgr_errors::SUCCESS, procmgr_errors::INVALID_BADGE]
    {
        let released = call(
            tree,
            &IpcMessage::new(procmgr_labels::RELEASE_TREE_CREATOR),
            "RELEASE_TREE_CREATOR",
        );
        assert_eq!(
            released.label, want,
            "{PHASE}: RELEASE_TREE_CREATOR answered {}, not {want}",
            released.label
        );
    }
    expect_create_refused(
        &create_machine(tree, machine, &[]),
        procmgr_errors::INVALID_BADGE,
        "the machine app on a released tree creator",
    );
    let _ = syscall::cap_delete(tree);
}

/// Step 3 of [`extend`]: the machine app refused outside the tree and
/// created in it, on `tree`, by the phase and by its child.
fn create_in_tree(views: Views, launcher: u64, tree: u64, machine: &App)
{
    let own = startup_info().procmgr_endpoint;
    for (endpoint, what) in [
        (own, "the machine app on svctest's own procmgr cap"),
        (launcher, "the machine app on a session creator"),
    ]
    {
        expect_create_refused(
            &create_machine(endpoint, machine, &[]),
            procmgr_errors::SIGNATURE_REFUSED,
            what,
        );
    }
    let pin = hex(&machine.pin);
    let seal_hash = hex(&machine.seal_hash);
    let started = procmgr_errors::SUCCESS.to_string();
    let args = [
        "app",
        "create",
        pin.as_str(),
        seal_hash.as_str(),
        MACHINE_APP,
        MACHINE_ENTRY,
        started.as_str(),
        "app",
        "identity",
        MACHINE_APP,
        MACHINE_ENTRY,
    ];
    let creator = Creator::granting();
    run_in_view(
        views,
        &create_machine_with(tree, machine, Some(&creator), &args),
        "the machine app created on a tree creator, creating it again",
        View::Creating(machine),
        Some((&creator, &[machine])),
    );
}
