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
//! refuses, and the statement's machine app refused to svctest, whose tree
//! holds no set. Under `local` it opens a statement the machine local test
//! root signs, which svctest's image enrols marked `MACHINE_LOCAL` by a trust
//! request, and shows the same statement signed by the build's key refused. `TRUST_EXTEND`, which builds a tree's set from the
//! statement, is sessiond's alone, on its session creator: the
//! `session_trust` phase shows a session's tree given the set and its leader
//! created from the machine app, and the decisions only another holder of the
//! session creator would reach are host tests of procmgr's trust table
//! (`process_table::trust_sets`). An image whose build identity held no
//! machine test root carries no test statement, and the phase is skipped.

use ipc::procmgr_labels::LocalRoot;
use ipc::{IpcMessage, procmgr_errors, procmgr_labels};
use objsig::app::Set;
use objsig::app::listing::Location;
use std::os::seraph::{namespace_lookup_dir, root_dir_cap, startup_info};
use svctest_fixtures::statements::{self as fixture, MACHINE_APP, MACHINE_ENTRY};

use super::app_create::{Launch, Reply, create_app_at};
use super::app_read::{App, AppFile, DIRECTORY_RIGHTS};
use super::node_handle::{call, handle_copy};
use crate::bootstrap::Caps;
use crate::runner::Phase;

/// The phase's name, in its messages and skip lines.
const PHASE: &str = "procmgr_trust";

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

/// `OPEN_INDEX` of the statement in `dir` under the machine count `count`,
/// the pins `pins` and `local`: procmgr's reply.
fn open_with(dir: &str, count: u64, local: LocalRoot, pins: &[[u8; 64]], what: &str) -> IpcMessage
{
    let cap = namespace_lookup_dir(root_dir_cap(), dir, DIRECTORY_RIGHTS)
        .unwrap_or_else(|e| panic!("{PHASE}: look up {dir}: {e}"));
    let request = procmgr_labels::OpenIndexRequest::new(count, 0, local, pins)
        .unwrap_or_else(|| panic!("{PHASE}: {what}: the request does not encode"));
    let mut words = [0u64; procmgr_labels::OPEN_INDEX_MAX_WORDS];
    let len = request.encode(&mut words);
    let msg = IpcMessage::builder(procmgr_labels::OPEN_INDEX)
        .words(0, words.get(..len).unwrap_or(&[]))
        .cap(cap)
        .build();
    send(startup_info().procmgr_endpoint, &msg, what)
}

/// [`open_with`] without `local`.
fn open(dir: &str, count: u64, pins: &[[u8; 64]], what: &str) -> IpcMessage
{
    open_with(dir, count, LocalRoot::Excluded, pins, what)
}

/// [`open`], required to succeed: the handle and the reply's words.
fn opened(
    dir: &str,
    count: u64,
    pins: &[[u8; 64]],
    what: &str,
) -> (u64, procmgr_labels::OpenIndexReply)
{
    opened_with(dir, count, LocalRoot::Excluded, pins, what)
}

/// [`open_with`], required to succeed: the handle and the reply's words.
fn opened_with(
    dir: &str,
    count: u64,
    local: LocalRoot,
    pins: &[[u8; 64]],
    what: &str,
) -> (u64, procmgr_labels::OpenIndexReply)
{
    let reply = open_with(dir, count, local, pins, what);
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
/// 3. The statement's machine app is refused `SIGNATURE_REFUSED` on
///    svctest's own procmgr cap: svctest's tree holds no set.
/// 4. Once closed, the handle is refused `INVALID_BADGE`.
/// 5. Under `local`, see [`local_root`].
fn procmgr_trust_phase(_: &Caps)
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
    close(zero, "the handle under a count of 0");
    expect_create_refused(
        &create_machine(startup_info().procmgr_endpoint, &machine),
        procmgr_errors::SIGNATURE_REFUSED,
        "the machine app on svctest's own procmgr cap",
    );
    let copy = handle_copy(handle);
    close(handle, "the test statement's handle");
    let closed = read_member(copy, fixture::SET_NAME).map(drop);
    let _ = syscall::cap_delete(copy);
    assert_eq!(
        closed,
        Err(procmgr_errors::INVALID_BADGE),
        "{PHASE}: READ_MEMBER through a closed handle"
    );
    local_root(&root_pin);
}

/// The boot store's `MACHINE_LOCAL` anchor admitted by `local`:
///
/// 1. The statement the machine local test root signs opens under `local`
///    alone, procmgr naming as its verifier the pin its one file states,
///    which is not the build root's (`root_pin`); the file reads back
///    through the handle under the same pin.
/// 2. The same statement signed by the build's key is refused under `local`
///    alone `NOT_ADMITTED`, and opens under `local` and the build root's
///    pin, verified by the build root.
fn local_root(root_pin: &[u8; 64])
{
    let local_dir = refusal_dir(fixture::LOCAL_SIGNED);
    let reply = open_with(
        &local_dir,
        0,
        LocalRoot::Admitted,
        &[],
        "the locally signed statement",
    );
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "{PHASE}: OPEN_INDEX of the locally signed statement under local refused: the boot \
         store holds no MACHINE_LOCAL anchor of the machine local test root, which the image's \
         trust request enrols (cargo xtask mkdisk --svctest stages it)"
    );
    let answer = procmgr_labels::OpenIndexReply::decode(&reply);
    let (Some(answer), &[handle]) = (answer, reply.caps())
    else
    {
        panic!("{PHASE}: OPEN_INDEX of the locally signed statement: a malformed reply");
    };
    let file = read_member(handle, fixture::LOCAL_PIN_NAME).unwrap_or_else(|code| {
        panic!(
            "{PHASE}: READ_MEMBER of {} refused {code}",
            fixture::LOCAL_PIN_NAME
        )
    });
    let local_pin = super::verified_read::parse_pin(&file.body(), fixture::LOCAL_PIN_NAME);
    assert_ne!(
        &local_pin, root_pin,
        "{PHASE}: the machine local test root's pin is the build root's"
    );
    assert_eq!(
        answer.pin, local_pin,
        "{PHASE}: the pin of the locally signed statement's root"
    );
    assert_eq!(
        file.reply.pin,
        local_pin,
        "{PHASE}: the root pin reported for {}",
        fixture::LOCAL_PIN_NAME
    );
    close(handle, "the locally signed statement's handle");
    let build_dir = refusal_dir(fixture::BUILD_SIGNED);
    expect_refused(
        &open_with(
            &build_dir,
            0,
            LocalRoot::Admitted,
            &[],
            "the build-signed statement under local",
        ),
        procmgr_errors::NOT_ADMITTED,
        "OPEN_INDEX of the build-signed statement under local alone",
    );
    let (handle, answer) = opened_with(
        &build_dir,
        0,
        LocalRoot::Admitted,
        &[*root_pin],
        "the build-signed statement under local and the build root's pin",
    );
    assert_eq!(
        &answer.pin, root_pin,
        "{PHASE}: the pin of the build-signed statement's root"
    );
    close(handle, "the build-signed statement's handle");
}

/// `CREATE_FROM_APP` of the machine app on `endpoint`.
fn create_machine(endpoint: u64, machine: &App) -> Reply
{
    let launch = Launch {
        app: *machine,
        identifier: MACHINE_APP,
        entry: MACHINE_ENTRY,
    };
    create_app_at(endpoint, machine, &launch.target(), (0, None, None), &[])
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
