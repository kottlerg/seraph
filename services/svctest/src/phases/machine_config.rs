// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/machine_config.rs

//! The machine's provisioning statement read through sessiond's
//! configuration reader (docs/session-supervision.md § The configuration
//! reader): under the services layer's hold sessiond reads the statement only
//! when `READ_STATEMENT` asks (`ipc::sessiond_labels::READ_STATEMENT`), so
//! each read is one request and its outcome one reply. The test statement's
//! machine profiles, the build's owner registry and the refusal statements
//! are the build's (`svctest_fixtures::statements`).
//!
//! An image whose build identity held no machine test root carries no test
//! statement, and the phase is skipped. The phase runs after
//! `session_trust`, whose older statement it would otherwise refuse at
//! sessiond, and removes the record of the statement's `sequence` it leaves,
//! so a later boot of the same disk starts with no floor.

use ipc::{IpcMessage, sessiond_labels as sl};
use sessiond_owners::OwnerId;
use svctest_fixtures::statements::{
    BOOT_ROLE, CEILING_PROFILE, CLIENT_PROFILE, CONFIG_DIR, DAMAGED_PROFILE, GRANTS_DIR,
    IMAGE_NAMED_PROFILE, IMAGE_SPACE, OLDER, OLDER_SEQUENCE, OWNED_OWNER, OWNED_PROFILE, SEQUENCE,
    SERVED_NAME, SPACE, SPACE_OWNER, UNBOUNDED_GRANT, UNHELD_SPACE, WRONG_ROLE,
};

use super::session_trust::{STATEMENT_FILES, Since, Swapped};
use super::sessiond::{PROMPT, Session, hold_roots, operator};
use crate::bootstrap::Caps;
use crate::put_back::PutBack;
use crate::runner::Phase;

/// The phase's name, in its messages and skip lines.
const PHASE: &str = "machine_config";

/// The file the phase writes in the owner's directory, through its own
/// namespace, and looks up through the session's owner root.
const MARK: &str = "machine-config-mark";

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: machine_config_phase,
    }]
}

/// 1. Asked to judge the statement as `machine-config = refuse` does,
///    sessiond refuses it whole, `REFUSED_POLICY`, and runs no reader.
/// 2. With the crash fixture in the reader's place, the reader dies of a
///    fault before it writes a record: sessiond refuses the statement
///    `REFUSED_READER` with the `ObserverEvent` word of the reader's end,
///    which is not 0, logs it, and serves the next step.
/// 3. With an index signed in the configuration role in place of the test
///    statement's, and then one signed in the boot-configuration role,
///    procmgr refuses each open and sessiond refuses the statement
///    `REFUSED_INDEX`.
/// 4. A plain read takes the test statement, of `SEQUENCE`, and applies it:
///    three machine profiles taken, `machine-owned`, `machine-server` and
///    `machine-client`, and three refused, each
///    logged: `machine-ceiling`, which sets a key image policy's
///    `machine-config.profile-fields` does not name; `operator`, an image
///    profile's name; and `machine-damaged`, which no record of the owner
///    registry names while a damaged record may be its own. Every slot
///    logd keeps of the reader carries the system's origin.
///    Of the statement's spaces, `machine-image` is refused, logged, since
///    the image's spaces file defines a space of its name, and
///    `machine-unheld` is refused, logged, since no profile taken holds it.
/// 5. A session of `machine-owned` starts, and its owner root is the
///    directory of the owner the registry records for it. Its view lists
///    `/spaces` holding `machine-files` alone, the directory `files/` of
///    the owner the registry records for that space, in which the phase
///    makes a file through the view; `machine-image` and `machine-unheld`
///    are not found there. Its view service
///    takes the statement's machine grants of the profile under image
///    policy's grants ceiling, and logs the one line the ceiling bounds in
///    neither scope.
/// 6. A session of `machine-client`, whose owner is not `machine-server`'s,
///    calls `machine-server:echo`, which the statement admits it to by
///    `machine-server`'s own `clients`, and is answered by the server
///    session sessiond started when it applied the statement, with an
///    identity that is not 0.
/// 7. With the older statement in place of the test statement, sessiond
///    refuses it `REFUSED_SEQUENCE`: its `sequence` is below the one
///    step 4 recorded.
/// 8. A second plain read judges the test statement as step 4 did and
///    applies nothing.
///
/// The phase leaves no `sequence` record, passed or failed ([`PutBack`]), so
/// the next boot of the disk applies the test statement as a first one.
fn machine_config_phase(caps: &Caps)
{
    let index = format!("{CONFIG_DIR}/index");
    if std::fs::metadata(&index).is_err()
    {
        std::os::seraph::log!(
            "phase={PHASE} skipped: {index} absent: the build's identity holds no machine test root"
        );
        return;
    }
    assert_ne!(caps.logd_query, 0, "{PHASE}: no logd.query seed");
    let operator = operator(caps, PHASE);
    let query = caps.logd_query;
    let _sequence = PutBack::removing(PHASE, sessiond_owners::sequence::PATH.to_owned());
    refused(
        operator,
        sl::READ_AS_REFUSE,
        sl::REFUSED_POLICY,
        "a read as refuse",
    );
    let since = Since::now(query);
    let end = refused(
        operator,
        sl::READ_FAULT,
        sl::REFUSED_READER,
        "the crashing reader",
    );
    assert_ne!(
        end, 0,
        "{PHASE}: the crashing reader's refusal carried no end"
    );
    since.logged(
        PHASE,
        "the machine's statement was refused: Reader(",
        "the crashing reader",
    );
    for (statement, what) in [
        (WRONG_ROLE, "the configuration-role index"),
        (BOOT_ROLE, "the boot-configuration-role index"),
    ]
    {
        let _wrong_role = Swapped::from(PHASE, statement, &["index"]);
        refused(operator, sl::READ_PLAIN, sl::REFUSED_INDEX, what);
    }
    let since = Since::now(query);
    read(operator, 1);
    reader_origin(query);
    plain_read_logged(since);
    let since = Since::now(query);
    owned_session(operator);
    let grants = format!("machine grants {GRANTS_DIR}/{OWNED_PROFILE}.grants");
    since.logged(
        PHASE,
        &format!("{grants} taken"),
        "the machine-owned session",
    );
    since.logged(
        PHASE,
        &format!("{grants}: {UNBOUNDED_GRANT} beyond the ceiling in every scope"),
        "the machine-owned session",
    );
    statement_client(operator);
    {
        let _older = Swapped::from(PHASE, OLDER, &STATEMENT_FILES);
        let sequence = refused(
            operator,
            sl::READ_PLAIN,
            sl::REFUSED_SEQUENCE,
            "the older statement",
        );
        assert_eq!(
            sequence, OLDER_SEQUENCE,
            "{PHASE}: the older statement's refusal carried the sequence {sequence}"
        );
    }
    read(operator, 0);
}

/// Step 4's refusals, each logged: of the machine profiles, `machine-ceiling`,
/// `operator` and `machine-damaged`; of the spaces, `machine-image` and
/// `machine-unheld`. `since` is of before the read.
fn plain_read_logged(since: Since)
{
    for (profile, why) in [
        (
            CEILING_PROFILE,
            "image policy admits no machine profile setting debug_opt_out",
        ),
        (IMAGE_NAMED_PROFILE, "another profile has its name"),
        (
            DAMAGED_PROFILE,
            "the owner registry gives no owner: Damaged",
        ),
    ]
    {
        since.logged(
            PHASE,
            &format!("machine profile {profile} refused: {why}"),
            "the plain read",
        );
    }
    for (space, why) in [
        (
            IMAGE_SPACE,
            "space machine-image of the statement refused: an image space has its name",
        ),
        (
            UNHELD_SPACE,
            "space machine-unheld refused: no profile taken holds it",
        ),
    ]
    {
        since.logged(PHASE, why, &format!("the plain read's space {space}"));
    }
}

/// The configuration reader, which no session owns, logs as the system:
/// each slot of logd's named `sessiond-reader`, read through `query` once a
/// read has run, carries no session reference and no service mark
/// (services/logd/docs/sinks.md § Session origin).
fn reader_origin(query: u64)
{
    let readers: Vec<_> = super::logd_sessions::slots(query, PHASE)
        .into_iter()
        .filter(|entry| entry.name() == b"sessiond-reader")
        .collect();
    assert!(
        !readers.is_empty(),
        "{PHASE}: QUERY_SLOTS lists no slot of the configuration reader"
    );
    for entry in readers
    {
        assert!(
            entry.session == 0 && !entry.service,
            "{PHASE}: a configuration reader's slot has session reference {} and service {}, \
             not the system's origin",
            entry.session,
            entry.service
        );
    }
}

/// `READ_STATEMENT` of `mode` through `operator`: the reply.
fn read_statement(operator: u64, mode: u64) -> IpcMessage
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let msg = IpcMessage::builder(sl::READ_STATEMENT)
        .word(0, mode)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer.
    unsafe { ipc::ipc_call(operator, &msg, ipc_buf) }
        .unwrap_or_else(|e| panic!("{PHASE}: READ_STATEMENT call failed: {e:?}"))
}

/// A read of `mode` refused with `cause`: the code it carried.
fn refused(operator: u64, mode: u64, cause: u64, what: &str) -> u64
{
    let reply = read_statement(operator, mode);
    assert_eq!(
        (reply.label, reply.word(0)),
        (sl::STATEMENT_REFUSED, cause),
        "{PHASE}: {what}: READ_STATEMENT replied {:#x}, cause {}",
        reply.label,
        reply.word(0)
    );
    reply.word(1)
}

/// A plain read of the test statement: three machine profiles taken and three
/// refused, and the reply's `applied` word `applied`, 1 for the read that
/// applies it.
fn read(operator: u64, applied: u64)
{
    let reply = read_statement(operator, sl::READ_PLAIN);
    assert_eq!(
        reply.label,
        sl::SUCCESS,
        "{PHASE}: a plain read replied {:#x}, cause {}, code {:#x}",
        reply.label,
        reply.word(0),
        reply.word(1)
    );
    let words: Vec<u64> = (0..sl::READ_STATEMENT_REPLY_WORDS)
        .map(|i| reply.word(i))
        .collect();
    assert_eq!(
        words,
        [SEQUENCE, 3, 3, applied],
        "{PHASE}: a plain read replied sequence, taken, refused and applied {words:?}"
    );
}

/// Step 5: a session of [`OWNED_PROFILE`] starts, and its owner root serves
/// the directory of [`OWNED_OWNER`], in which the phase writes a file.
fn owned_session(operator: u64)
{
    let mut session = Session::open_profile(operator, OWNED_PROFILE.as_bytes(), PHASE);
    session.expect(PROMPT, PHASE);
    let hex = OwnerId::from_bytes(OWNED_OWNER).hex();
    let dir = format!(
        "/data/owners/{}",
        std::str::from_utf8(&hex).unwrap_or_default()
    );
    let mark = format!("{dir}/{MARK}");
    std::fs::write(&mark, b"machine-owned")
        .unwrap_or_else(|e| panic!("{PHASE}: writing {mark}: {e}"));
    let [vfsd, owner, view, resolver] = hold_roots(operator, session.key, PHASE);
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let rights = u64::from(namespace_protocol::rights::STAT);
    let found = crate::ipc_util::ns::ns_lookup(owner, MARK.as_bytes(), rights, ipc_buf);
    spaces_held(view);
    for cap in [vfsd, owner, view, resolver]
    {
        let _ = syscall::cap_delete(cap);
    }
    let _ = std::fs::remove_file(&mark);
    let (entry, _, _) = found.unwrap_or_else(|e| {
        panic!("{PHASE}: the {OWNED_PROFILE} session's owner root does not hold {mark}: {e:#x}")
    });
    let _ = syscall::cap_delete(entry);
    session.close(PHASE);
}

/// Step 6: a session of [`CLIENT_PROFILE`] reaches
/// [`SERVER_PROFILE`](svctest_fixtures::statements::SERVER_PROFILE)'s
/// endpoint as [`SERVED_NAME`], admitted by the server's own `clients`,
/// and is answered with an identity other than 0.
fn statement_client(operator: u64)
{
    let mut session = Session::open_profile(operator, CLIENT_PROFILE.as_bytes(), PHASE);
    let _ = super::session_endpoints::identity(&mut session, SERVED_NAME, PHASE);
    session.close(PHASE);
}

/// Step 5's spaces: the view whose root is `view` lists `/spaces` holding
/// [`SPACE`] alone, which serves the directory `files/` of [`SPACE_OWNER`]:
/// a file the phase makes there through the view is in that directory.
/// [`IMAGE_SPACE`] and [`UNHELD_SPACE`] are not found under `/spaces`.
fn spaces_held(view: u64)
{
    use crate::ipc_util::{fs, ns};
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let all = u64::from(namespace_protocol::rights::DEFINED_MASK);
    let (spaces, _, _) = ns::ns_lookup(view, b"spaces", all, ipc_buf)
        .unwrap_or_else(|e| panic!("{PHASE}: the {OWNED_PROFILE} view has no /spaces: {e:#x}"));
    let mut listed = Vec::new();
    while let Some((_, name)) = ns::ns_readdir(spaces, listed.len() as u64, ipc_buf)
        .unwrap_or_else(|e| panic!("{PHASE}: /spaces not listed: {e:#x}"))
    {
        listed.push(name);
    }
    assert_eq!(
        listed,
        [SPACE.as_bytes().to_vec()],
        "{PHASE}: /spaces lists other than {SPACE}"
    );
    for absent in [IMAGE_SPACE, UNHELD_SPACE]
    {
        let found = ns::ns_lookup(spaces, absent.as_bytes(), all, ipc_buf);
        assert_eq!(
            found.map(|(cap, _, _)| cap).err(),
            Some(namespace_protocol::NsError::NotFound.as_label()),
            "{PHASE}: /spaces/{absent} is not absent"
        );
    }
    let (space, _, _) = ns::ns_lookup(spaces, SPACE.as_bytes(), all, ipc_buf)
        .unwrap_or_else(|e| panic!("{PHASE}: /spaces/{SPACE} not found: {e:#x}"));
    let made = fs::fs_create(space, MARK.as_bytes(), ipc_buf);
    let _ = syscall::cap_delete(space);
    let _ = syscall::cap_delete(spaces);
    let (file, _) =
        made.unwrap_or_else(|e| panic!("{PHASE}: no file made in /spaces/{SPACE}: {e:#x}"));
    let _ = syscall::cap_delete(file);
    let hex = OwnerId::from_bytes(SPACE_OWNER).hex();
    let path = format!(
        "/data/owners/{}/files/{MARK}",
        std::str::from_utf8(&hex).unwrap_or_default()
    );
    std::fs::metadata(&path)
        .unwrap_or_else(|e| panic!("{PHASE}: the file made in /spaces/{SPACE} is not {path}: {e}"));
    let _ = std::fs::remove_file(&path);
}
