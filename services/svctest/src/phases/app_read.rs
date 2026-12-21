// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/app_read.rs

//! procmgr's read of a file an app's seal names
//! (`procmgr_labels::READ_APP_FILE`, services/procmgr/docs/ipc-interface.md
//! § `READ_APP_FILE`): procmgr hands back the body of a file the seal lists,
//! checked against its line, for the app the request names by its root pin
//! and seal hash, and refuses a name the seal does not list and every file,
//! sub-listing or seal that differs from what the request and the seal state.
//!
//! The phase finds each app as procmgr's callers do
//! (`svctest_fixtures::apps`): it reads the row of the app's identifier from
//! the fixtures set, verified in the configuration role, and passes the store
//! directory the row's seal hash names.

use ipc::{IpcMessage, memmgr_labels, procmgr_errors, procmgr_labels};
use objsig::app::listing::Location;
use objsig::app::{Digest, Listing, Row, Set, store};
use objsig::enrol::Pin;
use std::os::seraph::{
    VerifiedRole, current_ipc_buf, namespace_lookup_dir, namespace_lookup_file, read_verified,
    root_dir_cap, startup_info,
};
use svctest_fixtures::apps::{
    APP_FIXTURES, AppDefect, HIDDEN_APP, IDENTITY_APP, INTERPRETER_APP, PREFIXED_APP, SCRIPT_APP,
    SECOND_APP, SECOND_PROGRAM, TestSet, needs_fixture_chain,
};

use crate::bootstrap::Caps;
use crate::runner::Phase;

/// The rights the phase asks for on an app's directory: procmgr looks its
/// files up and reads them (docs/namespace-model.md § Rights composition).
pub(crate) const DIRECTORY_RIGHTS: u64 =
    (namespace_protocol::rights::LOOKUP | namespace_protocol::rights::READ) as u64;

/// A seal path no fixture's seal lists.
const UNLISTED: &str = "bin/not-in-the-seal";

/// The apps of the fixtures set that verify and every pack writes, besides
/// the refusal fixtures whose seals do: more than
/// `process_table::app_read::SEAL_CACHE_LEN` (8) together, so the reads
/// evict, with or without the apps of the fixture chain.
const LAUNCH_APPS: [&str; 5] = [
    IDENTITY_APP,
    INTERPRETER_APP,
    SCRIPT_APP,
    HIDDEN_APP,
    SECOND_APP,
];

/// The phase's name, in its skip lines.
const PHASE: &str = "procmgr_app_read";

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: procmgr_app_read_phase,
    }]
}

/// The row of an app in a set, copied out, and the store that holds it.
#[derive(Clone, Copy)]
pub(crate) struct App
{
    pub(crate) pin: Pin,
    pub(crate) seal_hash: Digest,
    /// The install path of the store the app's directory lies in.
    pub(crate) store: &'static str,
}

/// The fixtures set's body, verified in the configuration role.
pub(crate) fn fixtures_set() -> std::os::seraph::VerifiedData
{
    let path = TestSet::Fixtures.set_path();
    let (cap, size) = namespace_lookup_file(root_dir_cap(), path)
        .unwrap_or_else(|e| panic!("app read: look up {path}: {e}"));
    read_verified(cap, size, path, VerifiedRole::Configuration)
        .unwrap_or_else(|e| panic!("app read: the verified read of {path}: {e}"))
}

/// The row of `identifier` in `set`, read from the root or from the
/// sub-listing that holds it; `None` when the set has none.
pub(crate) fn row(set: &Set<'_>, identifier: &str) -> Option<App>
{
    let copy = |row: Row<'_>| App {
        pin: *row.pin,
        seal_hash: *row.seal_hash,
        store: TestSet::Fixtures.store_path(),
    };
    match set.locate(identifier.as_bytes())
    {
        Location::Item(found) => Some(copy(found)),
        Location::Absent => None,
        Location::Listing { index, .. } =>
        {
            let path = format!("{}.{index}", TestSet::Fixtures.set_path());
            let bytes = std::fs::read(&path)
                .unwrap_or_else(|e| panic!("app read: read the set's sub-listing {path}: {e}"));
            let listing = Listing::open(&bytes, &set.contents, index)
                .unwrap_or_else(|e| panic!("app read: the set's sub-listing {path}: {e:?}"));
            listing.get(identifier.as_bytes()).map(copy)
        }
    }
}

/// The install path of the directory `app`'s seal hash names in its store.
pub(crate) fn directory_path(app: &App) -> String
{
    let name = store::directory_name(&app.seal_hash);
    let name = core::str::from_utf8(&name).expect("app read: a directory name is hex");
    format!("{}/{name}", app.store)
}

/// Have procmgr verify the seals of `process_table::app_read::SEAL_CACHE_LEN`
/// apps of the fixtures set whose seals are none of `except`'s, each by a
/// `READ_APP_FILE` of its manifest, so that its seal cache, which keeps the
/// roots of the last seals it verified or reused, holds no root of a seal of
/// `except` (`what`, for the messages).
pub(super) fn evict_seal_cache(except: &[&App], what: &str)
{
    let data = fixtures_set();
    let set = Set::parse(data.bytes()).expect("app read: the fixtures set parses");
    let mut seen: Vec<Digest> = except.iter().map(|app| app.seal_hash).collect();
    let mut evicting: usize = 0;
    let identifiers = LAUNCH_APPS
        .into_iter()
        .chain([PREFIXED_APP])
        .chain(APP_FIXTURES.iter().map(|fixture| fixture.identifier));
    for identifier in identifiers
    {
        if evicting == process_table::app_read::SEAL_CACHE_LEN
        {
            break;
        }
        let Some(app) = row(&set, identifier)
        else
        {
            continue;
        };
        if seen.contains(&app.seal_hash)
        {
            continue;
        }
        seen.push(app.seal_hash);
        if read_app_file(&app, &directory_path(&app), store::MANIFEST).is_ok()
        {
            evicting = evicting.saturating_add(1);
        }
    }
    assert_eq!(
        evicting,
        process_table::app_read::SEAL_CACHE_LEN,
        "app read: {what}: too few other seals verify to evict the seal cache"
    );
}

/// A file procmgr read for this process, until it is released: the reply
/// of a read that answers as `READ_VERIFIED` does, and the run's cap.
pub(super) struct AppFile
{
    pub(super) reply: procmgr_labels::ReadVerifiedReply,
    pub(super) cap: u64,
}

impl AppFile
{
    /// The body procmgr returned, copied out of a read-only mapping of the
    /// run.
    pub(super) fn body(&self) -> Vec<u8>
    {
        let aspace = startup_info().self_aspace;
        let pages = self.reply.pages;
        let range =
            std::os::seraph::reserve_pages(pages).expect("app read: reserve the copy's range");
        let va = range.va_start();
        // SAFETY: `range` is a fresh reservation owned here, VA no Rust
        // object occupies.
        unsafe {
            std::os::seraph::mem_map_funded(self.cap, aspace, va, 0, pages, syscall::MAP_READ)
        }
        .expect("app read: map the copy");
        let len = usize::try_from(self.reply.body_len).expect("app read: the length fits a usize");
        // SAFETY: the run is mapped read-only at `va` for `pages` pages,
        // which hold `body_len` bytes (checked by procmgr's reply and the
        // mapping's success), and nothing writes it while the slice lives.
        let body = unsafe { core::slice::from_raw_parts(va as *const u8, len) }.to_vec();
        // SAFETY: as above; no reference into the span outlives this line.
        unsafe { syscall::mem_unmap(aspace, va, pages) }.expect("app read: unmap the copy");
        std::os::seraph::unreserve_pages(range);
        body
    }
}

impl Drop for AppFile
{
    fn drop(&mut self)
    {
        let _ = syscall::cap_delete(self.cap);
        let release = IpcMessage::builder(memmgr_labels::RELEASE_MEMORY_CAPS)
            .word(0, 1)
            .word(1, self.reply.region)
            .build();
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer
        // page.
        let reply =
            unsafe { ipc::ipc_call(startup_info().memmgr_endpoint, &release, current_ipc_buf()) };
        assert!(
            reply.is_ok_and(|reply| reply.label == ipc::memmgr_errors::SUCCESS),
            "app read: RELEASE_MEMORY_CAPS of the copy"
        );
    }
}

/// `READ_APP_FILE` of `path` from the app `app` names, in the directory at
/// `directory`: the file, or procmgr's refusal code.
fn read_app_file(app: &App, directory: &str, path: &str) -> Result<AppFile, u64>
{
    let cap = namespace_lookup_dir(root_dir_cap(), directory, DIRECTORY_RIGHTS)
        .unwrap_or_else(|e| panic!("app read: look up {directory}: {e}"));
    let request = procmgr_labels::ReadAppFileRequest {
        pin: app.pin,
        seal_hash: app.seal_hash,
        path: path.as_bytes(),
    };
    let mut words = [0u64; procmgr_labels::READ_APP_FILE_MAX_WORDS];
    let count = request
        .encode(&mut words)
        .unwrap_or_else(|| panic!("app read: {path} does not fit the request"));
    let msg = IpcMessage::builder(procmgr_labels::READ_APP_FILE)
        .words(0, words.get(..count).unwrap_or(&[]))
        .cap(cap)
        .build();
    let reply = crate::ipc_util::procmgr_call(startup_info().procmgr_endpoint, &msg);
    // The directory cap is gone whatever the outcome: one the call moved has
    // a stale handle, whose delete fails, and one a failed call or a refused
    // transfer left here is freed (docs/ipc-design.md § Message Format).
    let _ = syscall::cap_delete(cap);
    let reply = reply
        .unwrap_or_else(|e| panic!("app read: READ_APP_FILE of {path}: ipc_call failed ({e})"));
    let caps = reply.caps();
    if reply.label != procmgr_errors::SUCCESS
    {
        assert!(
            caps.is_empty(),
            "app read: a refusal of {path} carried caps"
        );
        return Err(reply.label);
    }
    let answer = procmgr_labels::ReadVerifiedReply::decode(reply.words());
    let (Some(answer), [cap]) = (answer, caps)
    else
    {
        panic!("app read: the reply for {path} is malformed");
    };
    Ok(AppFile {
        reply: answer,
        cap: *cap,
    })
}

/// Read `path` of `app` and assert it is refused with `want`.
fn expect_refused(app: &App, directory: &str, path: &str, want: u64, what: &str)
{
    match read_app_file(app, directory, path)
    {
        Ok(_) => panic!("app read: {what}: read back, not refused"),
        Err(got) => assert_eq!(
            got, want,
            "app read: {what}: refused with {got}, not {want}"
        ),
    }
}

/// Read `path` of `app` and assert procmgr returned the file in its
/// directory, reported under the row's root pin; the file.
fn expect_read(app: &App, directory: &str, path: &str) -> AppFile
{
    let file = read_app_file(app, directory, path)
        .unwrap_or_else(|code| panic!("app read: {directory}/{path}: refused with {code}"));
    let size = std::fs::metadata(format!("{directory}/{path}"))
        .unwrap_or_else(|e| panic!("app read: stat {directory}/{path}: {e}"))
        .len();
    assert_eq!(
        file.reply.body_len, size,
        "app read: the length of {directory}/{path}"
    );
    assert_eq!(
        file.reply.pin, app.pin,
        "app read: the root pin reported for {path}"
    );
    file
}

/// 1. A program file of an app reads back as the store holds it.
/// 2. A name the seal does not list is refused `NOT_IN_SEAL`.
/// 3. Each refusal fixture whose files, seal or row are broken is refused
///    as its defect says ([`expect_fixture`]); the fixture chain's apps,
///    which a pack without its keys does not write, are skipped by name when
///    the set lacks them.
/// 4. The manifest of every app of the set whose seal verifies reads back,
///    twice over: more seals than procmgr's seal cache holds, so the second
///    pass reads seals the first evicted.
fn procmgr_app_read_phase(_caps: &Caps)
{
    let data = fixtures_set();
    let set = Set::parse(data.bytes()).expect("app read: the fixtures set parses");
    let second = row(&set, SECOND_APP).expect("app read: the set's row of the second app");
    let second_dir = directory_path(&second);
    let program = expect_read(&second, &second_dir, SECOND_PROGRAM);
    let stored = std::fs::read(format!("{second_dir}/{SECOND_PROGRAM}"))
        .expect("app read: read the second app's program");
    assert!(
        program.body() == stored,
        "app read: the body of {SECOND_PROGRAM}"
    );
    drop(program);
    expect_refused(
        &second,
        &second_dir,
        UNLISTED,
        procmgr_errors::NOT_IN_SEAL,
        "a name the seal does not list",
    );

    let mut verifying = Vec::new();
    for identifier in LAUNCH_APPS
    {
        verifying.push(
            row(&set, identifier).unwrap_or_else(|| panic!("app read: no row of {identifier}")),
        );
    }
    // A pack under an identity without the fixture chain's keys writes none
    // of the apps that need it (`needs_fixture_chain`): their control's row
    // is absent exactly when theirs are.
    let chained = row(&set, PREFIXED_APP);
    match chained
    {
        Some(app) => verifying.push(app),
        None => skip_unchained(PREFIXED_APP),
    }
    for fixture in APP_FIXTURES
    {
        let Some(app) = row(&set, fixture.identifier)
        else
        {
            assert!(
                chained.is_none() && needs_fixture_chain(fixture.identifier),
                "app read: no row of {}",
                fixture.identifier
            );
            skip_unchained(fixture.identifier);
            continue;
        };
        assert!(
            chained.is_some() || !needs_fixture_chain(fixture.identifier),
            "app read: a row of {} without the fixture chain's control",
            fixture.identifier
        );
        if expect_fixture(&app, fixture.identifier, fixture.entry, fixture.defect)
        {
            verifying.push(app);
        }
    }
    assert!(
        verifying.len() > process_table::app_read::SEAL_CACHE_LEN,
        "app read: {} verifying seals do not outnumber the seal cache",
        verifying.len()
    );
    for _ in 0..2
    {
        for app in &verifying
        {
            drop(expect_read(app, &directory_path(app), store::MANIFEST));
        }
    }
}

/// Report by name the read of `identifier` skipped because the build
/// identity holds no key of the fixture chain, which signs it.
fn skip_unchained(identifier: &str)
{
    std::os::seraph::log!(
        "phase={PHASE} skipped: {identifier}: the build identity holds no fixture chain keys"
    );
}

/// Read the executable of the refusal fixture `identifier`, entry `entry`,
/// broken as `defect` says, and assert procmgr answers as the defect says:
/// a broken file, sub-listing or seal hash refused, the seal of a wrong pin,
/// a broken root or a key outside its prefix refused `SIGNATURE_REFUSED`;
/// every other fixture's file read back. Whether the fixture's seal
/// verifies.
///
/// The wrong-identifier fixture reads back: the request names the app by
/// root pin and seal hash alone, and the seal verifies under the identifier
/// its records name; a create, which names the identifier, refuses it.
fn expect_fixture(app: &App, identifier: &str, entry: &str, defect: AppDefect) -> bool
{
    let directory = directory_path(app);
    let exec = format!("bin/{entry}");
    let refusal = match defect
    {
        // A read of a file checks the file, whatever body procmgr retains.
        AppDefect::ChangedFile
        | AppDefect::ChangedShared
        | AppDefect::MissingFile
        | AppDefect::FileLength
        | AppDefect::ListingHash => procmgr_errors::FILE_MISMATCH,
        AppDefect::WrongSealHash => procmgr_errors::SEAL_MISMATCH,
        AppDefect::WrongPin
        | AppDefect::LineRole
        | AppDefect::IdentifierOutsidePrefix
        | AppDefect::GroupOutsidePrefix
        | AppDefect::PrefixNotUnder => procmgr_errors::SIGNATURE_REFUSED,
        AppDefect::BelowFloor
        | AppDefect::WrongIdentifier
        | AppDefect::InterpreterUnnamed
        | AppDefect::InterpreterUnmarked =>
        {
            drop(expect_read(app, &directory, &exec));
            return true;
        }
    };
    expect_refused(app, &directory, &exec, refusal, identifier);
    matches!(
        defect,
        AppDefect::ChangedFile
            | AppDefect::ChangedShared
            | AppDefect::MissingFile
            | AppDefect::FileLength
    )
}
