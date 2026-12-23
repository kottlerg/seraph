// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/apps/test_sets.rs

//! The test sets (`svctest_fixtures::apps`): each a set under
//! `/system/tests/apps/` beside its store, holding the test apps svctest's
//! procmgr phases and usertest launch, and, in the fixtures set, the refusal
//! fixtures.
//!
//! A refusal fixture is an app no packer would write: the packer refuses each
//! of their defects, so the refusal writer ([`write_refusals`]) builds them
//! past it. It writes only into a test set's store and set, whose install rows
//! give them the test role ([`test_install`]), so only an image that holds
//! the test features (a services-layer image or a test image) carries one, and
//! the image check refuses a test-role file in any other image and a broken
//! store entry the catalogue does not name.
//!
//! Every program file of a test app but usertest's and stdiotest's is a copy
//! of the body of the installed `program-modes` fixture, which a test app's
//! argument runs in its `app` mode: it reports its identity and creates from the
//! apps it names; the leader app's is the installed `leader` fixture's, which
//! sessiond runs as the leader of the services layer's `app-leader` profile,
//! and its data file `svctest_fixtures::apps::LEADER_CHANGED_FILE` has a block
//! its store copy changes; the crashme app's is the installed `crashme`
//! fixture's, which a session leader launches as a job; the server app's and
//! the reader app's are the `leader` fixture's too, the reader's launched as a
//! job. usertest's app packs
//! the installed usertest, its plan file and its testers, and stdiotest's the
//! installed `stdiotest` fixture.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use objsig::app::{Callers, Presents, Seal};
use objsig::enrol::Pin;
use objsig::{Role, RoleSet};
use svctest_fixtures::apps::{
    self as catalogue, AppDefect, AppFixture, HIDDEN_EXEC, INTERPRETER_EXEC, SECOND_EXEC, TestSet,
};

use super::manifest::{self, ManifestEntry, Requests};
use super::{
    APP_SET_SEQUENCE, AppSpec, EntrySpec, FileSpec, Interpreters, Layout, Packed, Row, Triple,
    encode_set, pack, pack_unagreed, sign_seal, write_set, write_store,
};
use crate::arch::Arch;
use crate::error::{Context, Result, bail, ensure, err};
use crate::layers;
use crate::signing::{self, FixtureKey, Signer};
use crate::util::step;

/// The installed program every test app's program files copy, relative to
/// the sysroot.
pub const PROGRAM_SOURCE: &str = "system/tests/fixtures/programs/program-modes";

/// The installed program the leader app's executable copies, relative to the
/// sysroot: the services layer's session leader, which the build installs
/// beside [`PROGRAM_SOURCE`].
pub const LEADER_SOURCE: &str = "system/tests/fixtures/programs/leader";

/// The installed program the crashme app's executable copies, relative to
/// the sysroot: the crash fixture a session leader launches as a job by the
/// app's path, which the build installs beside [`PROGRAM_SOURCE`].
pub const CRASHME_SOURCE: &str = "system/tests/fixtures/programs/crashme";

/// The installed usertest, relative to the sysroot: the executable of the
/// entry of [`USERTEST_APP`] that leads the test profile's session.
pub const USERTEST_SOURCE: &str = "system/tests/usertest";

/// usertest's installed plan file, relative to the sysroot: the data file of
/// [`USERTEST_APP`] that usertest reads through its bundle.
pub const PLAN_SOURCE: &str = "system/tests/usertest.conf";

/// The directory of the installed per-program testers, relative to the
/// sysroot: each is the executable of a hidden entry of [`USERTEST_APP`].
pub const TESTERS_SOURCE: &str = "system/tests/programs";

/// The installed `stdiotest` fixture, relative to the sysroot: the
/// executable of [`STDIOTEST_APP`]'s entry.
pub const STDIOTEST_SOURCE: &str = "system/tests/fixtures/programs/stdiotest";

/// The installed programs the services layer's test sets copy, relative to
/// the sysroot: the fixtures set's apps copy all three, and the composition
/// set's copy the fixtures set's. A services-layer sysroot installs all
/// three.
pub const SERVICES_SOURCES: [&str; 3] = [PROGRAM_SOURCE, LEADER_SOURCE, CRASHME_SOURCE];

/// The installed files the programs layer's test set ([`PROGRAMS`]) copies,
/// relative to the sysroot, beside its installed testers: only a sysroot
/// that installs usertest installs them.
pub const PROGRAMS_SOURCES: [&str; 4] = [
    PROGRAM_SOURCE,
    USERTEST_SOURCE,
    PLAN_SOURCE,
    STDIOTEST_SOURCE,
];

/// The version every test app's seal carries.
const VERSION: &str = "1";

/// Where a test set lies: its set and its store, by install path, and the
/// installed files its apps copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place
{
    /// The set's install path.
    pub set: &'static str,
    /// The install path of its store.
    pub store: &'static str,
    /// The installed files its apps copy, relative to the sysroot: the pack
    /// writes the set into a sysroot that installs every one, and an image
    /// that installs every one holds the set wherever its kind holds it.
    pub sources: &'static [&'static str],
}

impl Place
{
    /// The place of the services layer's test set `set`.
    #[must_use]
    pub const fn of(set: TestSet) -> Self
    {
        Self {
            set: set.set_path(),
            store: set.store_path(),
            sources: &SERVICES_SOURCES,
        }
    }
}

/// The programs layer's test set: the `library` app and the apps usertest
/// launches, which only an image holding usertest holds. It lies in a
/// directory of its own, which the programs layer's install row places.
pub const PROGRAMS: Place = Place {
    set: "/system/tests/apps/programs/usertest.set",
    store: "/system/tests/apps/programs/usertest",
    sources: &PROGRAMS_SOURCES,
};

/// Every test set, the services layer's and the programs layer's.
pub const PLACES: [Place; 3] = [
    Place::of(TestSet::Fixtures),
    Place::of(TestSet::Composition),
    PROGRAMS,
];

/// The `library` app of [`PROGRAMS`].
pub const LIBRARY_APP: &str = "test.seraph.library";

/// usertest's app in [`PROGRAMS`]: the hidden entry `usertest`, which leads
/// the test profile's session, a hidden entry per installed tester, which
/// usertest launches by its executable `testers/<name>`, and the plan file.
pub const USERTEST_APP: &str = "test.seraph.usertest";

/// The data file of [`USERTEST_APP`] that is usertest's plan file.
pub const PLAN_FILE: &str = "usertest.conf";

/// The directory of [`USERTEST_APP`]'s bundle that holds the testers'
/// executables.
pub const TESTERS_DIR: &str = "testers";

/// The app of [`PROGRAMS`] whose entry `stdiotest` the shell's tester has
/// the shell launch by its path, its stdin forwarded.
pub const STDIOTEST_APP: &str = "test.seraph.stdiotest";

/// The app of [`PROGRAMS`] whose entries the shell's tester has the shell
/// launch: `display`, which presents `display`, so the shell refuses it, and
/// `plain`, which asks nothing, so its view holds no `/files` and it starts
/// at `/`.
pub const SHELL_TARGETS_APP: &str = "test.seraph.shell.targets";

/// The library app's data file of less than a block, and its length.
pub const SMALL_FILE: &str = "share/small";
const SMALL_LEN: usize = 100;

/// The library app's data file of several blocks, which its broken copies
/// break.
pub const LARGE_FILE: &str = "share/large";

/// The library app's data file of 1 MiB whose open and read usertest times,
/// the cost of a block-checked read docs/limits.md states; its broken copies
/// do not carry it.
pub const TIMED_FILE: &str = "share/timed";
const TIMED_LEN: usize = 1 << 20;

/// The file a broken copy's directory holds and its seal does not name.
pub const UNNAMED_FILE: &str = "share/unnamed";

/// How a broken copy of the library app differs from its seal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrokenFile
{
    /// A byte of [`LARGE_FILE`]'s second block is changed.
    Changed,
    /// [`LARGE_FILE`] is one byte short.
    Short,
    /// [`LARGE_FILE`] is one byte long.
    Long,
    /// The directory holds [`UNNAMED_FILE`] besides the seal's files.
    Unnamed,
    /// A byte of [`LARGE_FILE`]'s tree file, in its top node, is changed.
    Node,
    /// [`LARGE_FILE`]'s tree file is absent.
    NoTree,
}

/// The broken copies of the library app the programs set holds, each under
/// an identifier of its own, its seal the library app's but for the
/// identifier: the view service refuses to serve the file each breaks
/// (services/viewd/docs/apps.md), which usertest checks, and the image check
/// finds exactly the fault each is broken with.
pub const BROKEN_LIBRARIES: [(&str, BrokenFile); 6] = [
    ("test.seraph.library.changed", BrokenFile::Changed),
    ("test.seraph.library.short", BrokenFile::Short),
    ("test.seraph.library.long", BrokenFile::Long),
    ("test.seraph.library.unnamed", BrokenFile::Unnamed),
    ("test.seraph.library.node", BrokenFile::Node),
    ("test.seraph.library.notree", BrokenFile::NoTree),
];

/// The broken-data app of [`PROGRAMS`], whose entry's name is the last
/// component of its identifier: its seal names the files [`BROKEN_CHANGED`]
/// and [`BROKEN_SHORT`], each the length of the library app's large file, and
/// its directory breaks them and holds [`UNNAMED_FILE`] besides, which usertest
/// reads through the app's bundle and finds refused.
pub const BROKEN_APP: &str = "test.seraph.broken";

/// The broken-data app's file whose second block is changed
/// ([`BrokenFile::Changed`]).
pub const BROKEN_CHANGED: &str = "share/block";

/// The broken-data app's file that is one byte short ([`BrokenFile::Short`]).
pub const BROKEN_SHORT: &str = "share/short";

/// The app of [`PROGRAMS`] whose manifest disagrees with its seal's entry
/// table, the view service refusing its launch `MANIFEST_REFUSED`; its
/// manifest names another `exec` for its entry, and the packer seals it
/// unchecked ([`pack_unagreed`]).
pub const DISAGREEING_APP: &str = "test.seraph.disagrees";

/// Whether the sysroot-relative `path` lies in a test set's store.
pub fn in_test_store(path: &Path) -> bool
{
    PLACES
        .iter()
        .any(|place| path.starts_with(place.store.trim_start_matches('/')))
}

/// An entry of `exec` presenting `presents`, launched by `any` caller.
fn entry(name: &str, exec: &str, presents: Presents) -> ManifestEntry
{
    ManifestEntry {
        entry: EntrySpec {
            name: name.to_owned(),
            exec: exec.to_owned(),
            presents,
            callers: Callers::Any,
            hidden: false,
            interpreter: false,
            runs_unsealed: false,
            interpreted: None,
        },
        requests: Requests::default(),
    }
}

/// A test app: `identifier` with `entries`, `groups` and `files`, and the
/// manifest that states them.
fn test_app(
    identifier: &str,
    groups: &[&str],
    entries: &[ManifestEntry],
    mut files: Vec<FileSpec>,
) -> AppSpec
{
    let groups: Vec<String> = groups.iter().map(|group| (*group).to_owned()).collect();
    files.push(FileSpec {
        path: objsig::app::store::MANIFEST.to_owned(),
        role: Role::Data,
        bytes: manifest::text(&groups, entries),
    });
    AppSpec {
        identifier: identifier.to_owned(),
        version: VERSION.to_owned(),
        library: false,
        groups,
        entries: entries.iter().map(|entry| entry.entry.clone()).collect(),
        files,
    }
}

/// A program-role file at `path` holding `bytes`.
fn program(path: &str, bytes: &[u8]) -> FileSpec
{
    FileSpec {
        path: path.to_owned(),
        role: Role::Program,
        bytes: bytes.to_vec(),
    }
}

/// A data file at `path` holding `bytes`.
fn data(path: &str, bytes: Vec<u8>) -> FileSpec
{
    FileSpec {
        path: path.to_owned(),
        role: Role::Data,
        bytes,
    }
}

/// An app of one entry, `name`, presenting `none`, whose executable
/// `bin/<name>` is `program_bytes`.
pub(super) fn one_entry_app(identifier: &str, name: &str, program_bytes: &[u8]) -> AppSpec
{
    let exec = format!("bin/{name}");
    test_app(
        identifier,
        &[],
        &[entry(name, &exec, Presents::None)],
        vec![program(&exec, program_bytes)],
    )
}

/// An app of the entry `name`, as [`one_entry_app`]'s, and the hidden entry
/// `leader`, presenting `none`, whose executable `bin/<leader>` is
/// `leader_bytes`: an app that leads a session and launches `name`.
pub(super) fn app_with_leader(
    identifier: &str,
    (name, program_bytes): (&str, &[u8]),
    (leader, leader_bytes): (&str, &[u8]),
) -> AppSpec
{
    let exec = format!("bin/{name}");
    let leader_exec = format!("bin/{leader}");
    let mut hidden = entry(leader, &leader_exec, Presents::None);
    hidden.entry.hidden = true;
    test_app(
        identifier,
        &[],
        &[entry(name, &exec, Presents::None), hidden],
        vec![
            program(&exec, program_bytes),
            program(&leader_exec, leader_bytes),
        ],
    )
}

/// The apps of a set being packed, by identifier, under the pin of their
/// rows: what an interpreted entry's triple is checked against.
struct SetApps
{
    pin: Pin,
    apps: BTreeMap<String, Vec<u8>>,
}

impl SetApps
{
    /// Record `packed`, whose seal's root is `root`.
    fn add(&mut self, packed: &Packed, root: &[u8])
    {
        self.apps.insert(packed.identifier.clone(), root.to_vec());
    }
}

impl Interpreters for SetApps
{
    fn admit(&self, triple: &Triple) -> Result<()>
    {
        ensure!(
            triple.pin == self.pin,
            "{} under another root than the set's apps",
            triple.identifier
        );
        let root = self
            .apps
            .get(&triple.identifier)
            .with_context(|| format!("no app of the set is {}", triple.identifier))?;
        let seal = Seal::parse(root).map_err(|e| err!("{}: {e:?}", triple.identifier))?;
        let marked = seal
            .entry(triple.entry.as_bytes())
            .is_some_and(|entry| entry.interpreter);
        ensure!(
            marked,
            "{}'s seal does not mark entry {} interpreter",
            triple.identifier,
            triple.entry
        );
        Ok(())
    }
}

/// The interpreters of the refusal writer: any triple, since two of its
/// fixtures name an interpreter the packer refuses.
struct AnyInterpreter;

impl Interpreters for AnyInterpreter
{
    fn admit(&self, _: &Triple) -> Result<()>
    {
        Ok(())
    }
}

/// A packed set: its apps, its rows, and the apps its store holds besides
/// its rows' (a row may name the directory of another's seal).
struct PackedSet
{
    store: Vec<Packed>,
    rows: Vec<Row>,
}

impl PackedSet
{
    fn new() -> Self
    {
        Self {
            store: Vec::new(),
            rows: Vec::new(),
        }
    }

    /// Add `packed` to the store and its row under `pin`.
    fn push(&mut self, packed: Packed, pin: Pin)
    {
        self.rows.push(Row::of(&packed, pin));
        self.store.push(packed);
    }
}

/// The signing of a test set: the build's signer and its root's pin.
struct Signing<'a>
{
    signer: &'a Signer,
    pin: Pin,
    arch: Arch,
}

impl Signing<'_>
{
    /// `spec` packed through the packer with the interpreters
    /// `interpreters`, its seal laid out as `layout` says, signed by the
    /// build's key; and its seal's root.
    fn pack_in(
        &self,
        spec: &AppSpec,
        layout: Layout,
        interpreters: &dyn Interpreters,
    ) -> Result<(Packed, Vec<u8>)>
    {
        let packed = pack(spec, layout, interpreters, &|body| {
            sign_seal(self.signer, body, &spec.identifier)
        })?;
        let root = signing::body_of(&packed.seal)?.to_vec();
        Ok((packed, root))
    }

    /// `spec` packed as `layout` says, any interpreter admitted, signed by
    /// the build's key: a refusal fixture before it is broken.
    fn pack(&self, spec: &AppSpec, layout: Layout) -> Result<Packed>
    {
        pack(spec, layout, &AnyInterpreter, &|body| {
            sign_seal(self.signer, body, &spec.identifier)
        })
    }
}

/// Write into the sysroot at `sysroot` each test set whose
/// [`Place::sources`] it installs, signed by `signer` for `arch`; returns
/// how many sets were written. A set whose sources are not all installed (a
/// services-layer sysroot, a build of some components alone) is removed.
///
/// # Errors
///
/// On an I/O failure; the errors of the packer and of the refusal writer.
pub fn pack_test_sets(signer: &Signer, sysroot: &Path, arch: Arch) -> Result<usize>
{
    let installed = |place: Place| {
        place
            .sources
            .iter()
            .all(|source| sysroot.join(source).is_file())
    };
    for place in PLACES.into_iter().filter(|place| !installed(*place))
    {
        remove_test_set(sysroot, place)?;
    }
    if !PLACES.into_iter().any(installed)
    {
        return Ok(0);
    }
    let source = sysroot.join(PROGRAM_SOURCE);
    let bytes = fs::read(&source).with_context(|| format!("reading {}", source.display()))?;
    let body = signing::body_of(&bytes)?.to_vec();
    let signing = Signing {
        signer,
        pin: signer.root_pin()?,
        arch,
    };
    let [fixtures_place, composition_place, programs_place] = PLACES;
    if installed(fixtures_place)
    {
        let leader_source = sysroot.join(LEADER_SOURCE);
        let leader_bytes = fs::read(&leader_source)
            .with_context(|| format!("reading {}", leader_source.display()))?;
        let leader = signing::body_of(&leader_bytes)?;
        let crashme_source = sysroot.join(CRASHME_SOURCE);
        let crashme_bytes = fs::read(&crashme_source)
            .with_context(|| format!("reading {}", crashme_source.display()))?;
        let crashme = signing::body_of(&crashme_bytes)?;
        let fixtures = fixtures_set(&signing, &body, leader, crashme)?;
        let composition = composition_set(&signing, &body, &fixtures)?;
        write_test_set(signer, sysroot, fixtures_place, &fixtures)?;
        write_test_set(signer, sysroot, composition_place, &composition)?;
    }
    if installed(programs_place)
    {
        let programs = programs_set(&signing, &body, usertest_apps(&signing, sysroot, &body)?)?;
        write_test_set(signer, sysroot, programs_place, &programs)?;
    }
    Ok(PLACES.into_iter().filter(|place| installed(*place)).count())
}

/// Remove the test set at `place` from the sysroot at `sysroot`: its set
/// and its store, where a pack left them.
///
/// # Errors
///
/// On an I/O failure.
fn remove_test_set(sysroot: &Path, place: Place) -> Result<()>
{
    let set = sysroot.join(place.set.trim_start_matches('/'));
    if set.exists()
    {
        fs::remove_file(&set).with_context(|| format!("removing {}", set.display()))?;
    }
    let store = sysroot.join(place.store.trim_start_matches('/'));
    if store.exists()
    {
        fs::remove_dir_all(&store).with_context(|| format!("removing {}", store.display()))?;
    }
    Ok(())
}

/// The install path of `path`, relative to the sysroot, checked to carry the
/// test role, so the refusal writer writes nothing an image without the test
/// features holds.
///
/// # Errors
///
/// When no install row places `path`, or its row's role is not the test
/// role.
pub(super) fn test_install(path: &str) -> Result<&str>
{
    let relative = path.trim_start_matches('/');
    let row =
        layers::install_row(relative).with_context(|| format!("no install row places {path}"))?;
    ensure!(
        row.role == layers::Role::Test,
        "{path} is not a test feature, and a test set is written only where the test role lies"
    );
    Ok(relative)
}

/// Write `packed` as the test set at `place`: its store and its signed set.
///
/// # Errors
///
/// Those of [`test_install`], [`write_store`], [`encode_set`] and
/// [`write_set`].
fn write_test_set(signer: &Signer, sysroot: &Path, place: Place, packed: &PackedSet) -> Result<()>
{
    let store = test_install(place.store)?;
    let install = test_install(place.set)?;
    write_store(&sysroot.join(store), &packed.store)?;
    let encoded = encode_set(&packed.rows, APP_SET_SEQUENCE)?;
    write_set(signer, sysroot, install, &encoded)?;
    Ok(())
}

/// The leader app of the fixtures set: its hidden entry `leader`, whose
/// executable is the leader fixture's body `leader`, asking owner storage and
/// settings, and its [`catalogue::LEADER_CHANGED_FILE`].
fn leader_app(leader: &[u8]) -> AppSpec
{
    let exec = format!("bin/{}", catalogue::LEADER_ENTRY);
    let mut leader_entry = entry(catalogue::LEADER_ENTRY, &exec, Presents::None);
    leader_entry.entry.hidden = true;
    leader_entry.requests = Requests {
        storage: true,
        settings: true,
        ..Requests::NONE
    };
    test_app(
        catalogue::LEADER_APP,
        &[catalogue::LEADER_GROUP],
        &[leader_entry],
        vec![
            program(&exec, leader),
            data(
                catalogue::LEADER_CHANGED_FILE,
                pattern(LEADER_CHANGED_LEN, 5),
            ),
        ],
    )
}

/// The server app of the fixtures set: its hidden entry `server`, whose
/// executable is the leader fixture's body `leader`, asking `files`, `home` and
/// `temp`, and presenting none.
fn server_app(leader: &[u8]) -> AppSpec
{
    let exec = format!("bin/{}", catalogue::SERVER_ENTRY);
    let mut server_entry = entry(catalogue::SERVER_ENTRY, &exec, Presents::None);
    server_entry.entry.hidden = true;
    server_entry.requests = Requests {
        asks: Some("files home temp"),
        ..Requests::NONE
    };
    test_app(
        catalogue::SERVER_APP,
        &[],
        &[server_entry],
        vec![program(&exec, leader)],
    )
}

/// The reader app of the fixtures set: its one shown entry `reader`, whose
/// executable is the leader fixture's body `leader`, asking `crashd.read`
/// and `logd.read`, which a session's image grants grant it by.
fn reader_app(leader: &[u8]) -> AppSpec
{
    let mut reader_entry = entry(
        catalogue::READER_ENTRY,
        catalogue::READER_EXEC,
        Presents::None,
    );
    reader_entry.requests = Requests {
        asks: Some("crashd.read logd.read"),
        ..Requests::NONE
    };
    test_app(
        catalogue::READER_APP,
        &[],
        &[reader_entry],
        vec![program(catalogue::READER_EXEC, leader)],
    )
}

/// The fixtures set: the apps svctest's procmgr phases launch, the leader
/// app ([`leader_app`]), whose executable is `leader` and whose
/// [`catalogue::LEADER_CHANGED_FILE`] its store copy changes, the server app
/// ([`server_app`]), whose executable is `leader` too, the agents app,
/// whose one entry carries `runs-unsealed`, the crashme app,
/// whose one shown entry's executable is `crashme`, the reader app
/// ([`reader_app`]), whose executable is `leader`, then the refusal
/// fixtures.
///
/// # Errors
///
/// Those of the packer and of [`write_refusals`]; when the leader app's
/// changed file lacks its changed block.
fn fixtures_set(
    signing: &Signing<'_>,
    body: &[u8],
    leader: &[u8],
    crashme: &[u8],
) -> Result<PackedSet>
{
    let mut set = PackedSet::new();
    let mut apps = SetApps {
        pin: signing.pin,
        apps: BTreeMap::new(),
    };
    let mut interp_run = entry(
        catalogue::INTERPRETER_ENTRY,
        INTERPRETER_EXEC,
        Presents::None,
    );
    interp_run.entry.interpreter = true;
    let mut script = entry(catalogue::SCRIPT_ENTRY, "bin/script", Presents::None);
    script.entry.interpreted = Some(Triple {
        pin: signing.pin,
        identifier: catalogue::INTERPRETER_APP.to_owned(),
        entry: catalogue::INTERPRETER_ENTRY.to_owned(),
    });
    let mut hidden = entry(catalogue::HIDDEN_ENTRY, HIDDEN_EXEC, Presents::None);
    hidden.entry.hidden = true;
    // The job-leader session's leader: procmgr refuses it CREATE_UNSEALED as
    // a job root, whatever its entry carries.
    hidden.entry.runs_unsealed = true;
    // The interpreter precedes the app whose entry names it.
    let specs = [
        one_entry_app(catalogue::IDENTITY_APP, catalogue::IDENTITY_ENTRY, body),
        test_app(
            catalogue::INTERPRETER_APP,
            &[],
            &[
                interp_run,
                entry(catalogue::PLAIN_ENTRY, "bin/interp", Presents::None),
            ],
            vec![program("bin/interp", body)],
        ),
        test_app(
            catalogue::SCRIPT_APP,
            &[],
            &[script],
            vec![program("bin/script", SCRIPT)],
        ),
        test_app(
            catalogue::HIDDEN_APP,
            &[],
            &[
                hidden,
                entry(catalogue::SHOWN_ENTRY, "bin/hidden", Presents::None),
            ],
            vec![program("bin/hidden", body)],
        ),
        leader_app(leader),
        server_app(leader),
        test_app(
            catalogue::SECOND_APP,
            &[],
            &[entry(catalogue::SECOND_ENTRY, SECOND_EXEC, Presents::None)],
            vec![
                program(SECOND_EXEC, body),
                program(catalogue::SECOND_PROGRAM, body),
            ],
        ),
        agents_app(body),
        test_app(
            catalogue::CRASHME_APP,
            &[],
            &[entry(
                catalogue::CRASHME_ENTRY,
                catalogue::CRASHME_EXEC,
                Presents::None,
            )],
            vec![program(catalogue::CRASHME_EXEC, crashme)],
        ),
        reader_app(leader),
    ];
    for spec in &specs
    {
        // The second app's seal lists its files in sub-listings, so a create
        // of its programs reads a line from one.
        let layout = if spec.identifier == catalogue::SECOND_APP
        {
            Layout::Listings
        }
        else
        {
            Layout::Fit
        };
        let (mut packed, root) = signing.pack_in(spec, layout, &apps)?;
        apps.add(&packed, &root);
        if spec.identifier == catalogue::LEADER_APP
        {
            change_block(
                &mut packed,
                catalogue::LEADER_CHANGED_FILE,
                catalogue::LEADER_CHANGED_BLOCK,
            )?;
        }
        set.push(packed, signing.pin);
    }
    write_refusals(signing, body, &mut set)?;
    Ok(set)
}

/// The agents app of the fixtures set: its one entry, carrying
/// `runs-unsealed`, whose executable is `body`.
fn agents_app(body: &[u8]) -> AppSpec
{
    let mut agents = entry(
        catalogue::AGENT_ENTRY,
        catalogue::AGENT_EXEC,
        Presents::None,
    );
    agents.entry.runs_unsealed = true;
    test_app(
        catalogue::AGENT_APP,
        &[],
        &[agents],
        vec![program(catalogue::AGENT_EXEC, body)],
    )
}

/// The text of the interpreted app's script, a program-role file its
/// interpreter's executable runs.
const SCRIPT: &[u8] = b"#!test.seraph.interp run\nexit 0\n";

/// The composition set: an app exporting the command name the identity app
/// exports in the fixtures set, and a row naming the identity app's
/// identifier and seal under another root pin, with that seal's directory
/// in this set's store. That pin is the machine test root's when the
/// identity holds one, which a session given the test statement trusts, so
/// the row reaches the first-root rule; otherwise [`other_pin`], whose row
/// the view service refuses as of a root its tree does not trust.
///
/// # Errors
///
/// Those of the packer.
fn composition_set(signing: &Signing<'_>, body: &[u8], fixtures: &PackedSet) -> Result<PackedSet>
{
    let mut set = PackedSet::new();
    let twin = one_entry_app(catalogue::COMMAND_TWIN_APP, catalogue::IDENTITY_ENTRY, body);
    let (packed, _) = signing.pack_in(&twin, Layout::Fit, &super::NoInterpreters)?;
    set.push(packed, signing.pin);
    let identity = fixtures
        .store
        .iter()
        .find(|packed| packed.identifier == catalogue::IDENTITY_APP)
        .context("the fixtures set holds the identity app")?
        .clone();
    let second = signing
        .signer
        .machine_root_key()
        .map_or_else(other_pin, objsig::enrol::pin);
    set.push(identity, second);
    Ok(set)
}

/// A root pin no store holds: the pin of a set row naming an app under
/// another root.
fn other_pin() -> Pin
{
    crypto::sha512(b"seraph test sets: a root pin no store holds")
}

/// The length of the library app's large data file: three whole blocks and a
/// part, so its hash tree has four leaves and a node.
const LARGE_LEN: usize = 3 * objsig::app::tree::BLOCK_LEN + 100;

/// The length of the leader app's changed file: three blocks, the last in
/// part.
const LEADER_CHANGED_LEN: usize = 2 * objsig::app::tree::BLOCK_LEN + 100;

/// `len` bytes of a fixed pattern, so every block of a file differs.
fn pattern(len: usize, seed: u8) -> Vec<u8>
{
    (0..len)
        .map(|index| {
            let byte = u8::try_from(index.checked_rem(251).unwrap_or(0)).unwrap_or(0);
            byte.wrapping_mul(7).wrapping_add(seed)
        })
        .collect()
}

/// The group the programs set's declaring apps name, which an entry holds
/// only when it declares `storage`.
const SHARED_GROUP: &str = "test.seraph.declares.shared";

/// The app of the programs set whose entry any caller may launch, with the
/// entry's name: a launch view's process launches it from a job badge.
const NESTED_APP: (&str, &str) = ("test.seraph.nested", "nested");

/// The app of the programs set whose entry any caller may launch and asks
/// `files`, with the entry's name: a launch view's process spawns it, and the
/// view service grants the ask from what that process holds.
const NESTED_FILES_APP: (&str, &str) = ("test.seraph.nested.files", "nested-files");

/// The asks and declarations of the programs set's test apps: each app's
/// identifier, its entry's name, and what the entry requests; an app that
/// declares names [`SHARED_GROUP`].
const REQUESTERS: [(&str, &str, Requests); 15] = [
    ("test.seraph.asks.none", "none", Requests::NONE),
    (
        "test.seraph.asks.files",
        "files",
        Requests {
            asks: Some("files"),
            ..Requests::NONE
        },
    ),
    (
        "test.seraph.asks.namespace-read",
        "namespace-read",
        Requests {
            asks: Some("namespace:read"),
            ..Requests::NONE
        },
    ),
    (
        "test.seraph.asks.temp",
        "temp",
        Requests {
            asks: Some("temp"),
            ..Requests::NONE
        },
    ),
    (
        "test.seraph.asks.temp-tmp",
        "temp-tmp",
        Requests {
            asks: Some("temp"),
            compat: Some("tmp"),
            ..Requests::NONE
        },
    ),
    (
        "test.seraph.asks.tmp-only",
        "tmp-only",
        Requests {
            compat: Some("tmp"),
            ..Requests::NONE
        },
    ),
    (
        "test.seraph.asks.home",
        "home",
        Requests {
            asks: Some("home"),
            ..Requests::NONE
        },
    ),
    (
        "test.seraph.asks.commands",
        "commands",
        Requests {
            asks: Some("commands runtime"),
            ..Requests::NONE
        },
    ),
    (
        "test.seraph.asks.volume",
        "volume",
        Requests {
            asks: Some("volume:media volume:wedged"),
            ..Requests::NONE
        },
    ),
    (
        "test.seraph.asks.consent",
        "consent",
        Requests {
            asks: Some("files"),
            ..Requests::NONE
        },
    ),
    (
        "test.seraph.asks.beyond",
        "beyond",
        Requests {
            asks: Some("files home"),
            ..Requests::NONE
        },
    ),
    (
        "test.seraph.asks.capability",
        "capability",
        Requests {
            asks: Some("pwrmgr.deny pwrmgr.shutdown"),
            ..Requests::NONE
        },
    ),
    (
        "test.seraph.asks.ungranted",
        "ungranted",
        Requests {
            asks: Some("pwrmgr.deny"),
            ..Requests::NONE
        },
    ),
    (
        "test.seraph.declares.storage",
        "storage",
        Requests {
            storage: true,
            settings: true,
            ..Requests::NONE
        },
    ),
    (
        "test.seraph.declares.settings",
        "settings",
        Requests {
            settings: true,
            ..Requests::NONE
        },
    ),
];

/// The library app's spec under `identifier`: a data file of less than a
/// block and one of several.
fn library_app(identifier: &str) -> AppSpec
{
    let mut library = test_app(
        identifier,
        &[],
        &[],
        vec![
            data(SMALL_FILE, pattern(SMALL_LEN, 1)),
            data(LARGE_FILE, pattern(LARGE_LEN, 2)),
        ],
    );
    library.library = true;
    library
}

/// The path of the tree file of `file` in `packed`'s directory.
///
/// # Errors
///
/// When `packed` lacks `file`, or it has no tree file.
fn large_tree(packed: &Packed, file: &str) -> Result<String>
{
    let bytes = packed
        .files
        .iter()
        .find(|(path, _)| path == file)
        .map(|(_, bytes)| bytes)
        .context("the large file")?;
    super::tree_file_path(bytes)?.context("the large file has no tree")
}

/// The library app under `identifier`, packed, and its files broken as
/// `broken` says.
///
/// # Errors
///
/// Those of the packer; when the packed app lacks [`LARGE_FILE`].
fn broken_library(signing: &Signing<'_>, identifier: &str, broken: BrokenFile) -> Result<Packed>
{
    let (mut packed, _) = signing.pack_in(
        &library_app(identifier),
        Layout::Fit,
        &super::NoInterpreters,
    )?;
    break_file(&mut packed, LARGE_FILE, broken)?;
    Ok(packed)
}

/// `packed`, its seal committed, broken past it as `broken` says of `file`:
/// for [`BrokenFile::Unnamed`], `file` is not used.
///
/// # Errors
///
/// When `packed` lacks `file`, or a block or tree file `broken` changes.
fn break_file(packed: &mut Packed, file: &str, broken: BrokenFile) -> Result<()>
{
    match broken
    {
        BrokenFile::Changed => change_block(packed, file, 1)?,
        BrokenFile::Short =>
        {
            file_mut(packed, file)?.pop();
        }
        BrokenFile::Long => file_mut(packed, file)?.push(0),
        BrokenFile::Unnamed => packed
            .files
            .push((UNNAMED_FILE.to_owned(), pattern(SMALL_LEN, 3))),
        BrokenFile::Node =>
        {
            let tree = large_tree(packed, file)?;
            let byte = packed
                .trees
                .iter_mut()
                .find(|(path, _)| *path == tree)
                .and_then(|(_, bytes)| bytes.get_mut(10))
                .context("the large file's tree file")?;
            *byte ^= 1;
        }
        BrokenFile::NoTree =>
        {
            let tree = large_tree(packed, file)?;
            packed.trees.retain(|(path, _)| *path != tree);
        }
    }
    Ok(())
}

/// The broken-data app ([`BROKEN_APP`]) packed, with a file whose second
/// block is changed, one a byte short and one its seal does not name, each
/// broken as the library app's copies are ([`break_file`]).
///
/// # Errors
///
/// Those of the packer and of [`break_file`].
fn broken_app(signing: &Signing<'_>, body: &[u8]) -> Result<Packed>
{
    let name = BROKEN_APP.rsplit('.').next().unwrap_or(BROKEN_APP);
    let exec = format!("bin/{name}");
    let mut broken = entry(name, &exec, Presents::Terminal);
    broken.entry.callers = Callers::Leader;
    let spec = test_app(
        BROKEN_APP,
        &[],
        &[broken],
        vec![
            program(&exec, body),
            data(BROKEN_CHANGED, pattern(LARGE_LEN, 2)),
            data(BROKEN_SHORT, pattern(LARGE_LEN, 3)),
        ],
    );
    let (mut packed, _) = signing.pack_in(&spec, Layout::Fit, &super::NoInterpreters)?;
    break_file(&mut packed, BROKEN_CHANGED, BrokenFile::Changed)?;
    break_file(&mut packed, BROKEN_SHORT, BrokenFile::Short)?;
    break_file(&mut packed, UNNAMED_FILE, BrokenFile::Unnamed)?;
    Ok(packed)
}

/// The app [`DISAGREEING_APP`] packed: its program verifies and its seal is
/// signed by the build's key, but its manifest, sealed with it, names another
/// `exec` for its entry than the seal's entry table does.
///
/// # Errors
///
/// Those of the packer; when the spec holds no manifest.
fn disagreeing_app(signing: &Signing<'_>, body: &[u8]) -> Result<Packed>
{
    let name = DISAGREEING_APP
        .rsplit('.')
        .next()
        .unwrap_or(DISAGREEING_APP);
    let exec = format!("bin/{name}");
    let mut disagrees = entry(name, &exec, Presents::Terminal);
    disagrees.entry.callers = Callers::Leader;
    let mut spec = test_app(
        DISAGREEING_APP,
        &[],
        &[disagrees],
        vec![program(&exec, body)],
    );
    let manifest = spec
        .files
        .iter_mut()
        .find(|file| file.path == objsig::app::store::MANIFEST)
        .context("the spec holds a manifest")?;
    let text = String::from_utf8(std::mem::take(&mut manifest.bytes))
        .context("the manifest is text")?
        .replace(&exec, "bin/other");
    manifest.bytes = text.into_bytes();
    pack_unagreed(&spec, &super::NoInterpreters, &|body| {
        sign_seal(signing.signer, body, &spec.identifier)
    })
}

/// The programs set: the `library` app, with a data file of less than a
/// block, one of several and the 1 MiB file usertest times, its broken copies
/// ([`BROKEN_LIBRARIES`]), the apps usertest launches, each asking for or
/// declaring one part of a launch view, and `usertest`, the apps of
/// [`usertest_apps`].
///
/// # Errors
///
/// Those of the packer.
fn programs_set(signing: &Signing<'_>, body: &[u8], usertest: Vec<Packed>) -> Result<PackedSet>
{
    let mut set = PackedSet::new();
    let mut library = library_app(LIBRARY_APP);
    library.files.push(data(TIMED_FILE, pattern(TIMED_LEN, 4)));
    let (packed, _) = signing.pack_in(&library, Layout::Fit, &super::NoInterpreters)?;
    set.push(packed, signing.pin);
    for (identifier, broken) in BROKEN_LIBRARIES
    {
        let packed = broken_library(signing, identifier, broken)
            .with_context(|| format!("the broken copy {identifier}"))?;
        set.push(packed, signing.pin);
    }
    for (identifier, name, requests) in REQUESTERS
    {
        let exec = format!("bin/{name}");
        let mut requester = entry(name, &exec, Presents::Terminal);
        requester.entry.callers = Callers::Leader;
        requester.requests = requests;
        let groups: &[&str] = if requests.storage || requests.settings
        {
            &[SHARED_GROUP]
        }
        else
        {
            &[]
        };
        let spec = test_app(identifier, groups, &[requester], vec![program(&exec, body)]);
        let (packed, _) = signing.pack_in(&spec, Layout::Fit, &super::NoInterpreters)?;
        set.push(packed, signing.pin);
    }
    let (identifier, name) = NESTED_APP;
    let exec = format!("bin/{name}");
    let mut nested = entry(name, &exec, Presents::Terminal);
    // usertest's wedged-volume case launches it from a job, naming the volume
    // `wedged` as its working directory's tree.
    nested.requests = Requests {
        asks: Some("volume:wedged"),
        ..Requests::NONE
    };
    let spec = test_app(identifier, &[], &[nested], vec![program(&exec, body)]);
    let (packed, _) = signing.pack_in(&spec, Layout::Fit, &super::NoInterpreters)?;
    set.push(packed, signing.pin);
    let (identifier, name) = NESTED_FILES_APP;
    let exec = format!("bin/{name}");
    let mut nested = entry(name, &exec, Presents::Terminal);
    nested.requests = Requests {
        asks: Some("files"),
        ..Requests::NONE
    };
    let spec = test_app(identifier, &[], &[nested], vec![program(&exec, body)]);
    let (packed, _) = signing.pack_in(&spec, Layout::Fit, &super::NoInterpreters)?;
    set.push(packed, signing.pin);
    set.push(
        broken_app(signing, body).context("the broken-data app")?,
        signing.pin,
    );
    set.push(
        disagreeing_app(signing, body).context("the disagreeing app")?,
        signing.pin,
    );
    for packed in usertest
    {
        set.push(packed, signing.pin);
    }
    Ok(set)
}

/// The ask every tester's entry makes beside [`tester_asks`]: `/commands`,
/// through which a tester launches its subject, and which no consent gates,
/// so no grant line names it.
pub const TESTER_BASE_ASK: &str = "commands";

/// The asks the tester `name`'s entry takes from its subject: every ask of
/// the subject's entry, so the rules folded along a tester's
/// job pass the subject the grant the test profile gives it, and
/// `pwrmgr.deny` for hello's, the capability hello's tester checks. They may
/// hold [`TESTER_BASE_ASK`] itself and asks the default rules grant, as the
/// runner's do; the test profile's image grants name only those the default
/// rules leave to consent.
#[must_use]
pub fn tester_asks(name: &str) -> Option<&'static str>
{
    if name == "hello"
    {
        return Some("pwrmgr.deny");
    }
    crate::apps::base::BASE_APPS
        .iter()
        .flat_map(|app| app.entries)
        .find(|entry| entry.name == name)
        .and_then(|entry| entry.asks)
}

/// The tester of the runner, `seraph.run`'s entry `run`, whose entry
/// carries `runs-unsealed` and declares `storage`.
pub const RUNNER_TESTER: &str = "run";

/// The asks of the tester `name`'s entry: [`TESTER_BASE_ASK`] and
/// [`tester_asks`], each once, ascending, as a manifest orders them.
#[must_use]
pub fn tester_entry_asks(name: &str) -> Vec<&'static str>
{
    let mut asks: Vec<&str> = tester_asks(name)
        .into_iter()
        .flat_map(str::split_ascii_whitespace)
        .chain([TESTER_BASE_ASK])
        .collect();
    asks.sort_unstable();
    asks.dedup();
    asks
}

/// The names of the testers the sysroot at `sysroot` installs under
/// [`TESTERS_SOURCE`], sorted.
///
/// # Errors
///
/// When the directory cannot be read, or holds a name that is not UTF-8.
fn installed_testers(sysroot: &Path) -> Result<Vec<String>>
{
    let dir = sysroot.join(TESTERS_SOURCE);
    if !dir.is_dir()
    {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(&dir).with_context(|| format!("reading {}", dir.display()))?
    {
        let entry = entry.with_context(|| format!("reading {}", dir.display()))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|name| err!("{}: the tester name {name:?} is not UTF-8", dir.display()))?;
        names.push(name);
    }
    names.sort_unstable();
    Ok(names)
}

/// The body of the installed, signed program at `source` under `sysroot`.
///
/// # Errors
///
/// When it cannot be read or is no signed object.
fn installed_body(sysroot: &Path, source: &str) -> Result<Vec<u8>>
{
    let path = sysroot.join(source);
    let object = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    Ok(signing::body_of(&object)
        .with_context(|| format!("reading {}", path.display()))?
        .to_vec())
}

/// The apps of the programs set usertest's run needs, packed: [`USERTEST_APP`]
/// from the installed usertest, its plan file and each installed tester;
/// [`STDIOTEST_APP`] from the installed `stdiotest`; and
/// [`SHELL_TARGETS_APP`], whose two executables copy `body`.
///
/// # Errors
///
/// When an installed file cannot be read; those of the packer.
fn usertest_apps(signing: &Signing<'_>, sysroot: &Path, body: &[u8]) -> Result<Vec<Packed>>
{
    let exec = "bin/usertest";
    // As [`app_with_leader`]'s leader: sessiond starts it as the session's
    // leader, and no other process may, its app's own aside.
    let mut leader = entry("usertest", exec, Presents::None);
    leader.entry.hidden = true;
    let mut entries = vec![leader];
    let mut files = vec![program(exec, &installed_body(sysroot, USERTEST_SOURCE)?)];
    for name in installed_testers(sysroot)?
    {
        let exec = format!("{TESTERS_DIR}/{name}");
        let mut tester = entry(&name, &exec, Presents::Terminal);
        tester.entry.callers = Callers::Leader;
        tester.entry.hidden = true;
        // The runner's tester creates agents as the runner does, and declares
        // `storage`, so its agent is shown to hold its creator's container.
        let runner = name == RUNNER_TESTER;
        tester.entry.runs_unsealed = runner;
        let asks = tester_entry_asks(&name).join(" ");
        tester.requests = Requests {
            // Leaked because `Requests` holds the static strings of the app
            // tables: one short string per installed tester, once per pack, in
            // a process that exits when the build ends.
            asks: Some(Box::leak(asks.into_boxed_str())),
            storage: runner,
            ..Requests::NONE
        };
        entries.push(tester);
        files.push(program(
            &exec,
            &installed_body(sysroot, &format!("{TESTERS_SOURCE}/{name}"))?,
        ));
    }
    let plan = sysroot.join(PLAN_SOURCE);
    files.push(data(
        PLAN_FILE,
        fs::read(&plan).with_context(|| format!("reading {}", plan.display()))?,
    ));
    let usertest = test_app(USERTEST_APP, &[], &entries, files);

    let exec = "bin/stdiotest";
    let stdiotest = test_app(
        STDIOTEST_APP,
        &[],
        &[entry("stdiotest", exec, Presents::Terminal)],
        vec![program(exec, &installed_body(sysroot, STDIOTEST_SOURCE)?)],
    );

    let targets = test_app(
        SHELL_TARGETS_APP,
        &[],
        &[
            entry("display", "bin/display", Presents::Display),
            entry("plain", "bin/plain", Presents::Terminal),
        ],
        vec![program("bin/display", body), program("bin/plain", body)],
    );

    [usertest, stdiotest, targets]
        .iter()
        .map(|spec| {
            signing
                .pack_in(spec, Layout::Fit, &super::NoInterpreters)
                .map(|(packed, _)| packed)
                .with_context(|| format!("the app {}", spec.identifier))
        })
        .collect()
}

/// The identifiers of the apps of the programs set ([`PROGRAMS`]): the
/// `library` app, its broken copies, the apps usertest launches and
/// usertest's own, which usertest's plan file names for its `/apps` and
/// `/settings` checks.
#[cfg(test)]
#[must_use]
pub fn programs_identifiers() -> Vec<&'static str>
{
    std::iter::once(LIBRARY_APP)
        .chain(BROKEN_LIBRARIES.iter().map(|(identifier, _)| *identifier))
        .chain(REQUESTERS.iter().map(|(identifier, _, _)| *identifier))
        .chain([
            NESTED_APP.0,
            NESTED_FILES_APP.0,
            BROKEN_APP,
            DISAGREEING_APP,
            USERTEST_APP,
            STDIOTEST_APP,
            SHELL_TARGETS_APP,
        ])
        .collect()
}

/// The reads of the library app and its broken copies under `/apps` that
/// usertest's plan file names (`APP_FILES`): each library file with its
/// length and the seed of its pattern, each file a copy breaks refused, and
/// the file a copy's seal does not name absent.
#[cfg(test)]
#[must_use]
pub fn app_file_reads() -> Vec<String>
{
    let mut reads = vec![
        format!("{LIBRARY_APP}/{SMALL_FILE}:{SMALL_LEN}:1"),
        format!("{LIBRARY_APP}/{LARGE_FILE}:{LARGE_LEN}:2"),
        format!("{LIBRARY_APP}/{TIMED_FILE}:timed:{TIMED_LEN}:4"),
    ];
    reads.extend(
        BROKEN_LIBRARIES
            .iter()
            .map(|(identifier, broken)| match broken
            {
                BrokenFile::Unnamed => format!("{identifier}/{UNNAMED_FILE}:absent"),
                // Its open checks only the tree file's top node, so the
                // changed block alone is refused, at its read.
                BrokenFile::Changed => format!("{identifier}/{LARGE_FILE}:block-refused:1"),
                BrokenFile::Short | BrokenFile::Long | BrokenFile::Node | BrokenFile::NoTree =>
                {
                    format!("{identifier}/{LARGE_FILE}:refused")
                }
            }),
    );
    reads
}

/// The test-only path: write each refusal fixture of the catalogue whose
/// signing the build can make into `set`, the fixtures set, broken as its
/// defect says.
///
/// # Errors
///
/// When a fixture cannot be built: a seal that does not encode or sign, or a
/// program with no byte whose change keeps its release note.
fn write_refusals(signing: &Signing<'_>, body: &[u8], set: &mut PackedSet) -> Result<()>
{
    if signing.signer.has_fixture_keys()
    {
        let spec = one_entry_app(catalogue::PREFIXED_APP, catalogue::PREFIXED_ENTRY, body);
        let packed = prefixed(signing, &spec, FixtureKey::Inside)?;
        set.push(packed, signing.pin);
    }
    else
    {
        step(&format!(
            "Test sets: the signing identity holds no prefix fixture keys (an identity xtask did \
             not generate), so the fixtures set lacks {} and the prefix fixtures, and svctest \
             skips their phases",
            catalogue::PREFIXED_APP
        ));
    }
    for fixture in catalogue::APP_FIXTURES
    {
        if fixture.defect.needs_fixture_chain() && !signing.signer.has_fixture_keys()
        {
            continue;
        }
        let (packed, pin) = refusal(signing, body, fixture)
            .with_context(|| format!("the refusal fixture {}", fixture.identifier))?;
        set.rows.push(Row {
            identifier: fixture.identifier.to_owned(),
            ..Row::of(&packed, pin)
        });
        set.store.push(packed);
    }
    Ok(())
}

/// The path of a refusal fixture's executable.
fn fixture_exec(fixture: AppFixture) -> String
{
    format!("bin/{}", fixture.entry)
}

/// The path of the data line the line-role fixture's seal carries in another
/// role.
const ROLE_LINE: &str = "data/role";

/// The role number the line-role fixture's line carries: neither program (6)
/// nor data (7).
const OTHER_ROLE: u8 = 5;

/// `body` with `identifier` after its last byte, where no header of the ELF
/// points: a program of the same behaviour whose SHA-512 no other app's line
/// holds.
fn own_body(body: &[u8], identifier: &str) -> Vec<u8>
{
    [body, identifier.as_bytes()].concat()
}

/// The packed app of `fixture` and the pin of its row, broken as its defect
/// says.
///
/// # Errors
///
/// Those of the packer and of signing.
fn refusal(signing: &Signing<'_>, body: &[u8], fixture: AppFixture) -> Result<(Packed, Pin)>
{
    let exec = fixture_exec(fixture);
    let mut spec = one_entry_app(fixture.identifier, fixture.entry, body);
    let interpreted = |identifier: &str, entry: &str| {
        let mut spec = spec.clone();
        if let Some(first) = spec.entries.first_mut()
        {
            first.interpreted = Some(Triple {
                pin: signing.pin,
                identifier: identifier.to_owned(),
                entry: entry.to_owned(),
            });
        }
        spec
    };
    let packed = match fixture.defect
    {
        AppDefect::BelowFloor => pack(&spec, Layout::Fit, &AnyInterpreter, &|root| {
            signing.signer.sign_below_floor(
                root,
                RoleSet::of(&[Role::App]),
                fixture.identifier,
                signing::SECURITY_VERSION.saturating_sub(1),
            )
        })?,
        AppDefect::ChangedFile =>
        {
            let own = own_body(body, fixture.identifier);
            let spec = one_entry_app(fixture.identifier, fixture.entry, &own);
            broken(signing, &spec, fixture.defect, &exec)?
        }
        AppDefect::ChangedShared
        | AppDefect::MissingFile
        | AppDefect::FileLength
        | AppDefect::ListingHash
        | AppDefect::WrongSealHash => broken(signing, &spec, fixture.defect, &exec)?,
        AppDefect::LineRole =>
        {
            spec.files
                .push(data(ROLE_LINE, b"a line of another role\n".to_vec()));
            line_role_fixture(signing, &spec)?
        }
        AppDefect::WrongPin => return Ok((signing.pack(&spec, Layout::Fit)?, other_pin())),
        AppDefect::WrongIdentifier =>
        {
            catalogue::WRONG_IDENTIFIER_SEAL.clone_into(&mut spec.identifier);
            signing.pack(&spec, Layout::Fit)?
        }
        AppDefect::InterpreterUnnamed => signing.pack(
            &interpreted(catalogue::UNNAMED_INTERPRETER, catalogue::INTERPRETER_ENTRY),
            Layout::Fit,
        )?,
        AppDefect::InterpreterUnmarked => signing.pack(
            &interpreted(catalogue::INTERPRETER_APP, catalogue::PLAIN_ENTRY),
            Layout::Fit,
        )?,
        AppDefect::IdentifierOutsidePrefix => prefixed(signing, &spec, FixtureKey::Inside)?,
        AppDefect::GroupOutsidePrefix =>
        {
            spec = test_app(
                fixture.identifier,
                &[catalogue::OUTSIDE_GROUP],
                &[entry(fixture.entry, &exec, Presents::None)],
                vec![program(&exec, body)],
            );
            prefixed(signing, &spec, FixtureKey::Inside)?
        }
        AppDefect::PrefixNotUnder => prefixed(signing, &spec, FixtureKey::Elsewhere)?,
    };
    Ok((packed, signing.pin))
}

/// `spec` packed and signed by the build's key, then broken past its seal as
/// `defect` says, `exec` being its executable: a file changed, missing or one
/// byte longer, a sub-listing changed, or the seal hash its row names
/// changed.
///
/// # Errors
///
/// Those of the packer; when `defect` is not one of those.
fn broken(signing: &Signing<'_>, spec: &AppSpec, defect: AppDefect, exec: &str) -> Result<Packed>
{
    let layout = if defect == AppDefect::ListingHash
    {
        Layout::Listings
    }
    else
    {
        Layout::Fit
    };
    let mut packed = signing.pack(spec, layout)?;
    match defect
    {
        AppDefect::ChangedFile | AppDefect::ChangedShared =>
        {
            let file = file_mut(&mut packed, exec)?;
            *file = changed_keeping_release(file, signing.arch)?;
        }
        AppDefect::MissingFile => packed.files.retain(|(path, _)| path != exec),
        AppDefect::FileLength => file_mut(&mut packed, exec)?.push(0),
        AppDefect::ListingHash =>
        {
            let listing = packed
                .listings
                .first_mut()
                .context("a seal in sub-listings has one")?;
            let last = listing.last_mut().context("a sub-listing is not empty")?;
            *last ^= 1;
        }
        AppDefect::WrongSealHash =>
        {
            let mut named = b"seraph test sets: a seal hash no seal has: ".to_vec();
            named.extend_from_slice(&packed.hash);
            packed.hash = crypto::sha512(&named);
        }
        AppDefect::BelowFloor
        | AppDefect::LineRole
        | AppDefect::WrongPin
        | AppDefect::WrongIdentifier
        | AppDefect::InterpreterUnnamed
        | AppDefect::InterpreterUnmarked
        | AppDefect::IdentifierOutsidePrefix
        | AppDefect::GroupOutsidePrefix
        | AppDefect::PrefixNotUnder => bail!("{defect:?} does not break the files"),
    }
    Ok(packed)
}

/// `spec` packed, its seal signed by the prefix fixture key `key` in the
/// app role under its identifier, unverified.
///
/// # Errors
///
/// Those of the packer; when the identity holds no fixture keys.
fn prefixed(signing: &Signing<'_>, spec: &AppSpec, key: FixtureKey) -> Result<Packed>
{
    pack(spec, Layout::Fit, &AnyInterpreter, &|root| {
        signing
            .signer
            .sign_with_fixture(key, root, &spec.identifier)?
            .context("the signing identity holds no prefix fixture keys")
    })
}

/// Change a byte of block `block` of the file `path` of `packed`, after
/// its seal committed it.
///
/// # Errors
///
/// When `packed` holds no such file, or the file no such block.
fn change_block(packed: &mut Packed, path: &str, block: usize) -> Result<()>
{
    let byte = objsig::app::tree::BLOCK_LEN
        .checked_mul(block)
        .and_then(|start| start.checked_add(10))
        .and_then(|offset| file_mut(packed, path).ok()?.get_mut(offset))
        .with_context(|| format!("{path} holds no block {block}"))?;
    *byte ^= 1;
    Ok(())
}

/// The bytes of the file `path` of `packed`.
///
/// # Errors
///
/// When `packed` holds no such file.
fn file_mut<'a>(packed: &'a mut Packed, path: &str) -> Result<&'a mut Vec<u8>>
{
    packed
        .files
        .iter_mut()
        .find(|(name, _)| name == path)
        .map(|(_, bytes)| bytes)
        .with_context(|| format!("no file {path}"))
}

/// `program` with one byte changed, at the first offset from its middle
/// whose change leaves its release note judged as before, so the fixture is
/// refused for its changed file alone.
///
/// # Errors
///
/// When no byte past the middle can change so.
fn changed_keeping_release(program: &[u8], arch: Arch) -> Result<Vec<u8>>
{
    let judged = crate::release_note::judge(program, arch);
    let mut changed = program.to_vec();
    for offset in program.len().div_ceil(2)..program.len()
    {
        let Some(byte) = changed.get_mut(offset)
        else
        {
            break;
        };
        *byte ^= 0x80;
        if crate::release_note::judge(&changed, arch) == judged
        {
            return Ok(changed);
        }
        if let Some(byte) = changed.get_mut(offset)
        {
            *byte ^= 0x80;
        }
    }
    bail!("no byte of the program's second half changes without changing its release note")
}

/// The line-role fixture: `spec` sealed, the role byte of its line
/// [`ROLE_LINE`] changed in the root to [`OTHER_ROLE`], and the root signed
/// by the build's key unverified, since the verifier's caller would refuse
/// it.
///
/// # Errors
///
/// When the root holds no such line or does not sign.
fn line_role_fixture(signing: &Signing<'_>, spec: &AppSpec) -> Result<Packed>
{
    let mut packed = pack(
        spec,
        Layout::Fit,
        &AnyInterpreter,
        &|body| Ok(body.to_vec()),
    )?;
    let mut root = std::mem::take(&mut packed.seal);
    let mut needle = vec![u8::try_from(ROLE_LINE.len()).context("a short path")?];
    needle.extend_from_slice(ROLE_LINE.as_bytes());
    needle.push(objsig::app::LineRole::Data.to_u8());
    let at = root
        .windows(needle.len())
        .position(|window| window == needle.as_slice())
        .context("the root holds the line")?;
    let role = root
        .get_mut(at.saturating_add(needle.len().saturating_sub(1)))
        .context("the line's role byte")?;
    *role = OTHER_ROLE;
    packed.seal =
        signing
            .signer
            .sign_unverified(&root, RoleSet::of(&[Role::App]), &spec.identifier)?;
    packed.hash = crypto::sha512(&root);
    Ok(packed)
}
