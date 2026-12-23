// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/apps/tests.rs

//! Host tests of the packer, the test sets and the image check of the stores
//! and sets (`crate::apps`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use objsig::app::{Callers, Contents, Presents, SealRefusal, Set};
use objsig::verify::CertificateCache;
use objsig::{Certificate, RecordFailure, Refusal, Role, RoleSet, TrustStore, Usage};
use svctest_fixtures::apps::{self as catalogue, AppDefect, TestSet};

use super::check::{Fault, Fixtures, Volume, check, faults};
use super::test_sets::{
    self, CRASHME_SOURCE, LEADER_SOURCE, PLAN_SOURCE, PROGRAM_SOURCE, STDIOTEST_SOURCE,
    TESTERS_SOURCE, USERTEST_SOURCE,
};
use super::{
    AppSpec, EntrySpec, FileSpec, Layout, NoInterpreters, Packed, Row, Triple, app_directory, base,
    encode_set, pack, pack_image, seal,
};
use crate::arch::Arch;
use crate::signing::testing::{config, counter, scratch, signer, work_tree};
use crate::signing::{FixtureKey, Signer};

/// A file of an app at `path` in `role` holding `bytes`.
fn file(path: &str, role: Role, bytes: &[u8]) -> FileSpec
{
    FileSpec {
        path: path.to_owned(),
        role,
        bytes: bytes.to_vec(),
    }
}

/// An app `org.example.app` of one entry, `app`, whose executable is
/// `bin/app`, holding `files` and a manifest.
fn app(mut files: Vec<FileSpec>) -> AppSpec
{
    files.push(file(
        "manifest",
        Role::Data,
        b"entry = app\nexec = bin/app\npresents = none\ncallers = any\n",
    ));
    AppSpec {
        identifier: "org.example.app".to_owned(),
        version: "1".to_owned(),
        library: false,
        groups: Vec::new(),
        entries: vec![EntrySpec {
            name: "app".to_owned(),
            exec: "bin/app".to_owned(),
            presents: Presents::None,
            callers: Callers::Any,
            hidden: false,
            interpreter: false,
            runs_unsealed: false,
            interpreted: None,
        }],
        files,
    }
}

/// The error of sealing `spec`, as text.
fn refused(spec: &AppSpec) -> String
{
    format!(
        "{:#}",
        seal(spec, Layout::Fit, &NoInterpreters).unwrap_err()
    )
}

// Defect caught: the packer sealing an app no reader admits: a line in a role
// other than program or data, a path the app's directory holds beside its
// files, no manifest, an entry whose executable is no program line, two lines
// of one path, or an interpreted entry naming an interpreter the set lacks.
#[test]
fn the_packer_refuses_an_app_no_reader_admits()
{
    let program = file("bin/app", Role::Program, b"program");
    seal(&app(vec![program.clone()]), Layout::Fit, &NoInterpreters).unwrap();
    let configuration = file("bin/app", Role::Configuration, b"program");
    assert!(refused(&app(vec![configuration])).contains("Configuration role"));
    for reserved in ["seal", "seal.0", "SEAL.12/x"]
    {
        let spec = app(vec![program.clone(), file(reserved, Role::Data, b"x")]);
        assert!(refused(&spec).contains("beside its files"), "{reserved}");
    }
    let mut unlisted = app(vec![program.clone()]);
    unlisted.files.retain(|file| file.path != "manifest");
    assert!(refused(&unlisted).contains("the manifest"));
    let data = file("bin/app", Role::Data, b"program");
    assert!(refused(&app(vec![data])).contains("not a program line"));
    let twice = app(vec![program.clone(), program.clone()]);
    assert!(refused(&twice).contains("two lines name bin/app"));
    let mut interpreted = app(vec![program]);
    if let Some(entry) = interpreted.entries.first_mut()
    {
        entry.interpreted = Some(Triple {
            pin: [0; 64],
            identifier: "org.example.interp".to_owned(),
            entry: "run".to_owned(),
        });
    }
    assert!(refused(&interpreted).contains("no app of the set is org.example.interp"));
}

// Defect caught: the packer signing an app whose manifest the view service
// refuses: one that does not decode, or one that disagrees with the seal in an
// entry's field, in the entries it states, or in the groups.
#[test]
fn the_packer_refuses_a_manifest_that_disagrees_with_the_seal()
{
    let stated = "entry = app\nexec = bin/app\npresents = none\ncallers = any\n";
    let cases = [
        (
            "entry = app\nexec = bin/app\n".to_owned(),
            "does not decode",
        ),
        (
            stated.replace("presents = none", "presents = terminal"),
            "entry app's `presents` differs",
        ),
        (
            stated.replace("bin/app", "bin/other"),
            "entry app's `exec` differs",
        ),
        (
            stated.replace("callers = any\n", ""),
            "entry app's `callers` differs",
        ),
        (
            format!("{stated}hidden = yes\n"),
            "entry app's `hidden` differs",
        ),
        (
            format!("{stated}interpreter = yes\n"),
            "entry app's `interpreter` differs",
        ),
        (
            format!("{stated}entry = other\nexec = bin/app\npresents = none\n"),
            "the manifest states entry other",
        ),
        (
            format!("groups = org.example.group\n{stated}"),
            "the groups differ",
        ),
        (String::new(), "the seal names entry app"),
    ];
    for (text, expected) in cases
    {
        let mut spec = app(vec![file("bin/app", Role::Program, b"program")]);
        for manifest in spec.files.iter_mut().filter(|file| file.path == "manifest")
        {
            manifest.bytes = text.clone().into_bytes();
        }
        let error = refused(&spec);
        assert!(error.contains(expected), "{text:?}: {error}");
    }
}

/// The files of the app directory `packed` would write, by path from it.
fn directory(packed: &Packed) -> BTreeMap<String, Vec<u8>>
{
    let mut files: BTreeMap<String, Vec<u8>> = packed.files.iter().cloned().collect();
    files.extend(packed.trees.iter().cloned());
    files.insert("seal".to_owned(), packed.seal.clone());
    for (index, listing) in packed.listings.iter().enumerate()
    {
        files.insert(format!("seal.{index}"), listing.clone());
    }
    files
}

/// The faults of `files` against the row of `packed`.
fn faults_of(files: &BTreeMap<String, Vec<u8>>, packed: &Packed) -> Vec<Fault>
{
    let borrowed: BTreeMap<&str, &[u8]> = files
        .iter()
        .map(|(path, bytes)| (path.as_str(), bytes.as_slice()))
        .collect();
    faults(&borrowed, packed.identifier.as_bytes(), &packed.hash)
}

// Defect caught: the image check passing an app directory that disagrees
// with its seal (a file changed, a file its seal does not name), or refusing
// one that agrees, its lines inline or in sub-listings, a file over one
// block with its hash tree's root.
#[test]
fn the_image_check_reads_an_app_directory_against_its_seal()
{
    let large: Vec<u8> = (0..9000u32).map(|i| (i % 251) as u8).collect();
    let spec = app(vec![
        file("bin/app", Role::Program, b"program"),
        file("share/large", Role::Data, &large),
    ]);
    for layout in [Layout::Fit, Layout::Listings]
    {
        let packed = pack(&spec, layout, &NoInterpreters, &|root| Ok(root.to_vec())).unwrap();
        assert_eq!(packed.listings.is_empty(), layout == Layout::Fit);
        let mut files = directory(&packed);
        assert_eq!(faults_of(&files, &packed), []);
        files.insert("extra".to_owned(), b"x".to_vec());
        assert_eq!(
            faults_of(&files, &packed),
            [Fault::Unnamed("extra".to_owned())]
        );
        files.remove("extra");
        if let Some(bytes) = files.get_mut("share/large")
        {
            bytes[100] ^= 1;
        }
        assert_eq!(
            faults_of(&files, &packed),
            [Fault::Changed("share/large".to_owned())]
        );
    }
}

// Defect caught: a store written without the tree file a reader checks a
// block by, or with one that is not the nodes of the line's tree, passing the
// image check; a tree file no line names (an orphan) passing it as a file of
// the app; a tree file judged beside a file already refused, so a broken
// copy shows two faults.
#[test]
fn the_image_check_reads_each_tree_file_against_its_file()
{
    let large: Vec<u8> = (0..9000u32).map(|i| (i % 251) as u8).collect();
    let spec = app(vec![
        file("bin/app", Role::Program, &large[..5000]),
        file("share/large", Role::Data, &large),
        file("share/copy", Role::Data, &large),
        file("share/small", Role::Data, &large[..4096]),
    ]);
    let packed = pack(&spec, Layout::Fit, &NoInterpreters, &|root| {
        Ok(root.to_vec())
    })
    .unwrap();
    // One tree file for each root over a block, programs among them: the
    // copy shares the large file's, and the file of one block has none.
    assert_eq!(packed.trees.len(), 2);
    let tree = super::tree_file_path(&large).unwrap().unwrap();
    assert!(tree.starts_with("seal.tree/") && tree.len() == "seal.tree/".len() + 128);
    let nodes = packed.trees.iter().find(|(path, _)| *path == tree).unwrap();
    assert_eq!(nodes.1, super::tree_file(&large).unwrap());
    assert_eq!(super::tree_file_path(&large[..4096]).unwrap(), None);
    let mut files = directory(&packed);
    assert_eq!(faults_of(&files, &packed), []);
    let held = files.remove(&tree).unwrap();
    assert_eq!(
        faults_of(&files, &packed),
        [
            Fault::TreeFile("share/copy".to_owned()),
            Fault::TreeFile("share/large".to_owned())
        ]
    );
    let mut damaged = held.clone();
    damaged[10] ^= 1;
    files.insert(tree.clone(), damaged);
    assert_eq!(faults_of(&files, &packed).len(), 2);
    let mut short = held.clone();
    short.pop();
    files.insert(tree.clone(), short);
    assert_eq!(faults_of(&files, &packed).len(), 2);
    files.insert(tree.clone(), held);
    files.insert("seal.tree/orphan".to_owned(), b"x".to_vec());
    assert_eq!(
        faults_of(&files, &packed),
        [Fault::Unnamed("seal.tree/orphan".to_owned())]
    );
    files.remove("seal.tree/orphan");
    files.get_mut("share/large").unwrap()[100] ^= 1;
    files.remove(&tree);
    assert_eq!(
        faults_of(&files, &packed),
        [
            Fault::TreeFile("share/copy".to_owned()),
            Fault::Changed("share/large".to_owned())
        ]
    );
}

// Defect caught: a set that loses its sequence, a row, or the order of its
// rows, or two rows of one identifier written.
#[test]
fn a_set_carries_its_sequence_and_its_rows_in_order()
{
    let packed = |identifier: &str| {
        let mut spec = app(vec![file("bin/app", Role::Program, identifier.as_bytes())]);
        identifier.clone_into(&mut spec.identifier);
        pack(&spec, Layout::Fit, &NoInterpreters, &|root| {
            Ok(root.to_vec())
        })
        .unwrap()
    };
    let rows = [
        Row::of(&packed("org.example.b"), [2; 64]),
        Row::of(&packed("org.example.a"), [1; 64]),
    ];
    let encoded = encode_set(&rows, 7).unwrap();
    let set = Set::parse(&encoded.root).unwrap();
    assert_eq!(set.sequence, 7);
    let Contents::Inline(items) = &set.contents
    else
    {
        panic!("two rows lie inline");
    };
    let read: Vec<(&[u8], bool)> = items
        .iter()
        .map(|row| {
            (
                row.identifier,
                row.commands.iter().any(|name| name == b"app"),
            )
        })
        .collect();
    assert_eq!(
        read,
        [(&b"org.example.a"[..], true), (&b"org.example.b"[..], true)]
    );
    let twice = [rows[0].clone(), rows[0].clone()];
    assert!(format!("{:#}", encode_set(&twice, 1).unwrap_err()).contains("two rows"));
}

/// The files and directories under `root`, by path from it with a leading
/// `/`, as the image check reads a volume.
fn volume_of(root: &Path) -> (BTreeMap<String, Vec<u8>>, BTreeSet<String>)
{
    let mut files = BTreeMap::new();
    let mut dirs = BTreeSet::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop()
    {
        for entry in fs::read_dir(&dir).unwrap()
        {
            let path = entry.unwrap().path();
            let name = format!("/{}", path.strip_prefix(root).unwrap().display());
            if path.is_dir()
            {
                dirs.insert(name);
                pending.push(path);
            }
            else
            {
                files.insert(name, fs::read(&path).unwrap());
            }
        }
    }
    (files, dirs)
}

/// The testers [`packed_sysroot`] installs.
const PACKED_TESTERS: [&str; 5] = ["cat", "hello", "log", "run", "uptime"];

/// A sysroot under `dir` with the files the test apps copy, packed with the
/// image set and the test sets by `signer`.
fn packed_sysroot(dir: &Path, signer: &Signer) -> (BTreeMap<String, Vec<u8>>, BTreeSet<String>)
{
    let sysroot = dir.join("sysroot");
    let program = sysroot.join(PROGRAM_SOURCE);
    fs::create_dir_all(program.parent().unwrap()).unwrap();
    let body: Vec<u8> = b"\x7fELF a test program"
        .iter()
        .copied()
        .chain((0..5000u32).map(|i| (i % 253) as u8))
        .collect();
    fs::write(&program, &body).unwrap();
    let leader: Vec<u8> = body.iter().copied().chain(*b"the leader").collect();
    fs::write(sysroot.join(LEADER_SOURCE), leader).unwrap();
    let crashme: Vec<u8> = body.iter().copied().chain(*b"crashme").collect();
    fs::write(sysroot.join(CRASHME_SOURCE), crashme).unwrap();
    let copy = |path: &str, tail: &[u8]| {
        let path = sysroot.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, [&body, tail].concat()).unwrap();
    };
    copy(USERTEST_SOURCE, b"usertest");
    copy(STDIOTEST_SOURCE, b"stdiotest");
    for tester in PACKED_TESTERS
    {
        copy(&format!("{TESTERS_SOURCE}/{tester}"), tester.as_bytes());
    }
    fs::write(sysroot.join(PLAN_SOURCE), "TESTERS = hello\n").unwrap();
    pack_image(signer, &sysroot).unwrap();
    assert_eq!(
        test_sets::pack_test_sets(signer, &sysroot, Arch::Riscv64).unwrap(),
        3
    );
    volume_of(&sysroot)
}

// Defect caught: the pack failing, or writing a test set, on a sysroot that
// installs some of the files the set's apps copy but not all, as a
// services-layer sysroot or a build of some components alone does; the pack
// leaving out a set whose files the sysroot installs; a test set kept there
// from an earlier pack; or the image check asking for a set the pack did not
// write.
#[test]
fn a_sysroot_without_every_file_of_a_test_set_holds_not_that_set()
{
    let dir = scratch("test-sets-partial");
    let signer = signer(&dir.join("keys"), Arch::Riscv64);
    let sysroot = dir.join("sysroot");
    let sources: BTreeSet<&str> = test_sets::PLACES
        .iter()
        .flat_map(|place| place.sources.iter().copied())
        .collect();
    for source in sources
    {
        packed_sysroot(&dir, &signer);
        fs::remove_file(sysroot.join(source)).unwrap();
        let kept = |place: &test_sets::Place| !place.sources.contains(&source);
        assert_eq!(
            test_sets::pack_test_sets(&signer, &sysroot, Arch::Riscv64).unwrap(),
            test_sets::PLACES.iter().filter(|place| kept(place)).count(),
            "without {source}"
        );
        let (files, dirs) = volume_of(&sysroot);
        for place in test_sets::PLACES
        {
            assert_eq!(
                files.contains_key(place.set) && dirs.contains(place.store),
                kept(&place),
                "{} without {source}",
                place.set
            );
        }
        checked(&files, &dirs, Fixtures::All).unwrap();
    }
    let _ = fs::remove_dir_all(&dir);
}

// Defect caught: the image check skipping a services-layer test set absent
// from an image that installs the programs its apps copy but none of the
// programs layer's files, as a svctest or ubench image does, because it asks
// for every file any test set copies.
#[test]
fn a_services_image_missing_a_services_test_set_fails_the_image_check()
{
    let dir = scratch("test-sets-services");
    let signer = signer(&dir.join("keys"), Arch::Riscv64);
    let (mut files, mut dirs) = packed_sysroot(&dir, &signer);
    // What only the programs layer installs: usertest's files and the
    // programs set.
    let only_programs = [
        USERTEST_SOURCE,
        PLAN_SOURCE,
        STDIOTEST_SOURCE,
        TESTERS_SOURCE,
        test_sets::PROGRAMS.set.trim_start_matches('/'),
        test_sets::PROGRAMS.store.trim_start_matches('/'),
    ];
    let programs_layer = |path: &str| {
        only_programs
            .iter()
            .any(|source| path.trim_start_matches('/').starts_with(source))
    };
    files.retain(|path, _| !programs_layer(path));
    dirs.retain(|path| !programs_layer(path));
    let services_kind = |path: &str| path != test_sets::PROGRAMS.set;
    check(
        &Volume {
            files: &files,
            dirs: &dirs,
        },
        &services_kind,
        Fixtures::All,
    )
    .unwrap();
    // Each services-layer set left out whole, set and store, as a pack that
    // wrote neither leaves it.
    for set in [TestSet::Fixtures, TestSet::Composition]
    {
        let store = set.store_path();
        let in_store = |path: &str| {
            path == store
                || path
                    .strip_prefix(store)
                    .is_some_and(|rest| rest.starts_with('/'))
        };
        let mut missing = files.clone();
        missing.retain(|path, _| path != set.set_path() && !in_store(path));
        let mut missing_dirs = dirs.clone();
        missing_dirs.retain(|path| !in_store(path));
        let error = check(
            &Volume {
                files: &missing,
                dirs: &missing_dirs,
            },
            &services_kind,
            Fixtures::All,
        )
        .map_or_else(|e| format!("{e:#}"), |()| String::new());
        assert!(
            error.contains(&format!("{}: absent", set.set_path())),
            "{error}"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

// Defect caught: usertest's app packed without a tester the sysroot installs,
// with a tester's entry listed or launchable by another app's process, with
// an executable other than the one usertest launches it by, asking other than
// `/commands` and its subject's asks (no tester finds its subject without
// `/commands`, which no consent ask carries to it), with the runner's tester
// creating no agent or holding no container, or another tester doing either,
// or without the plan file usertest reads through its bundle.
#[test]
fn usertest_packs_as_an_app_whose_testers_ask_their_subjects_asks()
{
    let dir = scratch("usertest-app");
    let signer = signer(&dir.join("keys"), Arch::Riscv64);
    let (files, dirs) = packed_sysroot(&dir, &signer);
    checked(&files, &dirs, Fixtures::All).unwrap();
    let object = &files[test_sets::PROGRAMS.set];
    let set = Set::parse(crate::signing::body_of(object).unwrap()).unwrap();
    let Contents::Inline(rows) = &set.contents
    else
    {
        panic!("the programs set lies inline");
    };
    let row = rows
        .iter()
        .find(|row| row.identifier == test_sets::USERTEST_APP.as_bytes())
        .expect("a row of usertest's app");
    let app = format!(
        "{}/{}",
        test_sets::PROGRAMS.store,
        app_directory(row.seal_hash)
    );
    let seal =
        objsig::app::Seal::parse(crate::signing::body_of(&files[&format!("{app}/seal")]).unwrap())
            .unwrap();
    let manifest_bytes = &files[&format!("{app}/manifest")];
    let manifest = app_manifest::Manifest::decode(manifest_bytes).unwrap();
    let leader = seal.entry(b"usertest").expect("the entry usertest");
    assert!(leader.hidden);
    assert_eq!(leader.exec, b"bin/usertest");
    for tester in PACKED_TESTERS
    {
        let entry = seal
            .entry(tester.as_bytes())
            .unwrap_or_else(|| panic!("no entry of the tester {tester}"));
        assert!(entry.hidden, "{tester}");
        assert_eq!(entry.callers, Callers::Leader, "{tester}");
        let exec = format!("{}/{tester}", test_sets::TESTERS_DIR);
        assert_eq!(entry.exec, exec.as_bytes());
        assert!(files.contains_key(&format!("{app}/{exec}")), "{tester}");
        let asks: Vec<&[u8]> = manifest
            .entry(tester.as_bytes())
            .unwrap()
            .ask_tokens()
            .iter()
            .collect();
        // Built here from the base apps' table, not by the function the pack
        // takes the asks from.
        let subject = if tester == "hello"
        {
            Some("pwrmgr.deny")
        }
        else
        {
            base::BASE_APPS
                .iter()
                .flat_map(|app| app.entries)
                .find(|entry| entry.name == tester)
                .unwrap_or_else(|| panic!("no base entry {tester}"))
                .asks
        };
        let expected: BTreeSet<&[u8]> = subject
            .into_iter()
            .flat_map(str::split_ascii_whitespace)
            .chain(["commands"])
            .map(str::as_bytes)
            .collect();
        assert_eq!(asks, Vec::from_iter(expected), "{tester}");
        let runner = tester == test_sets::RUNNER_TESTER;
        assert_eq!(entry.runs_unsealed, runner, "{tester}");
        assert_eq!(
            manifest.entry(tester.as_bytes()).unwrap().declares.storage,
            runner,
            "{tester}"
        );
    }
    assert_eq!(
        files[&format!("{app}/{}", test_sets::PLAN_FILE)],
        b"TESTERS = hello\n"
    );
    for identifier in [test_sets::STDIOTEST_APP, test_sets::SHELL_TARGETS_APP]
    {
        assert!(
            rows.iter()
                .any(|row| row.identifier == identifier.as_bytes()),
            "{identifier}"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

// Defect caught: a tester line of the test profile's image grants that grants
// other than the asks of the tester's entry that the default rules leave to
// consent, so a tester's subject is withheld what its tester checks, or given
// what it does not ask.
#[test]
fn the_testers_of_usertests_plan_are_granted_their_consent_asks()
{
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let plan = fs::read_to_string(root.join("rootfs/system/tests/usertest.conf")).unwrap();
    let testers: Vec<&str> = plan
        .lines()
        .find_map(|line| {
            line.split_once('=')
                .filter(|(key, _)| key.trim() == "TESTERS")
                .map(|(_, value)| value.trim().split(';').collect())
        })
        .expect("a TESTERS line");
    let grants =
        fs::read_to_string(root.join("rootfs/system/config/sessiond/usertest/usertest.grants"))
            .unwrap();
    let mut granted: Vec<(String, String)> = grants
        .lines()
        .filter_map(|line| line.strip_prefix("grant = "))
        .filter_map(|line| line.strip_prefix(test_sets::USERTEST_APP))
        .filter_map(|line| line.trim().split_once(' '))
        .map(|(entry, asks)| (entry.to_owned(), asks.to_owned()))
        .collect();
    // A grant line names the asks the default rules leave to consent alone
    // (docs/application-model.md § Asks and declarations).
    let mut asked: Vec<(String, String)> = testers
        .iter()
        .filter_map(|tester| {
            test_sets::tester_asks(tester).map(|asks| {
                let consent: Vec<&str> = asks
                    .split_ascii_whitespace()
                    .filter(|ask| !GRANTED_BY_DEFAULT.contains(ask))
                    .collect();
                ((*tester).to_owned(), consent.join(" "))
            })
        })
        .collect();
    granted.sort_unstable();
    asked.sort_unstable();
    assert_eq!(granted, asked);
}

// Defect caught: a base app whose manifest does not decode, asks what the
// manifest grammar does not take, or disagrees with its seal; an app left out
// of the image set on a sysroot that installs its programs, or packed on one
// that lacks one of them; or an app's command names not its entries'.
#[test]
fn the_base_apps_pack_into_the_image_set_and_pass_the_image_check()
{
    for app in base::BASE_APPS
    {
        for entry in app.entries
        {
            for ask in entry.asks.into_iter().flat_map(str::split_ascii_whitespace)
            {
                assert!(
                    app_manifest::ask(ask.as_bytes()).is_ok(),
                    "{}: {ask}",
                    app.identifier
                );
            }
        }
    }
    let dir = scratch("base-apps");
    let signer = signer(&dir.join("keys"), Arch::Riscv64);
    let sysroot = dir.join("sysroot");
    let programs = sysroot.join(base::PROGRAMS);
    fs::create_dir_all(&programs).unwrap();
    for entry in base::BASE_APPS.iter().flat_map(|app| app.entries)
    {
        let body: Vec<u8> = b"\x7fELF "
            .iter()
            .copied()
            .chain(entry.program.bytes())
            .collect();
        fs::write(programs.join(entry.program), body).unwrap();
    }
    // A build of some components alone installs no hello: its app is left
    // out, the others packed.
    fs::remove_file(programs.join("hello")).unwrap();
    pack_image(&signer, &sysroot).unwrap();
    let (files, dirs) = volume_of(&sysroot);
    checked(&files, &dirs, Fixtures::None).unwrap();
    let object = &files[&format!("/{}", super::IMAGE_SET)];
    let set = Set::parse(crate::signing::body_of(object).unwrap()).unwrap();
    let Contents::Inline(rows) = &set.contents
    else
    {
        panic!("the image set lies inline");
    };
    let packed: Vec<(&[u8], Vec<&[u8]>)> = rows
        .iter()
        .map(|row| (row.identifier, row.commands.iter().collect()))
        .collect();
    let want: Vec<(&[u8], Vec<&[u8]>)> = base::BASE_APPS
        .iter()
        .filter(|app| app.identifier != "seraph.hello")
        .map(|app| {
            (
                app.identifier.as_bytes(),
                app.entries
                    .iter()
                    .map(|entry| entry.name.as_bytes())
                    .collect(),
            )
        })
        .collect();
    assert_eq!(packed, want);
    // A sysroot staged for svctest packs no base app: its image is a
    // services-layer image, which holds no program.
    let staged = sysroot.join(crate::sysroot::ImageHarness::Svctest.staged().unwrap());
    fs::create_dir_all(staged.parent().unwrap()).unwrap();
    fs::write(&staged, b"binary = /system/tests/svctest\n").unwrap();
    pack_image(&signer, &sysroot).unwrap();
    let (files, dirs) = volume_of(&sysroot);
    checked(&files, &dirs, Fixtures::None).unwrap();
    let set =
        Set::parse(crate::signing::body_of(&files[&format!("/{}", super::IMAGE_SET)]).unwrap())
            .unwrap();
    assert!(
        matches!(&set.contents, Contents::Inline(rows) if rows.iter().next().is_none()),
        "a services-layer sysroot's image set holds a base app"
    );
    assert!(
        !dirs
            .iter()
            .any(|dir| dir.starts_with(&format!("/{}/", super::IMAGE_STORE))),
        "a services-layer sysroot's image store holds a base app"
    );
    let _ = fs::remove_dir_all(&dir);
}

// Defect caught: a tree file of no bytes made for a file of one block, which
// no seal line names, or one made for an empty file.
#[test]
fn a_file_of_one_block_or_none_has_no_tree_file()
{
    let block = objsig::app::tree::BLOCK_LEN;
    for length in [0, 1, block]
    {
        let bytes = vec![7; length];
        assert_eq!(super::tree_file_path(&bytes).unwrap(), None, "{length}");
        assert!(super::tree_file(&bytes).is_err(), "{length}");
    }
    let bytes = vec![7; block + 1];
    assert!(super::tree_file_path(&bytes).unwrap().is_some());
    assert_ne!(super::tree_file(&bytes).unwrap(), [] as [u8; 0]);
}

/// The asks the default rules leave to no consent
/// (docs/application-model.md § Asks and declarations), which no grant line
/// names.
const GRANTED_BY_DEFAULT: [&str; 5] = ["designated", "commands", "temp", "runtime", "pty"];

// Defect caught: a base app's entry whose consent asks a shipped profile's
// image grants leave out, so the command runs without what it asks for in
// every session of that profile (`log` with no authority to read), or a grant
// of what no entry asks.
#[test]
fn the_shipped_grants_give_each_base_entry_its_consent_asks()
{
    // No shipped session holds sink control, so no shipped grant names it.
    let ungranted = "logd.control";
    let mut asked: Vec<String> = Vec::new();
    for app in base::BASE_APPS
    {
        for entry in app.entries
        {
            let consent: Vec<&str> = entry
                .asks
                .into_iter()
                .flat_map(str::split_ascii_whitespace)
                .filter(|ask| !GRANTED_BY_DEFAULT.contains(ask) && *ask != ungranted)
                .collect();
            if !consent.is_empty()
            {
                asked.push(format!(
                    "{} {} {}",
                    app.identifier,
                    entry.name,
                    consent.join(" ")
                ));
            }
        }
    }
    asked.sort_unstable();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    for profile in ["console", "recovery"]
    {
        let path = root.join(format!("rootfs/system/config/grants/{profile}.grants"));
        let text = fs::read_to_string(&path).unwrap();
        let mut granted: Vec<&str> = text
            .lines()
            .filter_map(|line| line.strip_prefix("grant = "))
            .collect();
        granted.sort_unstable();
        assert_eq!(granted, asked, "{profile}");
    }
}

/// The image check of `files` and `dirs` as an image holding every set.
fn checked(
    files: &BTreeMap<String, Vec<u8>>,
    dirs: &BTreeSet<String>,
    fixtures: Fixtures,
) -> Result<(), String>
{
    check(&Volume { files, dirs }, &|_| true, fixtures).map_err(|e| format!("{e:#}"))
}

/// The row of `identifier` in the fixtures set of `files`: its pin and its
/// seal hash.
fn fixture_row(files: &BTreeMap<String, Vec<u8>>, identifier: &str) -> ([u8; 64], [u8; 64])
{
    let object = &files[TestSet::Fixtures.set_path()];
    let set = Set::parse(crate::signing::body_of(object).unwrap()).unwrap();
    let Contents::Inline(items) = &set.contents
    else
    {
        panic!("the fixtures set lies inline");
    };
    let row = items
        .iter()
        .find(|row| row.identifier == identifier.as_bytes())
        .unwrap_or_else(|| panic!("no row of {identifier}"));
    (*row.pin, *row.seal_hash)
}

// Defect caught: a test set whose apps disagree with their seals, a refusal
// fixture broken otherwise than the catalogue lists or absent, a test set in
// an image whose kind does not hold it, or the prefix fixtures signed so a
// verifier would admit them: the fixture intermediate certified for a role
// but app or outside its prefix, or a seal under the inside key whose
// identifier or group lies outside it verified.
#[test]
fn the_test_sets_pass_the_image_check_and_their_fixtures_are_refused_as_listed()
{
    let dir = scratch("test-sets");
    let signer = signer(&dir.join("keys"), Arch::Riscv64);
    assert!(signer.has_fixture_keys());

    let (mut files, dirs) = packed_sysroot(&dir, &signer);
    checked(&files, &dirs, Fixtures::All).unwrap();

    // The prefix fixtures, as procmgr's verifier reads them.
    let store = TrustStore::parse(signer.store()).unwrap();
    let pin = signer.root_pin().unwrap();
    let verdict = |identifier: &str| {
        let (row_pin, hash) = fixture_row(&files, identifier);
        assert_eq!(row_pin, pin);
        let seal = &files[&format!(
            "{}/{}/seal",
            TestSet::Fixtures.store_path(),
            app_directory(&hash)
        )];
        objsig::app::verify_seal(
            seal,
            &store,
            &pin,
            identifier.as_bytes(),
            objsig::Arch::Riscv64,
            &mut CertificateCache::new(),
        )
        .map(|_| ())
    };
    verdict(catalogue::IDENTITY_APP).unwrap();
    verdict(catalogue::PREFIXED_APP).unwrap();
    for fixture in catalogue::APP_FIXTURES
    {
        let want = if fixture.defect == AppDefect::PrefixNotUnder
        {
            RecordFailure::PrefixNotUnder
        }
        else if fixture.defect.needs_fixture_chain()
        {
            RecordFailure::NamePrefix
        }
        else
        {
            continue;
        };
        assert_eq!(
            verdict(fixture.identifier),
            Err(SealRefusal::Verify(Refusal::Failed(want))),
            "{}",
            fixture.identifier
        );
    }

    // An app's file changed, and a refusal fixture broken a second way.
    let (_, hash) = fixture_row(&files, catalogue::IDENTITY_APP);
    let program = format!(
        "{}/{}/bin/{}",
        TestSet::Fixtures.store_path(),
        app_directory(&hash),
        catalogue::IDENTITY_ENTRY
    );
    let original = files[&program].clone();
    files.get_mut(&program).unwrap()[10] ^= 1;
    let error = checked(&files, &dirs, Fixtures::All).unwrap_err();
    assert!(
        error.contains("the app test.seraph.identity shows [Changed"),
        "{error}"
    );
    files.insert(program.clone(), original);
    let changed = catalogue::app_fixture("test.seraph.refuse.changed").unwrap();
    let (_, hash) = fixture_row(&files, changed.identifier);
    files.insert(
        format!(
            "{}/{}/unnamed",
            TestSet::Fixtures.store_path(),
            app_directory(&hash)
        ),
        b"x".to_vec(),
    );
    let error = checked(&files, &dirs, Fixtures::All).unwrap_err();
    assert!(
        error.contains("test.seraph.refuse.changed shows"),
        "{error}"
    );

    // A test set in an image whose kind does not hold the test sets.
    let (files, dirs) = packed_sysroot(&dir, &signer);
    let holds = |install: &str| !install.starts_with(catalogue::TEST_APPS_DIR);
    let error = format!(
        "{:#}",
        check(
            &Volume {
                files: &files,
                dirs: &dirs
            },
            &holds,
            Fixtures::All
        )
        .unwrap_err()
    );
    assert!(
        error.contains("a test set the image's kind does not hold"),
        "{error}"
    );
    let _ = fs::remove_dir_all(&dir);
}

// Defect caught: a fixture key that can sign more than the test sets' prefix
// refusal fixtures: its intermediate certified for a role but app or outside
// the fixture prefix, or the key itself certified for another role or prefix.
#[test]
fn the_fixture_chain_certifies_the_app_role_alone_under_its_prefix()
{
    let dir = scratch("fixture-chain");
    drop(signer(&dir.join("keys"), Arch::Riscv64));
    let app_only = |certify| Usage {
        roles: RoleSet::of(&[Role::App]),
        certify,
    };
    for (key, stem) in [
        (FixtureKey::Inside, "inside"),
        (FixtureKey::Elsewhere, "elsewhere"),
    ]
    {
        let chain = fs::read(
            dir.join("keys")
                .join(crate::signing::FIXTURE_DIR)
                .join(format!("{stem}.cert")),
        )
        .unwrap();
        let (issued, own) = chain.split_at(chain.len() / 2);
        let issued = Certificate::parse(issued).unwrap();
        let own = Certificate::parse(own).unwrap();
        assert_eq!(issued.body.usage, app_only(true));
        assert_eq!(issued.body.prefix, catalogue::FIXTURE_PREFIX.as_bytes());
        assert_eq!(own.body.usage, app_only(false));
        assert_eq!(own.body.prefix, key.prefix());
    }
    let _ = fs::remove_dir_all(&dir);
}

// Defect caught: an identity without the prefix fixture keys failing the
// pack, or its fixtures set taken for whole: the image check of an identity
// xtask generated passing a set without the prefix fixtures.
#[test]
fn an_identity_without_fixture_keys_packs_the_unchained_fixtures_alone()
{
    let dir = scratch("no-fixture-keys");
    let keys = dir.join("keys");
    drop(signer(&keys, Arch::Riscv64));
    fs::remove_dir_all(keys.join(crate::signing::FIXTURE_DIR)).unwrap();
    let signer = Signer::new(&config(&keys), &work_tree(), Arch::Riscv64, &mut counter(1)).unwrap();
    assert!(!signer.has_fixture_keys());
    let (files, dirs) = packed_sysroot(&dir, &signer);
    checked(&files, &dirs, Fixtures::Unchained).unwrap();
    let error = checked(&files, &dirs, Fixtures::All).unwrap_err();
    assert!(
        error.contains("no row of the fixture test.seraph.outside"),
        "{error}"
    );
    let _ = fs::remove_dir_all(&dir);
}
