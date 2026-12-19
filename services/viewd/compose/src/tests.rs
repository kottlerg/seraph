// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/compose/src/tests.rs

//! The composition rules and the storage mapping.

use super::*;

const A: Pin = [0xA0; 64];
const B: Pin = [0xB0; 64];
const H1: Digest = [0x11; 64];
const H2: Digest = [0x22; 64];

fn names(view: &View) -> Vec<&[u8]>
{
    view.commands().iter().map(|c| c.name.as_slice()).collect()
}

fn ids(view: &View) -> Vec<&[u8]>
{
    view.apps()
        .iter()
        .map(|a| a.identifier.as_slice())
        .collect()
}

// Defect caught: a root asked about again for each row, or a second root
// given the first one's answer; or a row of an untrusted root taking its
// identifier, so a trusted root's row of it later is refused as a second
// root.
#[test]
fn an_untrusted_roots_rows_take_no_part()
{
    let mut roots = Roots::new();
    let mut asked = Vec::new();
    let mut c = Composer::new();
    for (set, identifier, pin) in [
        (0, &b"org.example.app"[..], A),
        (0, &b"org.example.other"[..], A),
        (1, &b"org.example.app"[..], B),
    ]
    {
        let trusted = roots.trusts(&pin, |pin| {
            asked.push(*pin);
            (*pin == B).then_some(RootScope::Machine)
        });
        if trusted
        {
            c.row(set, identifier, &pin, &H1, [&b"app"[..]]);
        }
        else
        {
            c.untrusted(set, identifier);
        }
    }
    assert_eq!(asked, [A, B]);
    let view = c.finish();
    assert_eq!(ids(&view), [&b"org.example.app"[..]]);
    assert_eq!(view.apps()[0].pin, B);
    // The scopes are kept for the rules: an untrusted root and one never
    // asked about have none.
    assert_eq!(roots.scope(&B), Some(RootScope::Machine));
    assert_eq!(roots.scope(&A), None);
    assert_eq!(roots.scope(&[0xC0; 64]), None);
    assert_eq!(
        view.notices(),
        [
            Notice::Untrusted {
                identifier: b"org.example.app".to_vec(),
                set: 0
            },
            Notice::Untrusted {
                identifier: b"org.example.other".to_vec(),
                set: 0
            },
        ]
    );
}

// Defect caught: a second root taking an identifier the first root owns, so
// a set signed under another root replaces an app the session already lists.
#[test]
fn the_first_root_owns_an_identifier()
{
    let mut c = Composer::new();
    c.row(0, b"org.example.app", &A, &H1, [&b"app"[..]]);
    c.row(1, b"org.example.app", &B, &H2, [&b"other"[..]]);
    let view = c.finish();
    let (_, app) = view.app(b"org.example.app").unwrap();
    assert_eq!((app.pin, app.seal_hash, app.set), (A, H1, 0));
    assert_eq!(names(&view), [&b"app"[..]]);
    assert_eq!(
        view.notices(),
        [Notice::SecondRoot {
            identifier: b"org.example.app".to_vec(),
            set: 1
        }]
    );
}

// Defect caught: one identity with two seal hashes served by either, or the
// second root promoted in its place: the session would run an app neither
// set agrees on.
#[test]
fn two_seals_of_one_identity_refuse_it_with_no_promotion()
{
    let mut c = Composer::new();
    c.row(0, b"org.example.app", &A, &H1, [&b"app"[..]]);
    c.row(1, b"org.example.app", &B, &H1, [&b"app"[..]]);
    c.row(2, b"org.example.app", &A, &H2, [&b"app"[..]]);
    c.row(0, b"org.example.kept", &A, &H1, []);
    let view = c.finish();
    assert_eq!(ids(&view), [&b"org.example.kept"[..]]);
    assert_eq!(view.commands(), []);
    assert!(view.notices().contains(&Notice::TwoSeals {
        identifier: b"org.example.app".to_vec(),
        set: 2
    }));
}

// Defect caught: an app two sets both name counted twice, or served from the
// later set's store.
#[test]
fn one_identity_and_hash_in_two_sets_is_one_app_of_the_first_store()
{
    let mut c = Composer::new();
    c.row(1, b"org.example.app", &A, &H1, [&b"app"[..]]);
    c.row(2, b"org.example.app", &A, &H1, [&b"app"[..]]);
    let view = c.finish();
    assert_eq!(view.apps().len(), 1);
    assert_eq!(view.app(b"org.example.app").unwrap().1.set, 1);
    assert_eq!(names(&view), [&b"app"[..]]);
    assert_eq!(view.notices(), []);
}

// Defect caught: a command two apps export resolved to one of them, or not
// listed under both qualified names.
#[test]
fn a_shared_command_is_listed_under_each_qualified_name()
{
    let mut c = Composer::new();
    c.row(0, b"org.example.one", &A, &H1, [&b"run"[..], b"solo"]);
    c.row(1, b"org.example.two", &A, &H2, [&b"run"[..]]);
    let view = c.finish();
    assert_eq!(
        names(&view),
        [&b"org.example.one:run"[..], b"org.example.two:run", b"solo"]
    );
    assert!(view.command(b"run").is_none());
    let two = view.command(b"org.example.two:run").unwrap();
    assert_eq!(two.entry, b"run");
    assert_eq!(
        view.apps().get(two.app).unwrap().identifier,
        b"org.example.two"
    );
    assert_eq!(
        view.notices(),
        [Notice::SharedCommand {
            name: b"run".to_vec()
        }]
    );
}

// Defect caught: a qualified name past a namespace name's longest listed,
// which no lookup could reach.
#[test]
fn a_qualified_name_past_the_name_limit_is_absent_and_noticed()
{
    let long = [b'a'; NAME_MAX - 4];
    let mut id = b"o.".to_vec();
    id.extend_from_slice(&long);
    let mut c = Composer::new();
    c.row(0, &id, &A, &H1, [&b"run"[..]]);
    c.row(0, b"org.example.two", &A, &H2, [&b"run"[..]]);
    let view = c.finish();
    assert_eq!(names(&view), [&b"org.example.two:run"[..]]);
    assert!(view.notices().contains(&Notice::QualifiedTooLong {
        identifier: id.clone(),
        command: b"run".to_vec()
    }));
    assert_eq!(
        qualified(&id[..NAME_MAX - 4], b"run").map(|n| n.len()),
        Some(NAME_MAX)
    );
}

// Defect caught: the view growing past its bounds on a set of many rows.
#[test]
fn the_bounds_refuse_and_notice_the_excess()
{
    let mut c = Composer::new();
    for i in 0..=APPS_MAX
    {
        let id = format!("org.example.a{i:04}");
        let commands: Vec<Vec<u8>> = (0..5)
            .map(|j| format!("c{i:04}x{j}").into_bytes())
            .collect();
        c.row(
            0,
            id.as_bytes(),
            &A,
            &H1,
            commands.iter().map(Vec::as_slice),
        );
    }
    let view = c.finish();
    assert_eq!(view.apps().len(), APPS_MAX);
    assert_eq!(view.commands().len(), COMMANDS_MAX);
    let full = |n: &Notice| matches!(n, Notice::AppsFull { .. });
    assert_eq!(view.notices().iter().filter(|n| full(n)).count(), 1);
    let past = |n: &Notice| matches!(n, Notice::CommandsFull { .. });
    assert_eq!(
        view.notices().iter().filter(|n| past(n)).count(),
        APPS_MAX * 5 - COMMANDS_MAX
    );
}

// Defect caught: a set's store derived from the wrong path, so the view
// serves an app's tree from a directory its set does not name.
#[test]
fn a_sets_store_is_the_image_store_or_beside_it()
{
    assert_eq!(store_of(IMAGE_SET), Some(IMAGE_STORE));
    assert_eq!(
        store_of(b"/system/tests/apps/fixtures.set"),
        Some(&b"/system/tests/apps/fixtures"[..])
    );
    assert_eq!(store_of(b"system/tests/apps/fixtures.set"), None);
    assert_eq!(store_of(b"/system/tests/apps/fixtures"), None);
    assert_eq!(store_of(b"/system/tests/apps/.set"), None);
}

// Defect caught: the settings of one identifier under two roots sharing one
// directory, or an app's directory named by anything but its seal hash.
#[test]
fn the_storage_paths_name_the_root_and_the_hash()
{
    let a = settings_path(&A, b"org.example.app");
    let b = settings_path(&B, b"org.example.app");
    assert_ne!(a, b);
    let mut want = b"settings/".to_vec();
    want.extend(core::iter::repeat_n(&b"a0"[..], 64).flatten());
    want.extend_from_slice(b"/org.example.app");
    assert_eq!(a, want);
    let dir = store_dir(b"/system/apps", &H1);
    assert_eq!(dir.len(), b"/system/apps/".len() + 128);
    assert!(dir.ends_with(b"1111"));
}

/// `<top>/` and pin `A`'s 128 hex digits.
fn under_a(top: &[u8]) -> Vec<u8>
{
    let mut path = top.to_vec();
    path.push(b'/');
    path.extend(core::iter::repeat_n(&b"a0"[..], 64).flatten());
    path
}

// Defect caught: two apps of one identifier under two roots sharing one
// container, which a boot cannot show (a session's composition refuses one
// identifier under two roots), two instances sharing one, or a container
// or a group anywhere but where docs/filesystem-layout.md § Owners puts it.
#[test]
fn a_container_is_keyed_by_root_identifier_and_instance()
{
    let id = b"org.example.app";
    let a = container_path(&A, id, b"console");
    assert_ne!(a, container_path(&B, id, b"console"));
    assert_ne!(a, container_path(&A, id, b"recovery"));
    assert_ne!(a, container_path(&A, b"org.example.other", b"console"));
    let mut want = under_a(b"containers");
    want.extend_from_slice(b"/org.example.app/console");
    assert_eq!(a, want);
    let group = group_path(&A, b"org.example.shared");
    assert_ne!(group, group_path(&B, b"org.example.shared"));
    let mut want = under_a(b"groups");
    want.extend_from_slice(b"/org.example.shared");
    assert_eq!(group, want);
}

// Defect caught: an instance that is no single path component, or `.` or
// `..`, so a container's path leaves its identifier's directory.
#[test]
fn an_instance_is_one_name()
{
    assert!(is_instance(b"console"));
    assert!(is_instance(b"app-leader"));
    for refused in [&b""[..], b".", b"..", b"a/b", b"/a", b"A"]
    {
        assert!(!is_instance(refused), "{refused:?}");
    }
}
