// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/compose/src/launch/tests.rs

//! The launch view's grants: what a launch names, checked against the
//! caller's view, the entry's asks and the job's ceiling.

use super::*;
use crate::rules::Rules;

/// A session with owner storage, as a services-layer profile's.
fn leader() -> Holdings
{
    Holdings::session(Session {
        owner: true,
        spaces: 2,
    })
}

/// A services-layer profile's session: owner storage and two spaces.
const OWNED: Session = Session {
    owner: true,
    spaces: 2,
};

fn all(leader: &Holdings) -> Holdings
{
    ceiling([ROOT_PATH], leader, at()).unwrap()
}

/// The session's volumes: `media` at index 0 and `card` at index 1.
fn placed(name: &[u8]) -> Option<usize>
{
    [b"media".as_slice(), b"card"]
        .iter()
        .position(|&volume| volume == name)
}

/// The session's spaces: `shared` at index 0 and `photos` at index 1.
fn spaces(name: &[u8]) -> Option<usize>
{
    [b"shared".as_slice(), b"photos"]
        .iter()
        .position(|&space| space == name)
}

/// The session's volumes and spaces by name.
fn at() -> Placed<'static>
{
    Placed {
        volume: &placed,
        space: &spaces,
    }
}

/// The identifier of the launched entry's app.
const OWN: &[u8] = b"org.example.app";

/// An app another than the launched entry's.
const OTHER: &[u8] = b"org.example.other";

/// Whether a launcher's view holds `/apps/OTHER`: the leader's does.
fn holds_other(identifier: &[u8]) -> bool
{
    identifier == OTHER
}

/// An entry of `OWN` asking `asks`, with `compat = tmp` when `tmp`, and
/// declaring `declares`.
fn entry<'s, 'a>(asks: &'s [Ask<'a>], tmp: Tmp, declares: Declarations) -> Launched<'s, 'a>
{
    Launched {
        identifier: OWN,
        asks,
        declares,
        tmp: tmp == Tmp::Declared,
    }
}

/// Whether an entry's `compat` declares `tmp`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tmp
{
    Declared,
    No,
}

/// No declaration.
const NONE: Declarations = Declarations {
    storage: false,
    settings: false,
};

/// The grant of an entry asking `asks` and declaring nothing, launched by a
/// caller of `caller` in a job of `ceiling` naming `paths`, in a session
/// with owner storage.
fn granted<'a>(
    asks: &[Ask<'_>],
    tmp: Tmp,
    paths: impl IntoIterator<Item = &'a [u8]>,
    caller: &Holdings,
    ceiling: &Holdings,
) -> Result<Grant, Refusal<'a>>
{
    let launcher = Launcher {
        session: OWNED,
        holdings: caller,
        holds_app: &holds_other,
        volume: &placed,
        space: &spaces,
        ceiling,
        rules: &Rules::granting(asks.iter().copied()),
    };
    grant(entry(asks, tmp, NONE), paths, Grants::Named, launcher).map(|composed| composed.grant)
}

// Defect caught: a session view listing `/files` with no owner storage, so a
// ceiling or a grant could name an entry the session does not have.
#[test]
fn the_session_view_holds_what_the_session_has()
{
    let none = Holdings::session(Session::default());
    assert_eq!(none.whole(), Some(Access::ReadWrite));
    for entry in [Entry::Files, Entry::SettingsCommon]
    {
        assert_eq!(none.access(entry), None, "{entry:?}");
    }
    for entry in [Entry::Apps, Entry::Commands, Entry::Temp, Entry::Runtime]
    {
        assert_eq!(none.access(entry), Some(Access::ReadWrite), "{entry:?}");
    }
    let held = leader();
    assert_eq!(held.access(Entry::Files), Some(Access::ReadWrite));
    assert_eq!(held.access(Entry::SettingsCommon), Some(Access::ReadWrite));
}

// Defect caught: a path read by prefix or with a trailing slash, so a launch
// names an entry by a path the session view does not use.
#[test]
fn only_an_entrys_own_session_path_names_it()
{
    assert_eq!(named(b"/"), Some(Named::Root));
    assert_eq!(named(b"/files"), Some(Named::Entry(Entry::Files)));
    assert_eq!(
        named(b"/settings/common"),
        Some(Named::Entry(Entry::SettingsCommon))
    );
    for path in [
        &b""[..],
        b"files",
        b"/files/",
        b"/files/doc",
        b"/settings",
        b"/scratch",
        b"/tmp",
        b"/containers",
        b"/apps/",
        b"/apps/a/b",
        b"/containers/a/state",
        b"/self/state",
    ]
    {
        assert_eq!(named(path), None, "{path:?}");
    }
    assert_eq!(named(b"/apps/org.example.app"), Some(Named::App(OWN)));
    assert_eq!(
        named(b"/settings/org.example.app"),
        Some(Named::Declared(Declaration::Settings, OWN))
    );
    assert_eq!(
        named(b"/containers/org.example.app"),
        Some(Named::Declared(Declaration::Storage, OWN))
    );
}

// Defect caught: a job's ceiling naming an entry the leader's view does not
// hold, so a job could be granted what its leader never had.
#[test]
fn a_ceiling_holds_only_what_the_leader_holds()
{
    let leader = Holdings::session(Session::default());
    assert_eq!(
        ceiling([&b"/temp"[..], b"/files"], &leader, at()),
        Err(Refusal::NotInView(b"/files"))
    );
    assert_eq!(
        ceiling([&b"/scratch"[..]], &leader, at()),
        Err(Refusal::Unknown(b"/scratch"))
    );
    let job = ceiling([&b"/temp"[..], b"/commands"], &leader, at()).unwrap();
    assert_eq!(job.whole(), None);
    assert_eq!(job.access(Entry::Temp), Some(Access::ReadWrite));
    assert_eq!(job.access(Entry::Runtime), None);
    let whole = all(&leader);
    assert_eq!(whole.whole(), Some(Access::ReadWrite));
    assert_eq!(whole.access(Entry::Runtime), Some(Access::ReadWrite));
    assert_eq!(whole.access(Entry::Files), None);
}

// Defect caught: an entry granted with no ask that covers it, or granted
// past the job's ceiling (it is referred, below), or from a caller that does
// not hold it.
#[test]
fn each_path_is_in_the_callers_view_asked_and_within_the_ceiling()
{
    let leader = leader();
    let ceiling_temp = ceiling([&b"/temp"[..]], &leader, at()).unwrap();
    let whole = all(&leader);
    assert_eq!(
        granted(&[Ask::Temp], Tmp::No, [&b"/files"[..]], &leader, &whole),
        Err(Refusal::NotAsked(b"/files"))
    );
    let beyond = granted(
        &[Ask::Files],
        Tmp::No,
        [&b"/files"[..]],
        &leader,
        &ceiling_temp,
    )
    .unwrap();
    assert_eq!(beyond.holdings.access(Entry::Files), None);
    let caller = granted(&[Ask::Temp], Tmp::No, [&b"/temp"[..]], &leader, &whole)
        .unwrap()
        .holdings;
    assert_eq!(
        granted(&[Ask::Files], Tmp::No, [&b"/files"[..]], &caller, &whole),
        Err(Refusal::NotInView(b"/files"))
    );
    assert_eq!(
        granted(&[Ask::Namespace], Tmp::No, [ROOT_PATH], &caller, &whole),
        Err(Refusal::NotInView(ROOT_PATH))
    );
    assert_eq!(
        granted(&[Ask::Temp], Tmp::No, [&b"/tmp"[..]], &leader, &whole),
        Err(Refusal::Unknown(b"/tmp"))
    );
}

// Defect caught: an entry that was not named, or not granted, held by the
// child all the same: it must be absent from the child's view.
#[test]
fn an_entry_not_granted_is_absent()
{
    let leader = leader();
    let held = granted(
        &[Ask::Temp, Ask::Files, Ask::Commands],
        Tmp::No,
        [&b"/temp"[..]],
        &leader,
        &all(&leader),
    )
    .unwrap()
    .holdings;
    assert_eq!(held.access(Entry::Temp), Some(Access::ReadWrite));
    assert_eq!(held.whole(), None);
    for entry in Entry::ALL.into_iter().filter(|&entry| entry != Entry::Temp)
    {
        assert_eq!(held.access(entry), None, "{entry:?}");
    }
    let nothing = granted(&[Ask::Temp], Tmp::No, [], &leader, &all(&leader)).unwrap();
    assert_eq!(nothing, Grant::default());
}

// Defect caught: `namespace:read` granting a writable entry, or `/`
// granting an entry the caller does not hold.
#[test]
fn namespace_read_holds_every_entry_read_only()
{
    let leader = leader();
    let whole = all(&leader);
    let read = granted(&[Ask::NamespaceRead], Tmp::No, [ROOT_PATH], &leader, &whole)
        .unwrap()
        .holdings;
    assert_eq!(read.whole(), Some(Access::ReadOnly));
    for entry in Entry::ALL
    {
        let want = leader.access(entry).map(|_| Access::ReadOnly);
        assert_eq!(read.access(entry), want, "{entry:?}");
    }
    let written = granted(
        &[Ask::NamespaceRead, Ask::Files],
        Tmp::No,
        [ROOT_PATH, b"/files"],
        &leader,
        &whole,
    )
    .unwrap()
    .holdings;
    assert_eq!(written.access(Entry::Files), Some(Access::ReadWrite));
    assert_eq!(written.access(Entry::Temp), Some(Access::ReadOnly));
    let rw = granted(&[Ask::Namespace], Tmp::No, [ROOT_PATH], &leader, &whole)
        .unwrap()
        .holdings;
    assert_eq!(rw.access(Entry::Runtime), Some(Access::ReadWrite));
}

// Defect caught: a child wider than its caller: a caller holding an entry
// read-only passing it on read-write.
#[test]
fn a_grant_is_never_wider_than_the_callers_view()
{
    let leader = leader();
    let whole = all(&leader);
    let caller = granted(&[Ask::NamespaceRead], Tmp::No, [ROOT_PATH], &leader, &whole)
        .unwrap()
        .holdings;
    let child = granted(
        &[Ask::Files, Ask::Namespace],
        Tmp::No,
        [ROOT_PATH, b"/files"],
        &caller,
        &whole,
    )
    .unwrap()
    .holdings;
    assert_eq!(child.whole(), Some(Access::ReadOnly));
    assert_eq!(child.access(Entry::Files), Some(Access::ReadOnly));
}

// Defect caught: `/tmp` held by an entry that does not declare `tmp`, or
// by one that holds no `/temp`.
#[test]
fn tmp_is_held_with_temp_and_the_compat_declaration()
{
    let leader = leader();
    let whole = all(&leader);
    let tmp = |asks: &[Ask<'_>], compat, paths: &[&[u8]]| {
        granted(asks, compat, paths.iter().copied(), &leader, &whole)
            .unwrap()
            .tmp
    };
    assert!(tmp(&[Ask::Temp], Tmp::Declared, &[b"/temp"]));
    assert!(!tmp(&[Ask::Temp], Tmp::No, &[b"/temp"]));
    assert!(!tmp(&[Ask::Temp, Ask::Files], Tmp::Declared, &[b"/files"]));
    assert!(tmp(&[Ask::Namespace], Tmp::Declared, &[ROOT_PATH]));
}

// Defect caught: an ask the rules grant withheld or referred within the
// job's ceiling, so an image grant of `files`, `home` or `namespace` holds
// nothing.
#[test]
fn every_granted_ask_within_the_ceiling_is_held()
{
    let leader = leader();
    let whole = all(&leader);
    let held = granted(
        &[Ask::Files, Ask::Home, Ask::Namespace],
        Tmp::No,
        [&b"/files"[..], b"/settings/common", ROOT_PATH],
        &leader,
        &whole,
    )
    .unwrap()
    .holdings;
    assert_eq!(held.access(Entry::Files), Some(Access::ReadWrite));
    assert_eq!(held.access(Entry::SettingsCommon), Some(Access::ReadWrite));
    assert_eq!(held.whole(), Some(Access::ReadWrite));
}

// Defect caught: a job's ceiling naming an app's tree or an app's own
// storage, which pass by other rules than the ceiling's.
#[test]
fn a_ceiling_names_root_entries_alone()
{
    let leader = leader();
    for path in [
        &b"/apps/org.example.other"[..],
        b"/settings/org.example.app",
    ]
    {
        assert_eq!(ceiling([path], &leader, at()), Err(Refusal::Unknown(path)));
    }
}

// Defect caught: a passed `/apps/<identifier>` the caller's view does not
// hold accepted, so a launcher hands on a tree it never had; or one it holds
// refused, or bounded by the job's ceiling, which bounds asks alone.
#[test]
fn a_passed_tree_is_one_the_callers_view_holds()
{
    let leader = leader();
    let empty = Holdings::default();
    let launcher = Launcher {
        session: OWNED,
        holdings: &leader,
        holds_app: &holds_other,
        volume: &placed,
        space: &spaces,
        ceiling: &empty,
        rules: &Rules::defaults(),
    };
    let composed = grant(
        entry(&[], Tmp::No, NONE),
        [&b"/apps/org.example.other"[..]],
        Grants::Named,
        launcher,
    )
    .unwrap();
    assert_eq!(composed.passed, [OTHER]);
    assert_eq!(composed.grant, Grant::default());
    assert_eq!(
        grant(
            entry(&[], Tmp::No, NONE),
            [&b"/apps/org.example.third"[..]],
            Grants::Named,
            launcher
        ),
        Err(Refusal::NotInView(b"/apps/org.example.third"))
    );
}

// Defect caught: an app's own storage held without its declaration, held
// with no owner storage in the session, or another app's settings or
// container granted to the child by naming it.
#[test]
fn own_storage_is_held_by_declaration_alone()
{
    let leader = leader();
    let whole = all(&leader);
    let launcher = Launcher {
        session: OWNED,
        holdings: &leader,
        holds_app: &holds_other,
        volume: &placed,
        space: &spaces,
        ceiling: &whole,
        rules: &Rules::defaults(),
    };
    let both = Declarations {
        storage: true,
        settings: true,
    };
    let held = grant(entry(&[], Tmp::No, both), [], Grants::Named, launcher).unwrap();
    assert_eq!(
        held.grant.own,
        Own {
            settings: true,
            storage: true
        }
    );
    let unowned_session = Launcher {
        session: Session::default(),
        ..launcher
    };
    let unowned = grant(
        entry(&[], Tmp::No, both),
        [],
        Grants::Named,
        unowned_session,
    )
    .unwrap();
    assert_eq!(unowned.grant.own, Own::default());
    let named_own = [
        &b"/settings/org.example.app"[..],
        b"/containers/org.example.app",
    ];
    let named = grant(
        entry(&[], Tmp::No, both),
        named_own,
        Grants::Named,
        launcher,
    )
    .unwrap();
    assert_eq!(named, held);
    for path in named_own
    {
        assert_eq!(
            grant(
                entry(&[Ask::Namespace], Tmp::No, NONE),
                [path],
                Grants::Named,
                launcher
            ),
            Err(Refusal::NotDeclared(path))
        );
    }
    for path in [
        &b"/settings/org.example.other"[..],
        b"/containers/org.example.other",
    ]
    {
        assert_eq!(
            grant(
                entry(&[Ask::Namespace], Tmp::No, both),
                [path],
                Grants::Named,
                launcher
            ),
            Err(Refusal::NotDeclared(path))
        );
    }
}

// Defect caught: a working directory under `/self` accepted, which names
// another tree in the child; or one with `..` or an empty component, which
// a walk could read otherwise than the launcher meant.
#[test]
fn a_working_directory_is_a_session_path_outside_self()
{
    assert_eq!(cwd(b"/", LaunchedBy::Leader), Ok(&b""[..]));
    assert_eq!(
        cwd(b"/files/doc", LaunchedBy::Leader),
        Ok(&b"files/doc"[..])
    );
    assert_eq!(cwd(b"/selfish", LaunchedBy::Leader), Ok(&b"selfish"[..]));
    assert_eq!(cwd(b"/self", LaunchedBy::Job), Err(CwdRefusal::UnderSelf));
    assert_eq!(
        cwd(b"/self/state", LaunchedBy::Job),
        Err(CwdRefusal::UnderSelf)
    );
    let long = [b'a'; crate::NAME_MAX + 1];
    let mut too_long = b"/files/".to_vec();
    too_long.extend_from_slice(&long);
    for path in [
        &b""[..],
        b"files",
        b"/files/",
        b"//files",
        b"/files/./doc",
        b"/files/../settings",
        b"/files/a\0b",
        &too_long,
    ]
    {
        assert_eq!(
            cwd(path, LaunchedBy::Job),
            Err(CwdRefusal::Invalid),
            "{path:?}"
        );
    }
}

#[test]
fn a_working_directory_under_scratch_is_the_job_s_own()
{
    assert_eq!(cwd(b"/scratch", LaunchedBy::Job), Ok(&b"scratch"[..]));
    assert_eq!(
        cwd(b"/scratch/run", LaunchedBy::Job),
        Ok(&b"scratch/run"[..])
    );
    assert_eq!(
        cwd(b"/scratch", LaunchedBy::Leader),
        Err(CwdRefusal::OtherScratch)
    );
    assert_eq!(
        cwd(b"/scratch/run", LaunchedBy::Leader),
        Err(CwdRefusal::OtherScratch)
    );
    assert_eq!(
        cwd(b"/scratchpad", LaunchedBy::Leader),
        Ok(&b"scratchpad"[..])
    );
}

// Defect caught: a group held twice in the table, one held under another
// app's root pin as the same group, the table grown past its bound, or a
// launch whose groups do not fit leaving some of them added.
#[test]
fn a_groups_index_is_one_per_group_and_pin()
{
    let (pin_a, pin_b) = ([0xA0; 64], [0xB0; 64]);
    let mut groups = Groups::new();
    let names: [&[u8]; 2] = [b"org.example.shared", b"org.example.tools"];
    assert_eq!(groups.hold(&pin_a, names.iter().copied()), Some(vec![0, 1]));
    assert_eq!(
        groups.hold(&pin_a, names.iter().rev().copied()),
        Some(vec![1, 0])
    );
    assert_eq!(groups.hold(&pin_b, names.iter().copied()), Some(vec![2, 3]));
    assert_eq!(groups.get(2), Some((&pin_b, names[0])));
    assert_eq!(groups.get(4), None);
    let many: Vec<Vec<u8>> = (0..GROUPS_HELD_MAX - 4)
        .map(|n| format!("org.example.g{n}").into_bytes())
        .collect();
    assert!(
        groups
            .hold(&pin_a, many.iter().map(Vec::as_slice))
            .is_some()
    );
    // The table is full: a group it holds is found, a new one refused, and
    // a refused hold adds none of its groups.
    assert_eq!(groups.hold(&pin_a, names.iter().copied()), Some(vec![0, 1]));
    let over: [&[u8]; 2] = [names[0], b"org.example.new"];
    assert_eq!(groups.hold(&pin_a, over.iter().copied()), None);
    assert_eq!(groups.get(GROUPS_HELD_MAX), None);
    assert_eq!(
        groups.hold(&pin_b, [b"org.example.new".as_slice()].into_iter()),
        None
    );
}

// Defect caught: a launch view freed at its first process's end while a
// same-app child it inherited still runs under it, or never freed once its
// last process ended.
#[test]
fn a_view_of_a_process_lives_while_any_of_its_processes_runs()
{
    let mut view = Lifetime::launched(Ends::WithProcess);
    view.inherit();
    view.inherit();
    assert_eq!(view.processes(), 3);
    assert_eq!(view.ended(Posted::ProcessEnded), Freed::Nothing);
    assert_eq!(view.ended(Posted::ProcessEnded), Freed::Nothing);
    assert_eq!(view.ended(Posted::ProcessEnded), Freed::View);
    assert_eq!(view.processes(), 0);
}

// Defect caught: an inherited child's end, or a child never observed, freeing
// the view of a job's first process, whose own end procmgr posts only as the
// job's.
#[test]
fn a_view_of_a_job_lives_until_its_job_ends()
{
    let mut view = Lifetime::launched(Ends::WithJob);
    view.inherit();
    assert_eq!(view.left(), Freed::Nothing);
    view.inherit();
    assert_eq!(view.ended(Posted::ProcessEnded), Freed::Nothing);
    assert_eq!(view.ended(Posted::ProcessEnded), Freed::Nothing);
    assert_eq!(view.ended(Posted::JobEnded), Freed::Job);
}

// Defect caught: a child held for the view whose install failed before its
// observer was bound keeping the view alive, as no end is ever posted for it.
#[test]
fn a_child_never_observed_leaves_the_view()
{
    let mut view = Lifetime::launched(Ends::WithProcess);
    view.inherit();
    assert_eq!(view.ended(Posted::ProcessEnded), Freed::Nothing);
    assert_eq!(view.left(), Freed::View);
}

// Defect caught: a job's end posted to a same-app child's observer, which
// procmgr binds to the child's own job when the child is a job's first
// process, read as the end of the view's job, freeing a job that still runs.
#[test]
fn an_inherited_childs_job_end_is_one_process_end()
{
    let launched = correlator(7, Joined::Launched);
    let inherited = correlator(7, Joined::Inherited);
    assert_eq!(launched, 7);
    assert_ne!(inherited, launched);
    assert_eq!(
        posted(launched, Posted::JobEnded),
        Some((7, Posted::JobEnded))
    );
    assert_eq!(
        posted(launched, Posted::ProcessEnded),
        Some((7, Posted::ProcessEnded))
    );
    assert_eq!(
        posted(inherited, Posted::JobEnded),
        Some((7, Posted::ProcessEnded))
    );
    assert_eq!(posted(1 << 40, Posted::JobEnded), None);
    // The view of a job's first process, with one same-app child whose own
    // job ends: the view and its job stay.
    let mut view = Lifetime::launched(Ends::WithJob);
    view.inherit();
    let (_, end) = posted(inherited, Posted::JobEnded).unwrap();
    assert_eq!(view.ended(end), Freed::Nothing);
    assert_eq!(view.processes(), 1);
    assert_eq!(view.ended(Posted::JobEnded), Freed::Job);
}

/// The entries a launch of an entry asking `asks` refers, named `paths` by
/// a caller of `caller` in a job of `ceiling`, with what it grants.
fn referred<'a>(
    asks: &[Ask<'_>],
    paths: impl IntoIterator<Item = &'a [u8]>,
    caller: &Holdings,
    ceiling: &Holdings,
) -> Result<(Grant, Holdings), Refusal<'a>>
{
    let launcher = Launcher {
        session: OWNED,
        holdings: caller,
        holds_app: &holds_other,
        volume: &placed,
        space: &spaces,
        ceiling,
        rules: &Rules::granting(asks.iter().copied()),
    };
    grant(entry(asks, Tmp::No, NONE), paths, Grants::Named, launcher)
        .map(|composed| (composed.grant, composed.referred))
}

// Defect caught: a path beyond the job's ceiling refused, granted, or
// referred wider than the caller holds it or the ask covers it; a path
// within the ceiling referred; a refusal that should come first (not in the
// caller's view, not asked) turned into a referral.
#[test]
fn a_path_beyond_the_ceiling_is_referred_at_the_narrower_access()
{
    let leader = leader();
    let ceiling_temp = ceiling([&b"/temp"[..]], &leader, at()).unwrap();
    let (grant, refer) = referred(
        &[Ask::Files, Ask::Temp],
        [&b"/temp"[..], b"/files"],
        &leader,
        &ceiling_temp,
    )
    .unwrap();
    assert_eq!(grant.holdings.access(Entry::Temp), Some(Access::ReadWrite));
    assert_eq!(grant.holdings.access(Entry::Files), None);
    assert_eq!(refer.access(Entry::Files), Some(Access::ReadWrite));
    assert_eq!(refer.access(Entry::Temp), None);
    assert_eq!(refer.whole(), None);
    assert!(!refer.is_empty());
    let (_, none) = referred(&[Ask::Temp], [&b"/temp"[..]], &leader, &ceiling_temp).unwrap();
    assert!(none.is_empty());
    let (_, read) = referred(&[Ask::NamespaceRead], [ROOT_PATH], &leader, &ceiling_temp).unwrap();
    assert_eq!(read.whole(), Some(Access::ReadOnly));
    assert_eq!(read.access(Entry::Files), Some(Access::ReadOnly));
    let caller = granted(
        &[Ask::NamespaceRead],
        Tmp::No,
        [ROOT_PATH],
        &leader,
        &all(&leader),
    )
    .unwrap()
    .holdings;
    let (_, narrow) = referred(&[Ask::Files], [&b"/files"[..]], &caller, &ceiling_temp).unwrap();
    assert_eq!(narrow.access(Entry::Files), Some(Access::ReadOnly));
    let temp_only = granted(
        &[Ask::Temp],
        Tmp::No,
        [&b"/temp"[..]],
        &leader,
        &all(&leader),
    )
    .unwrap()
    .holdings;
    assert_eq!(
        referred(&[Ask::Files], [&b"/files"[..]], &temp_only, &ceiling_temp),
        Err(Refusal::NotInView(b"/files"))
    );
    assert_eq!(
        referred(&[Ask::Temp], [&b"/files"[..]], &leader, &ceiling_temp),
        Err(Refusal::NotAsked(b"/files"))
    );
}

// Defect caught: `/volumes/<name>` read as no path or as a root entry, or a
// path of more than one component below `/volumes`, or `/volumes` itself,
// read as a volume.
#[test]
fn a_volume_is_named_by_its_session_path()
{
    assert_eq!(named(b"/volumes/media"), Some(Named::Volume(b"media")));
    assert_eq!(named(b"/volumes"), None);
    assert_eq!(named(b"/volumes/"), None);
    assert_eq!(named(b"/volumes/media/photos"), None);
}

// Defect caught: a ceiling naming a volume the session has not placed, or
// holding a volume it does not name; a `/` ceiling that misses a volume
// the leader holds, those placed after the job started included.
#[test]
fn a_ceiling_holds_the_volumes_it_names()
{
    let leader = leader();
    let job = ceiling([&b"/volumes/media"[..]], &leader, at()).unwrap();
    assert_eq!(job.volume(0), Some(Access::ReadWrite));
    assert_eq!(job.volume(1), None);
    assert_eq!(job.whole(), None);
    assert!(!job.is_empty());
    assert_eq!(
        ceiling([&b"/volumes/absent"[..]], &leader, at()),
        Err(Refusal::NotInView(b"/volumes/absent"))
    );
    let whole = all(&leader);
    assert_eq!(whole.volume(1), Some(Access::ReadWrite));
    assert_eq!(whole.volume(VOLUMES_HELD_MAX - 1), Some(Access::ReadWrite));
    assert_eq!(whole.volume(VOLUMES_HELD_MAX), None);
    let one_volume = granted(
        &[Ask::Volume(b"media")],
        Tmp::No,
        [&b"/volumes/media"[..]],
        &leader,
        &whole,
    )
    .unwrap()
    .holdings;
    assert_eq!(
        ceiling([&b"/volumes/card"[..]], &one_volume, at()),
        Err(Refusal::NotInView(b"/volumes/card"))
    );
}

// Defect caught: a volume granted without its own ask or `namespace`, by
// the ask of another volume's name, wider than the caller or the ceiling
// holds it, or past the ceiling instead of referred; a volume the session
// has not placed accepted.
#[test]
fn a_volume_is_granted_by_its_ask_within_the_ceiling()
{
    let leader = leader();
    let whole = all(&leader);
    let media = [&b"/volumes/media"[..]];
    let held = granted(&[Ask::Volume(b"media")], Tmp::No, media, &leader, &whole)
        .unwrap()
        .holdings;
    assert_eq!(held.volume(0), Some(Access::ReadWrite));
    assert_eq!(held.volume(1), None);
    assert_eq!(held.whole(), None);
    assert_eq!(
        granted(&[Ask::Volume(b"card")], Tmp::No, media, &leader, &whole),
        Err(Refusal::NotAsked(b"/volumes/media"))
    );
    assert_eq!(
        granted(&[Ask::Files], Tmp::No, media, &leader, &whole),
        Err(Refusal::NotAsked(b"/volumes/media"))
    );
    assert_eq!(
        granted(
            &[Ask::Volume(b"absent")],
            Tmp::No,
            [&b"/volumes/absent"[..]],
            &leader,
            &whole
        ),
        Err(Refusal::NotInView(b"/volumes/absent"))
    );
    let read = granted(&[Ask::NamespaceRead], Tmp::No, [ROOT_PATH], &leader, &whole)
        .unwrap()
        .holdings;
    assert_eq!(read.volume(0), Some(Access::ReadOnly));
    assert_eq!(read.volume(1), Some(Access::ReadOnly));
    let narrowed = granted(&[Ask::Volume(b"media")], Tmp::No, media, &read, &whole)
        .unwrap()
        .holdings;
    assert_eq!(narrowed.volume(0), Some(Access::ReadOnly));
    let card_only = ceiling([&b"/volumes/card"[..]], &leader, at()).unwrap();
    let within = granted(&[Ask::Namespace], Tmp::No, [ROOT_PATH], &leader, &whole).unwrap();
    assert_eq!(within.holdings.volume(0), Some(Access::ReadWrite));
    let (bounded, refer) = referred(
        &[Ask::Namespace],
        [&b"/volumes/card"[..]],
        &leader,
        &card_only,
    )
    .unwrap();
    assert_eq!(bounded.holdings.volume(1), Some(Access::ReadWrite));
    assert!(refer.is_empty());
}

// Defect caught: a volume beyond the ceiling granted or refused instead of
// referred, or referred wider than the caller holds it; a `/` beyond the
// ceiling that refers no volume.
#[test]
fn a_volume_beyond_the_ceiling_is_referred()
{
    let leader = leader();
    let ceiling_temp = ceiling([&b"/temp"[..]], &leader, at()).unwrap();
    let (grant, refer) = referred(
        &[Ask::Volume(b"media")],
        [&b"/volumes/media"[..]],
        &leader,
        &ceiling_temp,
    )
    .unwrap();
    assert_eq!(grant.holdings.volume(0), None);
    assert_eq!(refer.volume(0), Some(Access::ReadWrite));
    assert_eq!(refer.volume(1), None);
    let read = granted(
        &[Ask::NamespaceRead],
        Tmp::No,
        [ROOT_PATH],
        &leader,
        &all(&leader),
    )
    .unwrap()
    .holdings;
    let (_, narrow) = referred(
        &[Ask::Volume(b"media")],
        [&b"/volumes/media"[..]],
        &read,
        &ceiling_temp,
    )
    .unwrap();
    assert_eq!(narrow.volume(0), Some(Access::ReadOnly));
    let (_, whole) = referred(&[Ask::NamespaceRead], [ROOT_PATH], &leader, &ceiling_temp).unwrap();
    assert_eq!(whole.volume(1), Some(Access::ReadOnly));
}

// Defect caught: `/spaces/<name>` read as no path, as a root entry or as a
// volume, or a path of more than one component below `/spaces`, or
// `/spaces` itself, read as a space.
#[test]
fn a_space_is_named_by_its_session_path()
{
    assert_eq!(named(b"/spaces/shared"), Some(Named::Space(b"shared")));
    assert_eq!(named(b"/spaces"), None);
    assert_eq!(named(b"/spaces/"), None);
    assert_eq!(named(b"/spaces/shared/notes"), None);
}

// Defect caught: a ceiling naming a space the session does not hold, or
// holding a space it does not name, or a volume of the space's index; a `/`
// ceiling that misses a space the leader holds.
#[test]
fn a_ceiling_holds_the_spaces_it_names()
{
    let leader = leader();
    let job = ceiling([&b"/spaces/photos"[..]], &leader, at()).unwrap();
    assert_eq!(job.space(1), Some(Access::ReadWrite));
    assert_eq!(job.space(0), None);
    assert_eq!(job.volume(1), None);
    assert_eq!(job.whole(), None);
    assert!(!job.is_empty());
    assert!(job.holds_spaces());
    assert_eq!(
        ceiling([&b"/spaces/absent"[..]], &leader, at()),
        Err(Refusal::NotInView(b"/spaces/absent"))
    );
    let whole = all(&leader);
    assert_eq!(whole.space(0), Some(Access::ReadWrite));
    assert_eq!(whole.space(1), Some(Access::ReadWrite));
    assert_eq!(whole.space(2), None);
    assert_eq!(whole.space(SPACES_HELD_MAX), None);
    assert!(
        !ceiling([&b"/temp"[..]], &leader, at())
            .unwrap()
            .holds_spaces()
    );
}

// Defect caught: a space granted without its own ask or `namespace`, by the
// ask of another space's name or of a volume of its name, wider than the
// caller or the ceiling holds it, or past the ceiling instead of referred; a
// space the session does not hold accepted; a space ask left out of the
// grant with `LAUNCH_ASKS`.
#[test]
fn a_space_is_granted_by_its_ask_within_the_ceiling()
{
    let leader = leader();
    let whole = all(&leader);
    let shared = [&b"/spaces/shared"[..]];
    let held = granted(&[Ask::Space(b"shared")], Tmp::No, shared, &leader, &whole)
        .unwrap()
        .holdings;
    assert_eq!(held.space(0), Some(Access::ReadWrite));
    assert_eq!(held.space(1), None);
    assert_eq!(held.volume(0), None);
    for asks in [
        &[Ask::Space(b"photos")][..],
        &[Ask::Volume(b"shared")],
        &[Ask::Files],
    ]
    {
        assert_eq!(
            granted(asks, Tmp::No, shared, &leader, &whole),
            Err(Refusal::NotAsked(b"/spaces/shared")),
            "{asks:?}"
        );
    }
    assert_eq!(
        granted(
            &[Ask::Space(b"absent")],
            Tmp::No,
            [&b"/spaces/absent"[..]],
            &leader,
            &whole
        ),
        Err(Refusal::NotInView(b"/spaces/absent"))
    );
    let read = granted(&[Ask::NamespaceRead], Tmp::No, [ROOT_PATH], &leader, &whole)
        .unwrap()
        .holdings;
    assert_eq!(read.space(0), Some(Access::ReadOnly));
    assert_eq!(read.space(1), Some(Access::ReadOnly));
    let narrowed = granted(&[Ask::Space(b"shared")], Tmp::No, shared, &read, &whole)
        .unwrap()
        .holdings;
    assert_eq!(narrowed.space(0), Some(Access::ReadOnly));
    let named_too = granted(&[Ask::Namespace], Tmp::No, shared, &leader, &whole)
        .unwrap()
        .holdings;
    assert_eq!(named_too.space(0), Some(Access::ReadWrite));
    let (asked, refer) = with_asks(&[Ask::Space(b"photos")], [], &leader, &whole).unwrap();
    assert_eq!(asked.holdings.space(1), Some(Access::ReadWrite));
    assert_eq!(asked.holdings.space(0), None);
    assert!(refer.is_empty());
    let (absent, _) = with_asks(&[Ask::Space(b"absent")], [], &leader, &whole).unwrap();
    assert!(absent.holdings.is_empty());
}

// Defect caught: a space beyond the ceiling granted or refused instead of
// referred, or referred wider than the caller holds it; a `/` beyond the
// ceiling that refers no space, or refers a space the session does not hold,
// so `REFERRALS` names a space with no name behind it.
#[test]
fn a_space_beyond_the_ceiling_is_referred()
{
    let leader = leader();
    let ceiling_temp = ceiling([&b"/temp"[..]], &leader, at()).unwrap();
    let (grant, refer) = referred(
        &[Ask::Space(b"shared")],
        [&b"/spaces/shared"[..]],
        &leader,
        &ceiling_temp,
    )
    .unwrap();
    assert_eq!(grant.holdings.space(0), None);
    assert_eq!(refer.space(0), Some(Access::ReadWrite));
    assert_eq!(refer.space(1), None);
    let (_, whole) = referred(&[Ask::NamespaceRead], [ROOT_PATH], &leader, &ceiling_temp).unwrap();
    assert_eq!(whole.space(1), Some(Access::ReadOnly));
    assert_eq!(whole.spaces(), (0, 0b11));
}

// Defect caught: a session view holding a space past the count the session
// holds, so a `/` ceiling or referral names a space `SPACES` never handed
// over.
#[test]
fn a_session_view_holds_only_the_spaces_handed_over()
{
    for (count, held) in [(0, 0), (1, 0b1), (2, 0b11), (SPACES_HELD_MAX, u64::MAX)]
    {
        let session = Holdings::session(Session {
            spaces: count,
            ..OWNED
        });
        assert_eq!(session.spaces(), (held, 0), "{count}");
        assert_eq!(all(&session).spaces(), (held, 0), "{count}");
    }
    let none = Holdings::session(Session::default());
    assert!(!none.holds_spaces());
}

/// What a launch of an entry asking `asks`, naming `paths` with
/// [`Grants::NamedAndAsks`], by a caller of `caller` in a job of `ceiling`,
/// grants and refers.
fn with_asks<'a>(
    asks: &[Ask<'_>],
    paths: impl IntoIterator<Item = &'a [u8]>,
    caller: &Holdings,
    ceiling: &Holdings,
) -> Result<(Grant, Holdings), Refusal<'a>>
{
    let launcher = Launcher {
        session: OWNED,
        holdings: caller,
        holds_app: &holds_other,
        volume: &placed,
        space: &spaces,
        ceiling,
        rules: &Rules::granting(asks.iter().copied()),
    };
    grant(
        entry(asks, Tmp::No, NONE),
        paths,
        Grants::NamedAndAsks,
        launcher,
    )
    .map(|composed| (composed.grant, composed.referred))
}

// Defect caught: an ask of the launched entry granted other than a path the
// launch names for it would be (another entry, another access, a volume of
// another index), an ask that names no part of the namespace (`designated`,
// `pty`, a named capability) granting one, or the asks granted without the
// flag.
#[test]
fn an_entrys_asks_are_granted_as_the_paths_they_name()
{
    let leader = leader();
    let whole = all(&leader);
    let asks = [
        Ask::Files,
        Ask::Home,
        Ask::Temp,
        Ask::Volume(b"card"),
        Ask::Designated,
        Ask::Pty,
        Ask::Space(b"shared"),
        Ask::Capability(b"netd.socket"),
    ];
    let (by_asks, refer) = with_asks(&asks, [], &leader, &whole).unwrap();
    assert!(refer.is_empty());
    let by_paths = granted(
        &asks,
        Tmp::No,
        [
            &b"/files"[..],
            b"/settings/common",
            b"/temp",
            b"/volumes/card",
            b"/spaces/shared",
        ],
        &leader,
        &whole,
    )
    .unwrap();
    assert_eq!(by_asks, by_paths);
    assert_eq!(by_asks.holdings.space(0), Some(Access::ReadWrite));
    assert_eq!(by_asks.holdings.space(1), None);
    assert_eq!(
        by_asks.holdings.access(Entry::Files),
        Some(Access::ReadWrite)
    );
    assert_eq!(
        by_asks.holdings.access(Entry::SettingsCommon),
        Some(Access::ReadWrite)
    );
    assert_eq!(by_asks.holdings.access(Entry::Commands), None);
    assert_eq!(by_asks.holdings.volume(0), None);
    assert_eq!(by_asks.holdings.volume(1), Some(Access::ReadWrite));
    assert_eq!(by_asks.holdings.whole(), None);
    let named_only = granted(&asks, Tmp::No, [], &leader, &whole).unwrap();
    assert_eq!(named_only, Grant::default());
    let (read, _) = with_asks(&[Ask::NamespaceRead], [], &leader, &whole).unwrap();
    assert_eq!(
        read,
        granted(&[Ask::NamespaceRead], Tmp::No, [ROOT_PATH], &leader, &whole).unwrap()
    );
    assert_eq!(read.holdings.whole(), Some(Access::ReadOnly));
}

// Defect caught: an ask whose part the caller's view does not hold refused,
// or granted wider than the caller holds it; an ask of a volume the session
// has not placed refused or granted; an ask beyond the ceiling granted
// instead of referred.
#[test]
fn an_ask_the_caller_does_not_hold_is_absent()
{
    let leader = leader();
    let whole = all(&leader);
    let temp_only = granted(&[Ask::Temp], Tmp::No, [&b"/temp"[..]], &leader, &whole)
        .unwrap()
        .holdings;
    let asks = [Ask::Files, Ask::Temp, Ask::Volume(b"absent")];
    let (held, refer) = with_asks(&asks, [], &temp_only, &whole).unwrap();
    assert!(refer.is_empty());
    assert_eq!(held.holdings.access(Entry::Files), None);
    assert_eq!(held.holdings.access(Entry::Temp), Some(Access::ReadWrite));
    assert!(held.holdings.volume(0).is_none() && held.holdings.volume(1).is_none());
    let read = granted(&[Ask::NamespaceRead], Tmp::No, [ROOT_PATH], &leader, &whole)
        .unwrap()
        .holdings;
    let (narrow, _) = with_asks(&[Ask::Files, Ask::Namespace], [], &read, &whole).unwrap();
    assert_eq!(narrow.holdings.access(Entry::Files), Some(Access::ReadOnly));
    assert_eq!(narrow.holdings.whole(), Some(Access::ReadOnly));
    let ceiling_temp = ceiling([&b"/temp"[..]], &leader, at()).unwrap();
    let (bounded, refer) = with_asks(&[Ask::Files, Ask::Temp], [], &leader, &ceiling_temp).unwrap();
    assert_eq!(
        bounded.holdings.access(Entry::Temp),
        Some(Access::ReadWrite)
    );
    assert_eq!(bounded.holdings.access(Entry::Files), None);
    assert_eq!(refer.access(Entry::Files), Some(Access::ReadWrite));
    assert_eq!(refer.access(Entry::Temp), None);
}

// Defect caught: a named path's refusal lifted by the asks, or the asks and
// the named paths granted as other than their union.
#[test]
fn the_asks_join_the_named_paths_whose_refusals_stand()
{
    let leader = leader();
    let whole = all(&leader);
    assert_eq!(
        with_asks(&[Ask::Temp], [&b"/files"[..]], &leader, &whole),
        Err(Refusal::NotAsked(b"/files"))
    );
    assert_eq!(
        with_asks(
            &[Ask::Namespace],
            [&b"/apps/org.example.third"[..]],
            &leader,
            &whole
        ),
        Err(Refusal::NotInView(b"/apps/org.example.third"))
    );
    let asks = [Ask::NamespaceRead, Ask::Files];
    let (union, _) = with_asks(&asks, [&b"/files"[..]], &leader, &whole).unwrap();
    assert_eq!(union.holdings.access(Entry::Files), Some(Access::ReadWrite));
    assert_eq!(union.holdings.access(Entry::Temp), Some(Access::ReadOnly));
    assert_eq!(union.holdings.whole(), Some(Access::ReadOnly));
}

// Defect caught: an observer bound past the event queue's entries, whose end
// the full queue would drop; a place kept after a refused bind, or freed while
// a bind that may have taken can still post its end; or a place kept after an
// end whose view was freed first.
#[test]
fn the_observers_held_never_pass_the_queues_entries()
{
    let mut observers = Observers::new(3);
    // A refused bind frees its place.
    assert!(observers.hold());
    observers.bound(Bind::Refused);
    assert_eq!(observers.held(), 0);
    // A bind that took, and one whose call failed after it may have reached
    // procmgr, keep theirs.
    assert!(observers.hold());
    observers.bound(Bind::Bound);
    assert!(observers.hold());
    observers.bound(Bind::Bound);
    assert!(observers.hold());
    assert!(!observers.hold());
    assert_eq!(observers.held(), 3);
    // An end of a live view frees the place and what the view's end frees.
    let mut view = Lifetime::launched(Ends::WithProcess);
    assert_eq!(
        observers.received(Some((&mut view, Posted::ProcessEnded))),
        Freed::View
    );
    assert_eq!(observers.held(), 2);
    // An end of a view freed first, or of a tag that names none, frees the
    // place and no view.
    assert_eq!(observers.received(None), Freed::Nothing);
    assert_eq!(observers.held(), 1);
    // The place of a bind that never took is held: past the queue's entries
    // a launch is refused, and no end is lost.
    assert!(observers.hold());
    assert!(observers.hold());
    assert!(!observers.hold());
    assert_eq!(observers.received(None), Freed::Nothing);
    assert_eq!(observers.received(None), Freed::Nothing);
    assert_eq!(observers.received(None), Freed::Nothing);
    assert_eq!(observers.held(), 0);
    assert_eq!(observers.received(None), Freed::Nothing);
    assert_eq!(observers.held(), 0);
}

// Defect caught: a server session's view granting an ask the rules leave to
// consent, which no person stands behind a server session to give, or
// holding `/files` its grant does not name.
#[test]
fn a_server_view_withholds_what_is_left_to_consent()
{
    let asks = [Ask::Files, Ask::Runtime, Ask::Temp, Ask::Volume(b"media")];
    let view = server_view(entry(&asks, Tmp::No, NONE), OWNED, &Rules::defaults(), at());
    assert_eq!(view.holdings.access(Entry::Files), None);
    assert_eq!(view.holdings.volume(0), None);
    assert_eq!(
        view.holdings.access(Entry::Runtime),
        Some(Access::ReadWrite)
    );
    assert_eq!(view.holdings.access(Entry::Temp), Some(Access::ReadWrite));
    assert_eq!(view.holdings.access(Entry::Commands), None);
    assert_eq!(view.holdings.access(Entry::SettingsCommon), None);
    assert_eq!(view.volumes, Vec::<Vec<u8>>::new());
}

// Defect caught: a server session's view missing what its grant names, a
// volume its grant names refused once placed after the view was composed,
// or a volume it does not ask for held.
#[test]
fn a_server_view_holds_what_its_grant_names()
{
    let asks = [
        Ask::Files,
        Ask::Volume(b"card"),
        Ask::Volume(b"later"),
        Ask::Volume(b"other"),
    ];
    let rules = Rules::granting([Ask::Files, Ask::Volume(b"card"), Ask::Volume(b"later")]);
    let mut view = server_view(entry(&asks, Tmp::No, NONE), OWNED, &rules, at());
    assert_eq!(view.holdings.access(Entry::Files), Some(Access::ReadWrite));
    assert_eq!(view.holdings.volume(0), None);
    assert_eq!(view.holdings.volume(1), Some(Access::ReadWrite));
    assert_eq!(view.holdings.access(Entry::Commands), None);
    assert!(view.place(2, b"later"));
    assert_eq!(view.holdings.volume(2), Some(Access::ReadWrite));
    assert!(!view.place(3, b"other"));
    assert_eq!(view.holdings.volume(3), None);
}

// Defect caught: a server whose grant names `namespace` not holding a
// volume placed after its view was composed, as the session view does.
#[test]
fn a_server_view_granted_the_namespace_holds_every_volume()
{
    let asks = [Ask::Namespace];
    let view = server_view(
        entry(&asks, Tmp::No, NONE),
        OWNED,
        &Rules::granting(asks.iter().copied()),
        at(),
    );
    assert_eq!(view.holdings.access(Entry::Files), Some(Access::ReadWrite));
    assert_eq!(view.holdings.volume(5), Some(Access::ReadWrite));
    assert_eq!(view.holdings.space(1), Some(Access::ReadWrite));
}
