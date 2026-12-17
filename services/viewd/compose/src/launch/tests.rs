// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/compose/src/launch/tests.rs

//! The launch view's grants: what a launch names, checked against the
//! caller's view, the entry's asks and the job's ceiling.

use super::*;

/// A session with owner storage and `/system`, as the test profile's.
fn leader() -> Holdings
{
    Holdings::session(Session {
        owner: true,
        system: true,
        programs: false,
    })
}

fn all(leader: &Holdings) -> Holdings
{
    ceiling([ROOT_PATH], leader).unwrap()
}

// Defect caught: a session view listing `/files` with no owner storage, or
// `/programs` without its flag, so a ceiling or a grant could name an entry
// the session does not have.
#[test]
fn the_session_view_holds_what_the_session_has()
{
    let none = Holdings::session(Session::default());
    assert_eq!(none.whole(), Some(Access::ReadWrite));
    for entry in [
        Entry::Files,
        Entry::SettingsCommon,
        Entry::System,
        Entry::Programs,
    ]
    {
        assert_eq!(none.access(entry), None, "{entry:?}");
    }
    for entry in [Entry::Apps, Entry::Commands, Entry::Temp, Entry::Runtime]
    {
        assert_eq!(none.access(entry), Some(Access::ReadWrite), "{entry:?}");
    }
    let held = leader();
    assert_eq!(held.access(Entry::Files), Some(Access::ReadWrite));
    assert_eq!(held.access(Entry::System), Some(Access::ReadWrite));
    assert_eq!(held.access(Entry::Programs), None);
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
        b"/apps/org.example.app",
        b"/containers",
    ]
    {
        assert_eq!(named(path), None, "{path:?}");
    }
}

// Defect caught: a job's ceiling naming an entry the leader's view does not
// hold, so a job could be granted what its leader never had.
#[test]
fn a_ceiling_holds_only_what_the_leader_holds()
{
    let leader = Holdings::session(Session::default());
    assert_eq!(
        ceiling([&b"/temp"[..], b"/files"], &leader),
        Err(Refusal::NotInView(b"/files"))
    );
    assert_eq!(
        ceiling([&b"/scratch"[..]], &leader),
        Err(Refusal::Unknown(b"/scratch"))
    );
    let job = ceiling([&b"/temp"[..], b"/commands"], &leader).unwrap();
    assert_eq!(job.whole(), None);
    assert_eq!(job.access(Entry::Temp), Some(Access::ReadWrite));
    assert_eq!(job.access(Entry::Runtime), None);
    let whole = all(&leader);
    assert_eq!(whole.whole(), Some(Access::ReadWrite));
    assert_eq!(whole.access(Entry::Runtime), Some(Access::ReadWrite));
    assert_eq!(whole.access(Entry::Files), None);
}

// Defect caught: an entry granted with no ask that covers it, or granted
// past the job's ceiling, or from a caller that does not hold it.
#[test]
fn each_path_is_in_the_callers_view_asked_and_within_the_ceiling()
{
    let leader = leader();
    let ceiling_temp = ceiling([&b"/temp"[..]], &leader).unwrap();
    let whole = all(&leader);
    assert_eq!(
        grant(
            Launched {
                asks: &[Ask::Temp],
                tmp: false
            },
            [&b"/files"[..]],
            &leader,
            &whole
        ),
        Err(Refusal::NotAsked(b"/files"))
    );
    assert_eq!(
        grant(
            Launched {
                asks: &[Ask::Files],
                tmp: false
            },
            [&b"/files"[..]],
            &leader,
            &ceiling_temp
        ),
        Err(Refusal::BeyondCeiling(b"/files"))
    );
    let caller = grant(
        Launched {
            asks: &[Ask::Temp],
            tmp: false,
        },
        [&b"/temp"[..]],
        &leader,
        &whole,
    )
    .unwrap()
    .holdings;
    assert_eq!(
        grant(
            Launched {
                asks: &[Ask::Files],
                tmp: false
            },
            [&b"/files"[..]],
            &caller,
            &whole
        ),
        Err(Refusal::NotInView(b"/files"))
    );
    assert_eq!(
        grant(
            Launched {
                asks: &[Ask::Namespace],
                tmp: false
            },
            [ROOT_PATH],
            &caller,
            &whole
        ),
        Err(Refusal::NotInView(ROOT_PATH))
    );
    assert_eq!(
        grant(
            Launched {
                asks: &[Ask::Temp],
                tmp: false
            },
            [&b"/tmp"[..]],
            &leader,
            &whole
        ),
        Err(Refusal::Unknown(b"/tmp"))
    );
}

// Defect caught: an entry that was not named, or not granted, held by the
// child all the same: it must be absent from the child's view.
#[test]
fn an_entry_not_granted_is_absent()
{
    let leader = leader();
    let held = grant(
        Launched {
            asks: &[Ask::Temp, Ask::Files, Ask::Commands],
            tmp: false,
        },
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
    let nothing = grant(
        Launched {
            asks: &[Ask::Temp],
            tmp: false,
        },
        [],
        &leader,
        &all(&leader),
    )
    .unwrap();
    assert_eq!(nothing, Grant::default());
}

// Defect caught: `namespace:read` granting a writable entry, or `/`
// granting an entry the caller does not hold.
#[test]
fn namespace_read_holds_every_entry_read_only()
{
    let leader = leader();
    let whole = all(&leader);
    let read = grant(
        Launched {
            asks: &[Ask::NamespaceRead],
            tmp: false,
        },
        [ROOT_PATH],
        &leader,
        &whole,
    )
    .unwrap()
    .holdings;
    assert_eq!(read.whole(), Some(Access::ReadOnly));
    for entry in Entry::ALL
    {
        let want = leader.access(entry).map(|_| Access::ReadOnly);
        assert_eq!(read.access(entry), want, "{entry:?}");
    }
    let written = grant(
        Launched {
            asks: &[Ask::NamespaceRead, Ask::Files],
            tmp: false,
        },
        [ROOT_PATH, b"/files"],
        &leader,
        &whole,
    )
    .unwrap()
    .holdings;
    assert_eq!(written.access(Entry::Files), Some(Access::ReadWrite));
    assert_eq!(written.access(Entry::Temp), Some(Access::ReadOnly));
    let rw = grant(
        Launched {
            asks: &[Ask::Namespace],
            tmp: false,
        },
        [ROOT_PATH],
        &leader,
        &whole,
    )
    .unwrap()
    .holdings;
    assert_eq!(rw.access(Entry::Runtime), Some(Access::ReadWrite));
    assert_eq!(rw.access(Entry::Programs), None);
}

// Defect caught: a child wider than its caller: a caller holding an entry
// read-only passing it on read-write.
#[test]
fn a_grant_is_never_wider_than_the_callers_view()
{
    let leader = leader();
    let whole = all(&leader);
    let caller = grant(
        Launched {
            asks: &[Ask::NamespaceRead],
            tmp: false,
        },
        [ROOT_PATH],
        &leader,
        &whole,
    )
    .unwrap()
    .holdings;
    let child = grant(
        Launched {
            asks: &[Ask::Files, Ask::Namespace],
            tmp: false,
        },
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
        grant(
            Launched { asks, tmp: compat },
            paths.iter().copied(),
            &leader,
            &whole,
        )
        .unwrap()
        .tmp
    };
    assert!(tmp(&[Ask::Temp], true, &[b"/temp"]));
    assert!(!tmp(&[Ask::Temp], false, &[b"/temp"]));
    assert!(!tmp(&[Ask::Temp, Ask::Files], true, &[b"/files"]));
    assert!(tmp(&[Ask::Namespace], true, &[ROOT_PATH]));
}

// Defect caught (interim, #2155 changes this test): an ask within the job's
// ceiling withheld or referred before the default rules exist. `files` is
// on consent in both default rule sets, yet is granted while no rule is
// built.
#[test]
fn every_named_ask_within_the_ceiling_is_granted_until_the_default_rules()
{
    let leader = leader();
    let whole = all(&leader);
    let held = grant(
        Launched {
            asks: &[Ask::Files, Ask::Home, Ask::Namespace],
            tmp: false,
        },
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
