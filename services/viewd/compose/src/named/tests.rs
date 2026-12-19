// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/compose/src/named/tests.rs

//! The session's named capabilities: the table's adds, all or none, and what
//! a launch grants of it under its rules.

use alloc::format;

use app_manifest::Ask;

use super::*;

/// `count` names of a named capability's form, `svc.cap<i>`.
fn names(count: usize) -> Vec<Vec<u8>>
{
    (0..count)
        .map(|i| format!("svc.cap{i}").into_bytes())
        .collect()
}

/// The window of `names`, the cap of each its index plus 100.
fn window(names: &[Vec<u8>]) -> Vec<(&[u8], u64)>
{
    names
        .iter()
        .zip(100u64..)
        .map(|(name, cap)| (name.as_slice(), cap))
        .collect()
}

/// A table holding `pwrmgr.deny` as cap 7 and `logd.query` as cap 8.
fn held() -> Table
{
    let mut table = Table::new();
    table
        .add(&[(b"pwrmgr.deny", 7), (b"logd.query", 8)])
        .unwrap();
    table
}

// Defect caught: a table that loses a name, pairs a name with another cap, or
// takes a name twice, or one not of a named capability's form.
#[test]
fn a_table_holds_each_name_once_and_of_its_form()
{
    let mut table = held();
    assert_eq!(table.len(), 2);
    assert_eq!(table.get(b"pwrmgr.deny"), Some(7));
    assert_eq!(table.get(b"logd.query"), Some(8));
    assert_eq!(table.get(b"logd.control"), None);
    for bad in [
        &b"pwrmgr"[..],
        b"Pwrmgr.deny",
        b"pwrmgr..deny",
        b".deny",
        b"",
    ]
    {
        assert_eq!(table.add(&[(bad, 9)]), Err(Refused::Invalid), "{bad:?}");
    }
    assert_eq!(table.add(&[(b"pwrmgr.deny", 9)]), Err(Refused::Invalid));
    assert_eq!(
        table.add(&[(b"logd.control", 9), (b"logd.control", 10)]),
        Err(Refused::Invalid)
    );
    assert_eq!(table.len(), 2);
    assert_eq!(table.add(&[(b"logd.control", 9)]), Ok(()));
    assert_eq!(table.get(b"logd.control"), Some(9));
}

// Defect caught: a refused window that leaves some of its names in the table,
// so a refusal whose caps the view service deletes leaves names naming freed
// slots.
#[test]
fn a_refused_window_adds_nothing()
{
    let mut table = held();
    assert_eq!(
        table.add(&[(b"logd.control", 9), (b"bad", 10)]),
        Err(Refused::Invalid)
    );
    assert_eq!(table.get(b"logd.control"), None);
    let all = names(NAMED_MAX);
    assert_eq!(table.add(&window(&all[..NAMED_MAX - 2])), Ok(()));
    assert_eq!(table.len(), NAMED_MAX);
    assert_eq!(table.add(&[(b"logd.control", 9)]), Err(Refused::Limit));
    assert_eq!(table.len(), NAMED_MAX);
    let mut fresh = Table::new();
    assert_eq!(
        fresh.add(&window(&names(NAMED_MAX + 1))),
        Err(Refused::Limit)
    );
    assert!(fresh.is_empty());
}

// Defect caught: a launch that grants a named capability its rules leave to
// consent or withhold, one the table does not hold, or a non-capability ask
// as one; or that grants a capability its job's creation path does not grant.
#[test]
fn a_launch_grants_what_its_rules_grant_and_the_table_holds()
{
    let table = held();
    let asks = [
        Ask::Files,
        Ask::Capability(b"pwrmgr.deny"),
        Ask::Capability(b"logd.control"),
        Ask::Capability(b"logd.query"),
        Ask::Capability(b"pwrmgr.deny"),
    ];
    let grant = Rules::granting([
        Ask::Capability(b"pwrmgr.deny"),
        Ask::Capability(b"logd.control"),
    ]);
    assert_eq!(
        granted(&table, &asks, &grant),
        [
            (&b"pwrmgr.deny"[..], Outcome::Given(7)),
            (b"logd.control", Outcome::NotHeld),
            (b"logd.query", Outcome::NotGranted(Rule::Withheld)),
        ]
    );
    assert_eq!(
        granted(&table, &asks, &Rules::defaults()),
        [
            (&b"pwrmgr.deny"[..], Outcome::NotGranted(Rule::OnConsent)),
            (b"logd.control", Outcome::NotGranted(Rule::OnConsent)),
            (b"logd.query", Outcome::NotGranted(Rule::OnConsent)),
        ]
    );
    // A launcher view whose path leaves the capability to consent, or grants
    // another, keeps it from the child whatever the child's own grant.
    let by_defaults = grant.stricter(&Rules::defaults());
    let by_other = grant.stricter(&Rules::granting([Ask::Capability(b"logd.query")]));
    for folded in [by_defaults, by_other]
    {
        let decided = granted(&table, &asks, &folded);
        assert!(
            decided
                .iter()
                .all(|(_, outcome)| !matches!(outcome, Outcome::Given(_))),
            "{decided:?}"
        );
    }
    assert!(
        granted(&Table::new(), &asks, &grant)
            .iter()
            .all(|&(_, outcome)| outcome != Outcome::Given(7))
    );
}

// Defect caught: a launch that grants more named capabilities than the
// child's granted table holds beside its job badge, so procmgr refuses the
// install, or that drops one within the bound.
#[test]
fn a_launch_grants_no_more_than_the_granted_table_holds()
{
    let all = names(NAMED_MAX);
    let mut table = Table::new();
    table.add(&window(&all)).unwrap();
    let asks: Vec<Ask<'_>> = all.iter().map(|name| Ask::Capability(name)).collect();
    let rules = Rules::granting(asks.iter().copied());
    let decided = granted(&table, &asks, &rules);
    assert_eq!(decided.len(), NAMED_MAX);
    for (i, &(name, outcome)) in decided.iter().enumerate()
    {
        assert_eq!(name, all[i].as_slice());
        if i < GRANTED_PER_LAUNCH
        {
            assert_eq!(outcome, Outcome::Given(100 + i as u64));
        }
        else
        {
            assert_eq!(outcome, Outcome::NoRoom);
        }
    }
}

// Defect caught: a table that refuses the floor's `timed`, so no session
// process is given the wall clock, or that takes another bare name as a
// floor name, or reports an entry as the floor's that is not.
#[test]
fn a_table_admits_the_floor_names_and_no_other_bare_name()
{
    let mut table = held();
    assert_eq!(table.floor().count(), 0);
    assert_eq!(table.add(&[(b"timed", 5)]), Ok(()));
    assert_eq!(table.get(b"timed"), Some(5));
    assert_eq!(table.floor().collect::<Vec<_>>(), [(&b"timed"[..], 5)]);
    assert_eq!(table.add(&[(b"timed", 6)]), Err(Refused::Invalid));
    assert_eq!(table.add(&[(b"timer", 6)]), Err(Refused::Invalid));
    assert_eq!(table.len(), 3);
}

// Defect caught: a launch that grants as many asked capabilities as with no
// floor entry, so the install's floor copy overflows the child's granted
// table and procmgr refuses it; or a floor entry granted as an ask.
#[test]
fn a_floor_entry_takes_a_place_of_what_a_launch_grants()
{
    let all = names(NAMED_MAX - 1);
    let mut table = Table::new();
    table.add(&[(b"timed", 5)]).unwrap();
    table.add(&window(&all)).unwrap();
    let mut asks: Vec<Ask<'_>> = all.iter().map(|name| Ask::Capability(name)).collect();
    asks.push(Ask::Capability(b"timed"));
    let rules = Rules::granting(asks.iter().copied());
    let decided = granted(&table, &asks, &rules);
    let given = decided
        .iter()
        .filter(|(_, outcome)| matches!(outcome, Outcome::Given(_)))
        .count();
    assert_eq!(given, GRANTED_PER_LAUNCH - 1);
    assert_eq!(given + table.floor().count(), GRANTED_PER_LAUNCH);
    assert!(
        decided.iter().all(|&(name, _)| name != b"timed"),
        "{decided:?}"
    );
}
