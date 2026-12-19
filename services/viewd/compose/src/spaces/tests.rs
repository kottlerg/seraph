// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/compose/src/spaces/tests.rs

//! The session's spaces: the table's adds, all or none, each name once and an
//! entry name, at most `SPACES_MAX`.

use alloc::format;

use super::*;

/// The window of `names`, the root of each its index plus 100.
fn window(names: &[Vec<u8>]) -> Vec<(&[u8], u64)>
{
    names
        .iter()
        .zip(100u64..)
        .map(|(name, root)| (name.as_slice(), root))
        .collect()
}

/// `count` entry names, `space<i>`.
fn names(count: usize) -> Vec<Vec<u8>>
{
    (0..count)
        .map(|i| format!("space{i}").into_bytes())
        .collect()
}

// Defect caught: a table that loses a space, pairs a name with another root
// or index, or takes a name twice, or one that is not an entry name.
#[test]
fn a_table_holds_each_space_once_by_an_entry_name()
{
    let mut table = Table::new();
    assert!(table.is_empty());
    table.add(&[(b"photos", 7), (b"shared", 8)]).unwrap();
    assert_eq!(table.len(), 2);
    assert_eq!(table.index(b"photos"), Some(0));
    assert_eq!(table.index(b"shared"), Some(1));
    assert_eq!(table.get(1), Some((&b"shared"[..], 8)));
    assert_eq!(table.index(b"music"), None);
    assert_eq!(table.get(2), None);
    for bad in [&b""[..], b".", b"..", b"a/b", b"with\0nul"]
    {
        assert_eq!(table.add(&[(bad, 9)]), Err(Refused::Invalid), "{bad:?}");
    }
    assert_eq!(table.add(&[(b"photos", 9)]), Err(Refused::Invalid));
    assert_eq!(
        table.add(&[(b"music", 9), (b"music", 10)]),
        Err(Refused::Invalid)
    );
    table.add(&[(b"music", 9)]).unwrap();
    assert_eq!(table.get(2), Some((&b"music"[..], 9)));
}

// Defect caught: a refused window that leaves part of itself in the table,
// or a table that holds more than SPACES_MAX.
#[test]
fn a_refused_window_adds_nothing_and_the_table_holds_at_most_the_bound()
{
    let all = names(SPACES_MAX + 1);
    let mut table = Table::new();
    let (first, rest) = all.split_at(SPACES_MAX - 1);
    table.add(&window(first)).unwrap();
    assert_eq!(table.add(&window(rest)), Err(Refused::Limit));
    assert_eq!(table.len(), SPACES_MAX - 1);
    let mixed = [(rest[0].as_slice(), 1), (b"", 2)];
    assert_eq!(table.add(&mixed), Err(Refused::Invalid));
    assert_eq!(table.index(&rest[0]), None);
    table.add(&window(&rest[..1])).unwrap();
    assert_eq!(table.len(), SPACES_MAX);
    assert_eq!(table.add(&[(b"more", 3)]), Err(Refused::Limit));
}
