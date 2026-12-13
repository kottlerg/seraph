// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/mv/tester/src/main.rs

//! Per-program tester for `/programs/mv` (docs/testing.md § Per-program
//! tester protocol): a file renamed, several sources moved into a directory,
//! a directory renamed with its files, a directory moved to another
//! directory refused, a missing source reported, and a lone operand a usage
//! error.

use cli_tester::Tester;

/// The bytes of `name` in the fixture directory, None when it cannot be read.
fn content(t: &Tester, name: &str) -> Option<Vec<u8>>
{
    std::fs::read(t.path(name)).ok()
}

fn main()
{
    let t = Tester::new("mv");
    t.write("a.txt", b"alpha");

    // Defect guarded: a source left in place, or a target without its bytes.
    let run = t.run(&["a.txt", "b.txt"]);
    t.check(run.code == Some(0), "a move exits non-zero", &run);
    t.check(
        std::fs::metadata(t.path("a.txt")).is_err(),
        "the source is still there",
        &run,
    );
    t.check(
        content(&t, "b.txt").as_deref() == Some(b"alpha".as_slice()),
        "the target does not hold the source's bytes",
        &run,
    );

    // Defect guarded: a last operand that is a directory taken for a file
    // name, or a source left out of the run.
    t.write("c.txt", b"gamma");
    t.check_state(
        std::fs::create_dir(t.path("sub")).is_ok(),
        "the fixture directory sub cannot be made",
    );
    let run = t.run(&["b.txt", "c.txt", "sub"]);
    t.check(
        run.code == Some(0),
        "a move into a directory exits non-zero",
        &run,
    );
    t.check(
        content(&t, "sub/b.txt").as_deref() == Some(b"alpha".as_slice())
            && content(&t, "sub/c.txt").as_deref() == Some(b"gamma".as_slice()),
        "not every source is in the directory",
        &run,
    );

    // Defect guarded: a directory rename that loses its files or leaves the
    // old name behind.
    let run = t.run(&["sub", "sub2"]);
    t.check(
        run.code == Some(0),
        "a directory rename exits non-zero",
        &run,
    );
    t.check(
        std::fs::metadata(t.path("sub2")).is_ok_and(|m| m.is_dir())
            && std::fs::metadata(t.path("sub")).is_err(),
        "the renamed directory is not alone under its new name",
        &run,
    );
    t.check(
        content(&t, "sub2/b.txt").as_deref() == Some(b"alpha".as_slice()),
        "the renamed directory lost its files",
        &run,
    );

    // Defect guarded: a directory moved to another directory, which the
    // filesystem cannot rename, half-moved or removed.
    t.check_state(
        std::fs::create_dir(t.path("other")).is_ok(),
        "create the fixture directory other",
    );
    let run = t.run(&["sub2", "other"]);
    t.check(
        run.code == Some(1),
        "a directory moved to another directory does not exit 1",
        &run,
    );
    t.check(
        content(&t, "sub2/b.txt").as_deref() == Some(b"alpha".as_slice())
            && std::fs::metadata(t.path("other/sub2")).is_err(),
        "a refused directory move changed the tree",
        &run,
    );

    // Defect guarded: a missing source that exits 0.
    let run = t.run(&["absent", "z"]);
    t.check(
        run.code == Some(1),
        "a missing source does not exit 1",
        &run,
    );

    // Defect guarded: a lone operand accepted.
    let run = t.run(&["x"]);
    t.check(
        run.code == Some(2),
        "one operand is not a usage error",
        &run,
    );

    t.pass();
}
