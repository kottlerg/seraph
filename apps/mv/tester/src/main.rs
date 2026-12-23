// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/mv/tester/src/main.rs

//! Per-program tester for `/commands/mv` (docs/testing.md § Per-program
//! tester protocol): a file renamed, several sources moved into a directory,
//! a directory renamed with its files, a directory moved to another
//! directory refused, a target that exists in another directory kept, a file
//! moved onto itself under another spelling of its directory kept, a missing
//! source reported, and a lone operand a usage error.

use cli_tester::Tester;

/// The bytes of `name` in the fixture directory, None when it cannot be read.
fn content(t: &Tester, name: &str) -> Option<Vec<u8>>
{
    std::fs::read(t.path(name)).ok()
}

/// A directory of the owner's files, on a filesystem that matches a name in
/// either case, and the same directory in the other case.
const DIR: &str = "/files/mv-t";
const DIR_OTHER_CASE: &str = "/files/MV-T";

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

    check_other_directory(&t);

    check_spelling(&t);

    // Defect guarded: an empty target taken for the working directory or the
    // root.
    let run = t.run(&["d.txt", ""]);
    t.check(run.code == Some(1), "an empty target does not exit 1", &run);
    t.check(
        content(&t, "d.txt").as_deref() == Some(b"delta".as_slice()),
        "a move to an empty target moved the file",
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

/// Check the moves to another directory that are refused: a directory, and a
/// file onto one that exists there.
fn check_other_directory(t: &Tester)
{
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
        content(t, "sub2/b.txt").as_deref() == Some(b"alpha".as_slice())
            && std::fs::metadata(t.path("other/sub2")).is_err(),
        "a refused directory move changed the tree",
        &run,
    );

    // Defect guarded: a file that exists in another directory replaced by a
    // move, which a move within a directory refuses.
    t.write("d.txt", b"delta");
    t.write("other/d.txt", b"kept");
    let run = t.run(&["d.txt", "other"]);
    t.check(
        run.code == Some(1),
        "a move onto an existing file does not exit 1",
        &run,
    );
    t.check(
        content(t, "d.txt").as_deref() == Some(b"delta".as_slice())
            && content(t, "other/d.txt").as_deref() == Some(b"kept".as_slice()),
        "a refused move changed a file",
        &run,
    );
}

/// Check a file moved onto itself under another spelling of its directory.
fn check_spelling(t: &Tester)
{
    // Defect guarded: a file moved into its own directory under another
    // spelling, which the paths do not tell, truncated and removed.
    let file = format!("{DIR}/a.txt");
    t.check_state(
        std::fs::create_dir(DIR).is_ok() && std::fs::write(&file, b"alpha").is_ok(),
        "the directory of /files and its file cannot be made",
    );
    t.check_state(
        std::fs::metadata(DIR_OTHER_CASE).is_ok(),
        "/files does not match a name in either case",
    );
    let run = t.run(&[&file, DIR_OTHER_CASE]);
    t.check(
        run.code == Some(1),
        "a file moved onto itself does not exit 1",
        &run,
    );
    t.check(
        std::fs::read(&file).is_ok_and(|b| b == b"alpha"),
        "a file moved onto its other spelling lost its bytes",
        &run,
    );
    t.check_state(
        std::fs::remove_dir_all(DIR).is_ok(),
        "the directory of /files cannot be removed",
    );
}
