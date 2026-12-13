// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/cp/tester/src/main.rs

//! Per-program tester for `/programs/cp` (docs/testing.md § Per-program
//! tester protocol): a file copied and its source left alone, an existing
//! target overwritten, several sources into a directory, a directory source
//! refused, a missing operand count a usage error, a file onto itself
//! refused without truncating it, and a missing source reported with no
//! target made.

use cli_tester::Tester;

/// The bytes of `name` in the fixture directory, None when it cannot be read.
fn content(t: &Tester, name: &str) -> Option<Vec<u8>>
{
    std::fs::read(t.path(name)).ok()
}

fn main()
{
    let t = Tester::new("cp");
    t.write("a.txt", b"alpha");

    // Defect guarded: a target not written with the source's bytes, or a
    // source altered by being copied.
    let run = t.run(&["a.txt", "b.txt"]);
    t.check(run.code == Some(0), "a copy exits non-zero", &run);
    t.check(
        content(&t, "b.txt").as_deref() == Some(b"alpha".as_slice()),
        "the target does not hold the source's bytes",
        &run,
    );
    t.check(
        content(&t, "a.txt").as_deref() == Some(b"alpha".as_slice()),
        "the source was changed",
        &run,
    );

    // Defect guarded: an existing target not truncated, leaving the tail of
    // its old bytes.
    t.write("c.txt", b"a much longer old content");
    let run = t.run(&["a.txt", "c.txt"]);
    t.check(run.code == Some(0), "an overwrite exits non-zero", &run);
    t.check(
        content(&t, "c.txt").as_deref() == Some(b"alpha".as_slice()),
        "an existing target is not replaced by the source's bytes",
        &run,
    );

    // Defect guarded: a last operand that is a directory taken for a file
    // name, or a source dropped from the run.
    t.check_state(
        std::fs::create_dir(t.path("sub")).is_ok(),
        "the fixture directory sub cannot be made",
    );
    let run = t.run(&["a.txt", "b.txt", "sub"]);
    t.check(
        run.code == Some(0),
        "a copy into a directory exits non-zero",
        &run,
    );
    t.check(
        content(&t, "sub/a.txt").as_deref() == Some(b"alpha".as_slice())
            && content(&t, "sub/b.txt").as_deref() == Some(b"alpha".as_slice()),
        "not every source is in the directory",
        &run,
    );

    // Defect guarded: a directory source copied as a file or ignored with
    // exit 0.
    let run = t.run(&["sub", "x"]);
    t.check(
        run.code == Some(1),
        "a directory source does not exit 1",
        &run,
    );

    // Defect guarded: a lone operand accepted.
    let run = t.run(&["a.txt"]);
    t.check(
        run.code == Some(2),
        "one operand is not a usage error",
        &run,
    );

    // Defect guarded: a file copied onto itself truncated before it is read.
    let run = t.run(&["a.txt", "a.txt"]);
    t.check(
        run.code == Some(1),
        "a file onto itself does not exit 1",
        &run,
    );
    t.check(
        content(&t, "a.txt").as_deref() == Some(b"alpha".as_slice()),
        "a file copied onto itself lost its bytes",
        &run,
    );

    // Defect guarded: a target created for a source that cannot be opened,
    // or a missing source that exits 0.
    let run = t.run(&["absent", "z"]);
    t.check(
        run.code == Some(1),
        "a missing source does not exit 1",
        &run,
    );
    t.check(
        std::fs::metadata(t.path("z")).is_err(),
        "a target was created for a missing source",
        &run,
    );

    t.pass();
}
