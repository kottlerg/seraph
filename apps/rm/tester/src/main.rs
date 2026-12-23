// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/rm/tester/src/main.rs

//! Per-program tester for `/commands/rm` (docs/testing.md § Per-program
//! tester protocol): a file removed, a directory refused without `-r` and
//! removed with it, a missing operand reported and quietly passed under
//! `-f`, no operand a usage error unless `-f`, and `.` and `..` refused.

use cli_tester::Tester;

fn main()
{
    let t = Tester::new("rm");

    // Defect guarded: a file left in place.
    t.write("f.txt", b"x");
    let run = t.run(&["f.txt"]);
    t.check(run.code == Some(0), "removing a file exits non-zero", &run);
    t.check(
        std::fs::metadata(t.path("f.txt")).is_err(),
        "the file is still there",
        &run,
    );

    // Defect guarded: a directory removed without -r, or left by -r.
    t.check_state(
        std::fs::create_dir_all(t.path("sub/deep")).is_ok(),
        "the fixture directory sub/deep cannot be made",
    );
    t.write("sub/x.txt", b"x");
    t.write("sub/deep/y.txt", b"y");
    let run = t.run(&["sub"]);
    t.check(
        run.code == Some(1),
        "a directory without -r does not exit 1",
        &run,
    );
    t.check(
        std::fs::metadata(t.path("sub")).is_ok(),
        "a directory was removed without -r",
        &run,
    );
    let run = t.run(&["-r", "sub"]);
    t.check(
        run.code == Some(0),
        "-r on a directory exits non-zero",
        &run,
    );
    t.check(
        std::fs::metadata(t.path("sub")).is_err(),
        "-r left the directory",
        &run,
    );

    // Defect guarded: a missing operand that exits 0, or that -f reports or
    // fails on.
    let run = t.run(&["absent"]);
    t.check(
        run.code == Some(1),
        "a missing operand does not exit 1",
        &run,
    );
    let run = t.run(&["-f", "absent"]);
    t.check(
        run.code == Some(0),
        "-f on a missing operand exits non-zero",
        &run,
    );
    t.check(
        run.err.is_empty(),
        "-f on a missing operand writes an error",
        &run,
    );

    // Defect guarded: no operand accepted without -f, or refused with it.
    let run = t.run(&["-f"]);
    t.check(
        run.code == Some(0),
        "-f with no operand exits non-zero",
        &run,
    );
    let run = t.run(&[]);
    t.check(run.code == Some(2), "no operand is not a usage error", &run);

    // Defect guarded: the working directory or its parent removed through
    // a dot operand.
    let run = t.run(&["-rf", "."]);
    t.check(run.code == Some(1), "rm -rf . does not exit 1", &run);
    t.check(
        std::fs::metadata(t.dir()).is_ok(),
        "rm -rf . removed the working directory",
        &run,
    );
    let run = t.run(&["-rf", ".."]);
    t.check(run.code == Some(1), "rm -rf .. does not exit 1", &run);
    t.check(
        std::fs::metadata("/scratch").is_ok(),
        "rm -rf .. removed the parent directory",
        &run,
    );

    // Defect guarded: an empty operand taken for the working directory, which
    // -r then removes.
    let run = t.run(&["-r", ""]);
    t.check(run.code == Some(1), "rm -r '' does not exit 1", &run);
    let run = t.run(&["-rf", ""]);
    t.check(
        run.code == Some(0) && run.err.is_empty(),
        "rm -rf '' is not passed as an operand that does not exist",
        &run,
    );
    t.check(
        std::fs::metadata(t.dir()).is_ok(),
        "rm -r '' removed the working directory",
        &run,
    );

    t.pass();
}
