// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/pwd/tester/src/main.rs

//! Per-program tester for `/commands/pwd` (docs/testing.md § Per-program
//! tester protocol): the fixture directory's path, a subdirectory's path, the
//! root, and an argument refused.

use cli_tester::Tester;

fn main()
{
    let t = Tester::new("pwd");

    // Defect guarded: a path other than the working directory's written, or
    // no newline after it.
    let run = t.run(&[]);
    t.check(run.code == Some(0), "pwd exits non-zero", &run);
    t.check(
        run.out == format!("{}\n", t.dir()),
        "not the fixture directory's path",
        &run,
    );

    // Defect guarded: the spawner's directory written instead of the
    // directory the tool was started in.
    let made = std::fs::create_dir(t.path("sub"));
    t.check_state(made.is_ok(), "the subdirectory cannot be made");
    let sub = t.path("sub");
    let run = t.run_in(&sub, &[]);
    t.check(
        run.out == format!("{sub}\n"),
        "not the subdirectory's path",
        &run,
    );

    // Defect guarded: the root written as an empty path.
    let run = t.run_in("/", &[]);
    t.check(run.out == "/\n", "the root is not written as /", &run);

    // Defect guarded: an argument ignored.
    let run = t.run(&["x"]);
    t.check(
        run.code == Some(2),
        "an argument is not a usage error",
        &run,
    );

    t.pass();
}
