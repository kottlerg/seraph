// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/mkdir/tester/src/main.rs

//! Per-program tester for `/commands/mkdir` (docs/testing.md § Per-program
//! tester protocol): a directory made, an existing one refused, `-p` making
//! parents and accepting an existing directory, a missing parent refused
//! without `-p`, and an unknown flag refused.

use cli_tester::Tester;

fn main()
{
    let t = Tester::new("mkdir");
    let is_dir = |name: &str| std::fs::metadata(t.path(name)).is_ok_and(|m| m.is_dir());

    // Defect guarded: a directory not made.
    let run = t.run(&["a"]);
    t.check(run.code == Some(0), "a new directory exits non-zero", &run);
    t.check_state(is_dir("a"), "a is not a directory");

    // Defect guarded: an existing directory accepted without -p.
    let run = t.run(&["a"]);
    t.check(
        run.code == Some(1),
        "an existing directory does not exit 1",
        &run,
    );

    // Defect guarded: -p not making the parents, or refusing an existing
    // directory.
    let run = t.run(&["-p", "b/c/d"]);
    t.check(run.code == Some(0), "-p b/c/d exits non-zero", &run);
    t.check_state(is_dir("b/c/d"), "b/c/d is not a directory");
    let run = t.run(&["-p", "a"]);
    t.check(
        run.code == Some(0),
        "-p on an existing directory exits non-zero",
        &run,
    );

    // Defect guarded: -p refusing a directory whose parent takes no new
    // directory: an entry of the view's root, and the root itself.
    for existing in ["/scratch", "..", "/"]
    {
        let run = t.run(&["-p", existing]);
        t.check(
            run.code == Some(0),
            &format!("-p {existing} exits non-zero"),
            &run,
        );
    }

    // Defect guarded: an empty operand taken for the working directory.
    let run = t.run(&["-p", ""]);
    t.check(run.code == Some(1), "-p '' does not exit 1", &run);

    // Defect guarded: a missing parent made without -p.
    let run = t.run(&["x/y"]);
    t.check(
        run.code == Some(1),
        "a missing parent does not exit 1",
        &run,
    );

    // Defect guarded: an unknown flag accepted.
    let run = t.run(&["-z", "q"]);
    t.check(
        run.code == Some(2),
        "an unknown flag is not a usage error",
        &run,
    );

    t.pass();
}
