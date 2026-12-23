// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/touch/tester/src/main.rs

//! Per-program tester for `/commands/touch` (docs/testing.md § Per-program
//! tester protocol): a new file created empty, an existing file left
//! unchanged, an uncreatable operand reported, and no operand refused.

use cli_tester::Tester;

fn main()
{
    let t = Tester::new("touch");
    t.write("keep.txt", b"data");

    // Defect guarded: a file not created, or created non-empty.
    let run = t.run(&["new.txt"]);
    t.check(run.code == Some(0), "a new file exits non-zero", &run);
    t.check_state(
        std::fs::metadata(t.path("new.txt")).is_ok_and(|m| m.is_file() && m.len() == 0),
        "new.txt is not an empty file",
    );

    // Defect guarded: an existing file truncated.
    let run = t.run(&["keep.txt"]);
    t.check(run.code == Some(0), "an existing file exits non-zero", &run);
    t.check_state(
        std::fs::read(t.path("keep.txt")).is_ok_and(|b| b == b"data"),
        "keep.txt does not keep its contents",
    );

    // Defect guarded: a file under a missing directory reported as made.
    let run = t.run(&["absent/x.txt"]);
    t.check(
        run.code == Some(1),
        "an uncreatable operand does not exit 1",
        &run,
    );
    t.check(
        run.err
            .lines()
            .any(|l| l.starts_with("touch: absent/x.txt: ")),
        "no error line names the operand",
        &run,
    );

    // Defect guarded: an empty operand taken for the working directory, an
    // existing directory left without error.
    let run = t.run(&[""]);
    t.check(
        run.code == Some(1),
        "an empty operand does not exit 1",
        &run,
    );

    // Defect guarded: no operand accepted.
    let run = t.run(&[]);
    t.check(run.code == Some(2), "no operand is not a usage error", &run);

    t.pass();
}
