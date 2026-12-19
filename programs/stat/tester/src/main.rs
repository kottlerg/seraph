// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/stat/tester/src/main.rs

//! Per-program tester for `/commands/stat` (docs/testing.md § Per-program
//! tester protocol): a regular file's line with its size, a directory's
//! line, a missing operand reported while the operands after it are still
//! written, and no operand refused.

use cli_tester::Tester;

fn main()
{
    let t = Tester::new("stat");
    t.write("f.txt", b"12345");
    t.check_state(
        std::fs::create_dir(t.path("sub")).is_ok(),
        "the fixture directory sub was not made",
    );

    // Defect guarded: a wrong kind name or a size that is not the length.
    let run = t.run(&["f.txt"]);
    t.check(run.code == Some(0), "a file exits non-zero", &run);
    t.check(
        run.out_is(&["f.txt: regular file, 5 bytes"]),
        "a file's line is not kind and size",
        &run,
    );

    // Defect guarded: a directory reported as a file.
    let run = t.run(&["sub"]);
    t.check(
        run.out.starts_with("sub: directory, "),
        "a directory's line does not start with its kind",
        &run,
    );

    // Defect guarded: a missing operand that ends the run or exits 0.
    let run = t.run(&["absent", "f.txt"]);
    t.check(
        run.code == Some(1),
        "a missing operand does not exit 1",
        &run,
    );
    t.check(
        run.out_is(&["f.txt: regular file, 5 bytes"]),
        "the line after a missing operand is not written",
        &run,
    );

    // Defect guarded: no operand accepted.
    let run = t.run(&[]);
    t.check(run.code == Some(2), "no operand is not a usage error", &run);

    t.pass();
}
