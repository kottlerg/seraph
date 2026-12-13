// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/cat/tester/src/main.rs

//! Per-program tester for `/programs/cat` (docs/testing.md § Per-program
//! tester protocol): files written in the order named, a relative operand
//! read from the working directory, a missing operand reported while the
//! files after it are still written, and a command line with no operand
//! refused.

use cli_tester::Tester;

fn main()
{
    let t = Tester::new("cat");
    t.write("one.txt", b"first\n");
    t.write("two.txt", b"second\nthird\n");

    // Defect guarded: files written out of order, or a relative operand not
    // read from the working directory the spawner named.
    let run = t.run(&["one.txt", &t.path("two.txt")]);
    t.check(run.code == Some(0), "two files exit non-zero", &run);
    t.check(
        run.out == "first\nsecond\nthird\n",
        "two files not written in order",
        &run,
    );

    // Defect guarded: a failed operand that ends the command, or one that
    // is not reported, or a run with a failed operand that exits 0.
    let run = t.run(&["absent.txt", "one.txt"]);
    t.check(
        run.code == Some(1),
        "a missing operand does not exit 1",
        &run,
    );
    t.check(
        run.out == "first\n",
        "the file after a missing one is not written",
        &run,
    );
    t.check(
        run.err.lines().any(|l| l.starts_with("cat: absent.txt: ")),
        "no error line names the missing operand",
        &run,
    );

    // Defect guarded: `cat` with no operand waiting on an input no one can
    // end, which would hold the shell.
    let run = t.run(&[]);
    t.check(run.code == Some(2), "no operand is not a usage error", &run);
    t.check(run.err.starts_with("cat: usage: "), "no usage line", &run);

    t.pass();
}
