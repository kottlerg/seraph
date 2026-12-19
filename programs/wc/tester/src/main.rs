// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/wc/tester/src/main.rs

//! Per-program tester for `/commands/wc` (docs/testing.md § Per-program
//! tester protocol): the three counts of a file, a flag narrowing them, the
//! total over several files, a missing operand reported while the files
//! after it are still counted, and a missing operand list refused.

use cli_tester::Tester;

fn main()
{
    let t = Tester::new("wc");
    t.write("f.txt", b"one two\nthree\n");
    t.write("g.txt", b"x\n");

    // Defect guarded: a miscount, or a column layout other than the documented one.
    let run = t.run(&["f.txt"]);
    t.check(run.code == Some(0), "a file exits non-zero", &run);
    t.check(
        run.out == "      2       3      14 f.txt\n",
        "the counts of one file are not the documented line",
        &run,
    );

    // Defect guarded: a flag that does not narrow the counts.
    let run = t.run(&["-l", "f.txt"]);
    t.check(
        run.out == "      2 f.txt\n",
        "-l does not show only the lines",
        &run,
    );

    // Defect guarded: a missing total, or one that is not the sum of the files.
    let run = t.run(&["-wc", "f.txt", "g.txt"]);
    t.check(
        run.out == "      3      14 f.txt\n      1       2 g.txt\n      4      16 total\n",
        "the files are not followed by their total",
        &run,
    );

    // Defect guarded: a missing operand that ends the run or exits 0. The
    // total follows the command line's operand count, as POSIX wc's does.
    let run = t.run(&["absent", "g.txt"]);
    t.check(
        run.code == Some(1),
        "a missing operand does not exit 1",
        &run,
    );
    t.check(
        run.out == "      1       1       2 g.txt\n      1       1       2 total\n",
        "the file after a missing operand is not counted",
        &run,
    );

    // Defect guarded: no operand read as a request for standard input.
    let run = t.run(&[]);
    t.check(run.code == Some(2), "no operand is not a usage error", &run);

    t.pass();
}
