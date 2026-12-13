// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/grep/tester/src/main.rs

//! Per-program tester for `/programs/grep` (docs/testing.md § Per-program
//! tester protocol): a plain match, `-i` with `-n` over several files, `-v`,
//! `-c`, no match exiting 1, a missing operand exiting 2 while the files after
//! it are still searched, and a missing file operand refused.

use cli_tester::Tester;

fn main()
{
    let t = Tester::new("grep");
    t.write("f.txt", b"apple\nBanana\ncherry\n");
    t.write("g.txt", b"banana split\n");

    // Defect guarded: a match missed or a wrong exit status for a selected line.
    let run = t.run(&["an", "f.txt"]);
    t.check(run.code == Some(0), "a match does not exit 0", &run);
    t.check(
        run.out == "Banana\n",
        "the matching line is not written",
        &run,
    );

    // Defect guarded: case folded without -i or not with it, a missing line
    // number, or a missing file prefix over several files.
    let run = t.run(&["-i", "-n", "BAN", "f.txt", "g.txt"]);
    t.check(
        run.out == "f.txt:2:Banana\ng.txt:1:banana split\n",
        "-i -n over two files is not prefixed by file and line",
        &run,
    );

    // Defect guarded: -v selecting the matching lines.
    let run = t.run(&["-v", "an", "f.txt"]);
    t.check(
        run.out == "apple\ncherry\n",
        "-v does not select the other lines",
        &run,
    );

    // Defect guarded: -c writing the lines, or a miscount.
    let run = t.run(&["-c", "a", "f.txt"]);
    t.check(run.out == "2\n", "-c is not the count alone", &run);

    // Defect guarded: no match exiting 0, or writing something.
    let run = t.run(&["zzz", "f.txt"]);
    t.check(run.code == Some(1), "no match does not exit 1", &run);
    t.check(run.out.is_empty(), "no match writes output", &run);

    // Defect guarded: a missing operand that ends the run, or an exit other than 2.
    let run = t.run(&["an", "absent", "f.txt"]);
    t.check(
        run.code == Some(2),
        "a missing operand does not exit 2",
        &run,
    );
    t.check(
        run.out == "f.txt:Banana\n",
        "the file after a missing operand is not searched",
        &run,
    );

    // Defect guarded: a pattern with no file read as a request for standard input.
    let run = t.run(&["an"]);
    t.check(
        run.code == Some(2),
        "no file operand is not a usage error",
        &run,
    );

    t.pass();
}
