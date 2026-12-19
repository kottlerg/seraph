// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/tail/tester/src/main.rs

//! Per-program tester for `/commands/tail` (docs/testing.md § Per-program
//! tester protocol): the last ten lines by default, `-n` in both its
//! spellings, the headers of a run over several files, a missing operand
//! reported while the files after it are still written, and a malformed
//! count refused.

use cli_tester::Tester;

fn main()
{
    let t = Tester::new("tail");
    let lines: String = (1..=12)
        .map(|n| format!("l{n}\n"))
        .collect::<Vec<_>>()
        .concat();
    t.write("twelve.txt", lines.as_bytes());
    t.write("short.txt", b"only\n");

    // Defect guarded: a default other than ten lines, or lines from the
    // wrong end of the file.
    let run = t.run(&["twelve.txt"]);
    t.check(run.code == Some(0), "a file exits non-zero", &run);
    t.check(
        run.out == "l3\nl4\nl5\nl6\nl7\nl8\nl9\nl10\nl11\nl12\n",
        "not the last ten lines by default",
        &run,
    );

    // Defect guarded: a count read in only one of its spellings.
    let run = t.run(&["-n", "2", "twelve.txt"]);
    t.check(run.out == "l11\nl12\n", "-n 2 not the last two lines", &run);
    let run = t.run(&["-n2", "twelve.txt"]);
    t.check(run.out == "l11\nl12\n", "-n2 not the last two lines", &run);

    // Defect guarded: several files written with no header to tell them
    // apart, or a missing one that ends the run or exits 0.
    let run = t.run(&["-n", "1", "short.txt", "absent.txt", "twelve.txt"]);
    t.check(
        run.code == Some(1),
        "a missing operand does not exit 1",
        &run,
    );
    t.check(
        run.out == "==> short.txt <==\nonly\n\n==> twelve.txt <==\nl12\n",
        "the files are not written under their headers",
        &run,
    );
    t.check(
        run.err.lines().any(|l| l.starts_with("tail: absent.txt: ")),
        "no error line names the missing operand",
        &run,
    );

    // Defect guarded: a malformed count read as a default.
    let run = t.run(&["-n", "x", "twelve.txt"]);
    t.check(
        run.code == Some(2),
        "a malformed count is not a usage error",
        &run,
    );

    t.pass();
}
