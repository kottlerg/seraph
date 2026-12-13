// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/echo/tester/src/main.rs

//! Per-program tester for `/programs/echo` (docs/testing.md § Per-program
//! tester protocol): arguments joined by single spaces, `-n` dropping the
//! newline, no arguments, and other option-like arguments written as given.

use cli_tester::Tester;

fn main()
{
    let t = Tester::new("echo");

    // Defect guarded: arguments split on their inner spaces or joined by
    // something other than one space.
    let run = t.run(&["a", "b c"]);
    t.check(run.code == Some(0), "echo exits non-zero", &run);
    t.check(
        run.out == "a b c\n",
        "arguments not joined by single spaces",
        &run,
    );

    // Defect guarded: -n written, or the newline kept.
    let run = t.run(&["-n", "x"]);
    t.check(run.out == "x", "-n does not drop the newline", &run);

    // Defect guarded: no arguments writing nothing.
    let run = t.run(&[]);
    t.check(run.out == "\n", "no arguments do not write a newline", &run);

    // Defect guarded: an option other than -n read.
    let run = t.run(&["-x", "--"]);
    t.check(
        run.out == "-x --\n",
        "other options are not written as given",
        &run,
    );

    t.pass();
}
