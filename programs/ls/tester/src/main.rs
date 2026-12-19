// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/ls/tester/src/main.rs

//! Per-program tester for `/commands/ls` (docs/testing.md § Per-program
//! tester protocol): the working directory listed sorted, a directory, a
//! file, a file and a directory under their headers, a missing operand
//! reported while the operands after it are still listed, an unknown flag
//! refused, `..` resolved through the working directory's path, and `/`
//! listing the view its launch gives it, `files` and `commands` among it.

use cli_tester::Tester;

fn main()
{
    let t = Tester::new("ls");
    t.write("b.txt", b"b");
    t.write("a.txt", b"a");
    t.check_state(
        std::fs::create_dir(t.path("sub")).is_ok(),
        "the fixture directory sub was not made",
    );
    t.write("sub/c.txt", b"c");

    // Defect guarded: no operand not meaning the working directory, or
    // names written in directory order.
    let run = t.run(&[]);
    t.check(run.code == Some(0), "no operand exits non-zero", &run);
    t.check(
        run.out_is(&["a.txt", "b.txt", "sub"]),
        "the working directory is not listed sorted",
        &run,
    );

    // Defect guarded: a directory listed under a header, or a file listed
    // as a directory.
    let run = t.run(&["sub"]);
    t.check(run.out_is(&["c.txt"]), "a directory is not its names", &run);
    let run = t.run(&["a.txt"]);
    t.check(run.out_is(&["a.txt"]), "a file is not its operand", &run);

    // Defect guarded: operands run together with no header or blank line.
    let run = t.run(&["a.txt", "sub"]);
    t.check(
        run.out == "a.txt\n\nsub:\nc.txt\n",
        "a file and a directory are not under their headers",
        &run,
    );

    // Defect guarded: a missing operand that ends the run or exits 0.
    let run = t.run(&["absent", "sub"]);
    t.check(
        run.code == Some(1),
        "a missing operand does not exit 1",
        &run,
    );
    t.check(
        run.out == "sub:\nc.txt\n",
        "the listing after a missing operand is not written",
        &run,
    );
    t.check(
        run.err.lines().any(|l| l.starts_with("ls: absent: ")),
        "no error line names the missing operand",
        &run,
    );

    // Defect guarded: an unknown flag accepted.
    let run = t.run(&["-q"]);
    t.check(
        run.code == Some(2),
        "an unknown flag is not a usage error",
        &run,
    );

    // Defect guarded: `..` handed to the runtime's walk unresolved.
    let run = t.run_in(&t.path("sub"), &[".."]);
    t.check(
        run.out_is(&["a.txt", "b.txt", "sub"]),
        "`..` does not resolve through the working directory",
        &run,
    );

    // Defect guarded: a launch view without the names its entry's
    // namespace:read grant gives, or one `ls /` cannot read.
    let run = t.run(&["/"]);
    t.check(
        run.code == Some(0)
            && ["files", "commands"]
                .iter()
                .all(|n| run.out.lines().any(|l| l == *n)),
        "`ls /` does not list files and commands",
        &run,
    );

    t.pass();
}
