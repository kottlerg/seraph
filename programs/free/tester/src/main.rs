// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/free/tester/src/main.rs

//! Per-program tester for `/programs/free` (docs/testing.md § Per-program
//! tester protocol): the level, draw-room and evicting lines, each with a
//! value of its own set, and an argument refused.

use cli_tester::Tester;

fn main()
{
    let t = Tester::new("free");

    // Defect guarded: the query refused to a session process (the full pool
    // status in its place) or its reply not read, or the lines written in
    // another order or with a value outside their set.
    let run = t.run(&[]);
    t.check(run.code == Some(0), "free exits non-zero", &run);
    let lines: Vec<&str> = run.out.lines().collect();
    t.check(lines.len() == 3, "not three lines", &run);
    let value = |i: usize, prefix: &str| {
        lines
            .get(i)
            .and_then(|l| l.strip_prefix(prefix))
            .unwrap_or("")
    };
    t.check(
        free::LEVELS.contains(&value(0, free::PRESSURE)),
        "no pressure line naming a level",
        &run,
    );
    t.check(
        ["open", "short"].contains(&value(1, free::DRAW_ROOM)),
        "no draw room line",
        &run,
    );
    t.check(
        ["yes", "no"].contains(&value(2, free::EVICTING)),
        "no evicting line",
        &run,
    );

    // Defect guarded: an argument accepted and ignored.
    let run = t.run(&["-h"]);
    t.check(
        run.code == Some(2),
        "an argument is not a usage error",
        &run,
    );

    t.pass();
}
