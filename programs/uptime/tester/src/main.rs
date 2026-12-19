// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/uptime/tester/src/main.rs

//! Per-program tester for `/commands/uptime` (docs/testing.md § Per-program
//! tester protocol): one `up ` line ending in HH:MM:SS, and an argument
//! refused.

use cli_tester::Tester;

fn main()
{
    let t = Tester::new("uptime");

    // Defect guarded: a failed clock read, or a line of another shape.
    let run = t.run(&[]);
    t.check(run.code == Some(0), "uptime exits non-zero", &run);
    t.check(run.out.lines().count() == 1, "not one line", &run);
    t.check(
        run.out.starts_with("up "),
        "the line does not start with \"up \"",
        &run,
    );
    let line = run.out.trim_end();
    let clock = line.get(line.len().saturating_sub(8)..).unwrap_or("");
    let shaped = clock.len() == 8
        && clock.bytes().enumerate().all(|(at, b)| {
            if at == 2 || at == 5
            {
                b == b':'
            }
            else
            {
                b.is_ascii_digit()
            }
        });
    t.check(shaped, "the line does not end in HH:MM:SS", &run);

    // Defect guarded: an argument ignored.
    let run = t.run(&["x"]);
    t.check(
        run.code == Some(2),
        "an argument is not a usage error",
        &run,
    );

    t.pass();
}
