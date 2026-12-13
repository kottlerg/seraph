// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/date/tester/src/main.rs

//! Per-program tester for `/programs/date` (docs/testing.md § Per-program
//! tester protocol): one 28-character line in the POSIX default format, and
//! an argument refused.

use cli_tester::Tester;

const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn main()
{
    let t = Tester::new("date");

    // Defect guarded: an unreachable clock written as 1970, or a line of
    // another shape.
    let run = t.run(&[]);
    t.check(run.code == Some(0), "date exits non-zero", &run);
    t.check(run.out.lines().count() == 1, "not one line", &run);
    let line = run.out.trim_end_matches('\n');
    t.check(line.len() == 28, "the line is not 28 characters", &run);
    let fields: Vec<&str> = line.split_whitespace().collect();
    t.check(
        fields.first().is_some_and(|f| WEEKDAYS.contains(f)),
        "the first field is not a weekday name",
        &run,
    );
    t.check(
        fields.get(1).is_some_and(|f| MONTHS.contains(f)),
        "the second field is not a month name",
        &run,
    );
    let clock = fields.get(3).copied().unwrap_or("");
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
    t.check(shaped, "the fourth field is not HH:MM:SS", &run);
    t.check(
        fields.get(4) == Some(&"UTC"),
        "the fifth field is not UTC",
        &run,
    );
    t.check(
        fields
            .get(5)
            .and_then(|y| y.parse::<u32>().ok())
            .is_some_and(|y| y >= 2026),
        "the sixth field is not a year from 2026",
        &run,
    );

    // Defect guarded: an argument, such as a +FORMAT, ignored.
    let run = t.run(&["+%Y"]);
    t.check(
        run.code == Some(2),
        "an argument is not a usage error",
        &run,
    );

    t.pass();
}
