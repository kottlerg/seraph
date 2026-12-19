// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/free/tester/src/main.rs

//! Per-program tester for `/commands/free` (docs/testing.md § Per-program
//! tester protocol): the header line, a `Mem:` line of four KiB counts with
//! a non-zero total that holds the free count, and an argument refused.

use cli_tester::Tester;

fn main()
{
    let t = Tester::new("free");

    // Defect guarded: the query's reply not read (a refused or failed call),
    // or words read at the wrong offsets, giving a zero total or a free
    // count larger than the RAM.
    let run = t.run(&[]);
    t.check(run.code == Some(0), "free exits non-zero", &run);
    let lines: Vec<&str> = run.out.lines().collect();
    t.check(lines.len() == 2, "not two lines", &run);
    t.check(lines.first() == Some(&free::HEADER), "no header line", &run);
    let counts: Vec<u64> = match lines.get(1).and_then(|l| l.strip_prefix("Mem:"))
    {
        Some(l) => l
            .split_whitespace()
            .filter_map(|w| w.parse().ok())
            .collect(),
        None => Vec::new(),
    };
    t.check(counts.len() == 4, "no Mem: line of four counts", &run);
    let total = counts.first().copied().unwrap_or(0);
    let free = counts.get(2).copied().unwrap_or(u64::MAX);
    t.check(total > 0, "a zero total", &run);
    t.check(free <= total, "more free than the total", &run);

    // Defect guarded: an argument accepted and ignored.
    let run = t.run(&["-h"]);
    t.check(
        run.code == Some(2),
        "an argument is not a usage error",
        &run,
    );

    t.pass();
}
