// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/nproc/tester/src/main.rs

//! Per-program tester for `/programs/nproc` (docs/testing.md § Per-program
//! tester protocol): the count written is the booted CPU count the kernel
//! reports, and an argument is refused.

use cli_tester::Tester;
use syscall_abi::SystemInfoType;

fn main()
{
    let t = Tester::new("nproc");
    let booted = syscall::system_info(SystemInfoType::CpuCount as u64);
    t.check_state(booted.is_ok(), "the CPU count cannot be read");
    let count = booted.unwrap_or(0);

    // Defect guarded: a count other than the booted CPUs, or no newline.
    let run = t.run(&[]);
    t.check(run.code == Some(0), "nproc exits non-zero", &run);
    t.check(
        run.out == format!("{count}\n"),
        "not the booted CPU count",
        &run,
    );

    // Defect guarded: an argument ignored.
    let run = t.run(&["x"]);
    t.check(
        run.code == Some(2),
        "an argument is not a usage error",
        &run,
    );

    t.pass();
}
