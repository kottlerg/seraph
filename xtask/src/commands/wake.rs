// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/wake.rs

//! `wake`: wake the sleeping guest of a `cargo xtask run --suspend`, over the
//! QMP socket that launch prints.

use std::time::Duration;

use crate::cli::WakeArgs;
use crate::error::Result;
use crate::qmp;
use crate::util::step;

/// Entry point for `cargo xtask wake`.
pub fn run(args: &WakeArgs) -> Result<()>
{
    qmp::wake(&args.socket, Duration::from_secs(args.timeout))?;
    step("The guest was asleep and has been woken");
    Ok(())
}
