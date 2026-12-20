// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/fuzz_targets.rs

//! The fuzz targets of `xtask/fuzz/targets`, by name: the list
//! `cargo xtask fuzz` runs and `cargo xtask cells` selects from. A part of
//! the fuzz driver, so a change to it owes every target
//! (`commands::cells`, `FUZZ_EVERY`).

use std::path::Path;

use crate::error::{Context, Result};

/// The directory of the fuzz targets' sources, one binary each.
pub(crate) const TARGETS_DIR: &str = "xtask/fuzz/targets/src/bin";

/// The prefix of the planted targets, which only `--self-test` runs.
const PLANTED_PREFIX: &str = "planted-";

/// Whether `name` is a planted target of the self-test.
pub(crate) fn is_planted(name: &str) -> bool
{
    name.starts_with(PLANTED_PREFIX)
}

/// The fuzz targets: the stems of the sources in [`TARGETS_DIR`], sorted.
pub(crate) fn target_names(root: &Path) -> Result<Vec<String>>
{
    let dir = root.join(TARGETS_DIR);
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .with_context(|| format!("reading {}", dir.display()))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
        .filter_map(|path| path.file_stem().and_then(|s| s.to_str()).map(str::to_owned))
        .collect();
    names.sort();
    Ok(names)
}
