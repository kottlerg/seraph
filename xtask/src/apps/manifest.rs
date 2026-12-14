// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/apps/manifest.rs

//! The packer's check that an app's manifest decodes and agrees with its seal
//! (docs/application-model.md § The manifest): every entry's `exec`,
//! `presents`, `hidden`, `callers` and `interpreter`, and the app's
//! `groups`, equal what the seal states. The decoder and the comparison are
//! the app-manifest crate's, which the view service reads a manifest with.

use app_manifest::{Disagreement, Manifest};
use objsig::app::Seal;

use crate::error::{Result, err};

/// Check that `manifest` decodes and agrees with `seal`, the app's parsed
/// seal root.
///
/// # Errors
///
/// When the manifest does not decode, naming its line and the rule it breaks,
/// or disagrees with the seal, naming the first difference.
pub fn agree(manifest: &[u8], seal: &Seal<'_>) -> Result<()>
{
    let decoded = Manifest::decode(manifest).map_err(|e| {
        err!(
            "the manifest does not decode: line {}, {:?}",
            e.line,
            e.kind
        )
    })?;
    app_manifest::agree(&decoded, seal).map_err(|disagreement| {
        err!(
            "the manifest disagrees with the seal: {}",
            describe(disagreement)
        )
    })
}

/// The first difference `disagreement` names, as text.
fn describe(disagreement: Disagreement<'_>) -> String
{
    let field = |key: &str, name: &[u8]| {
        format!("entry {}'s `{key}` differs", String::from_utf8_lossy(name))
    };
    match disagreement
    {
        Disagreement::Groups => "the groups differ".to_owned(),
        Disagreement::MissingEntry(name) => format!(
            "the seal names entry {}, which the manifest does not state",
            String::from_utf8_lossy(name)
        ),
        Disagreement::ExtraEntry(name) => format!(
            "the manifest states entry {}, which the seal does not name",
            String::from_utf8_lossy(name)
        ),
        Disagreement::Exec(name) => field("exec", name),
        Disagreement::Presents(name) => field("presents", name),
        Disagreement::Hidden(name) => field("hidden", name),
        Disagreement::Callers(name) => field("callers", name),
        Disagreement::Interpreter(name) => field("interpreter", name),
    }
}
