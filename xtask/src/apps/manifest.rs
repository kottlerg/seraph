// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/apps/manifest.rs

//! The packer's check that an app's manifest decodes and agrees with its seal
//! (docs/application-model.md § The manifest): every entry's `exec`,
//! `presents`, `hidden`, `callers` and `interpreter`, and the app's
//! `groups`, equal what the seal states. The decoder and the comparison are
//! the app-manifest crate's, which the view service reads a manifest with.
//!
//! It also writes a manifest ([`text`]), for the base apps (`super::base`) and
//! the test apps (`super::test_sets`), from each entry's seal fields and what it
//! requests.

use app_manifest::{Disagreement, Manifest};
use objsig::app::{Callers, Presents, Seal};

use super::EntrySpec;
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

/// What an entry asks for and declares in its app's manifest beside the
/// fields its seal states.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Requests
{
    /// The `asks` value, a list, if any.
    pub(super) asks: Option<&'static str>,
    /// The `compat` value, if any.
    pub(super) compat: Option<&'static str>,
    /// Whether it declares `storage`.
    pub(super) storage: bool,
    /// Whether it declares `settings`.
    pub(super) settings: bool,
}

impl Requests
{
    /// No ask and no declaration.
    pub(super) const NONE: Self = Self {
        asks: None,
        compat: None,
        storage: false,
        settings: false,
    };
}

/// An entry of an app with its manifest requests.
#[derive(Clone, Debug)]
pub(super) struct ManifestEntry
{
    pub(super) entry: EntrySpec,
    pub(super) requests: Requests,
}

/// The manifest of an app of `groups` and `entries`, in the manifest
/// decoder's grammar (docs/application-model.md § The manifest): the app's
/// keys, then one block per entry, ascending by name, each stating what the
/// seal states of it and what it requests.
pub(super) fn text(groups: &[String], entries: &[ManifestEntry]) -> Vec<u8>
{
    use std::fmt::Write as _;
    let mut text = String::new();
    if !groups.is_empty()
    {
        let mut sorted: Vec<&str> = groups.iter().map(String::as_str).collect();
        sorted.sort_unstable();
        let _ = writeln!(text, "groups = {}", sorted.join(" "));
    }
    let mut sorted: Vec<&ManifestEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| {
        objsig::app::ident::key_cmp(a.entry.name.as_bytes(), b.entry.name.as_bytes())
    });
    for ManifestEntry { entry, requests } in sorted
    {
        let _ = writeln!(text, "entry = {}", entry.name);
        let _ = writeln!(text, "exec = {}", entry.exec);
        let presents = match entry.presents
        {
            Presents::Terminal => "terminal",
            Presents::Display => "display",
            Presents::None => "none",
        };
        let _ = writeln!(text, "presents = {presents}");
        if entry.callers == Callers::Any
        {
            let _ = writeln!(text, "callers = any");
        }
        for (key, set) in [
            ("hidden", entry.hidden),
            ("interpreter", entry.interpreter),
            ("storage", requests.storage),
            ("settings", requests.settings),
        ]
        {
            if set
            {
                let _ = writeln!(text, "{key} = yes");
            }
        }
        for (key, value) in [("asks", requests.asks), ("compat", requests.compat)]
        {
            if let Some(value) = value
            {
                let _ = writeln!(text, "{key} = {value}");
            }
        }
    }
    text.into_bytes()
}
