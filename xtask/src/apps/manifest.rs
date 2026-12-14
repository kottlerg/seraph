// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/apps/manifest.rs

//! The packer's check that an app's manifest agrees with its seal
//! (docs/application-model.md § The manifest): every entry's `exec`,
//! `presents`, `hidden`, `callers` and `interpreter`, and the app's
//! `groups`, equal what the seal states.

use objsig::app::Seal;

use crate::error::Result;

/// Check that `manifest` decodes and agrees with `seal`.
///
/// # Errors
///
/// When the manifest does not decode, or disagrees with the seal.
// TODO: decode the manifest with the app-manifest crate's decoder and check
// its agreement with the seal; the crate (#2129) has not merged.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the check fails on a manifest that disagrees once the decoder it calls is in the tree"
)]
pub fn agree(manifest: &[u8], seal: &Seal<'_>) -> Result<()>
{
    let _ = (manifest, seal);
    Ok(())
}
