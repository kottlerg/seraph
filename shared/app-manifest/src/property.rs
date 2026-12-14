// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/app-manifest/src/property.rs

//! placeholder

/// Placeholder.
pub fn manifest_holds(input: &[u8])
{
    let _ = crate::Manifest::decode(input);
}
