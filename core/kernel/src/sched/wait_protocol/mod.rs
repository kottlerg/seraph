// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/wait_protocol/mod.rs

//! The wait protocol under test: `core/kernel/docs/wait-protocol.md`.

// A proof's build has no world to explore (`crate::host`).
#![cfg(not(kani))]

mod conform;
mod defects;
mod design;
mod model;
mod scenes;
mod stand;
