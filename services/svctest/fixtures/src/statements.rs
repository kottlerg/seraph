// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/fixtures/src/statements.rs

//! The test statement and the refusal statements: the provisioning
//! statement the build writes under `/data/machine/config/` into every image
//! that holds the test features, and the statements under
//! [`REFUSALS_DIR`] procmgr refuses, which svctest's `procmgr_trust` phase
//! opens through procmgr's verified-index handle (docs/signing.md § Scopes;
//! services/procmgr/docs/ipc-interface.md § Label 54: `OPEN_INDEX`).
//!
//! The test statement's index, of [`SEQUENCE`], is signed by the build's key
//! in the machine-configuration role under `/data/machine/config/index`, and
//! names two files: the machine set [`SET_NAME`], which holds one row, the
//! machine app [`MACHINE_APP`]; and the trust file [`TRUST_NAME`], whose
//! root is the machine test root, a key no store holds, which seals that app.
//! So the app verifies only in a process tree given the statement's roots.
//! The build writes the statement only when its signing identity holds the
//! machine test root, as one xtask generates always does, and the phase
//! skips when the image holds none.

/// The test statement's directory, the machine's provisioning statement's.
pub const CONFIG_DIR: &str = "/data/machine/config";

/// The machine store, which holds the machine app.
pub const STORE_DIR: &str = "/data/machine/apps";

/// The test statement's `sequence`.
pub const SEQUENCE: u64 = 1;

/// The machine set's name in the statement's index.
pub const SET_NAME: &str = "apps.set";

/// The trust file's name in the statement's index.
pub const TRUST_NAME: &str = "trust/machine-test";

/// The trust file's label.
pub const TRUST_LABEL: &str = "machine test root";

/// The machine app: one entry, [`MACHINE_ENTRY`], callers `any`, whose
/// program is `program-modes`'s, sealed by the machine test root.
pub const MACHINE_APP: &str = "test.seraph.machine";

/// The machine app's entry.
pub const MACHINE_ENTRY: &str = "machine";

/// The directory of the refusal statements, each a directory of its own.
pub const REFUSALS_DIR: &str = "/system/tests/statements";

/// A statement whose index carries no signature.
pub const UNSIGNED: &str = "unsigned";

/// A statement, signed as the test statement is, whose one trust file
/// [`BAD_USAGE_TRUST`] holds a root of the app and data roles, which no trust
/// file may hold.
pub const BAD_USAGE: &str = "bad-usage";

/// The trust file of [`BAD_USAGE`].
pub const BAD_USAGE_TRUST: &str = "trust/data-root";
