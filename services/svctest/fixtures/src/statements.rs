// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/fixtures/src/statements.rs

//! The test statement and the refusal statements: the provisioning
//! statement the build writes under `/data/machine/config/` into every image
//! that holds the test features, and the statements under
//! [`REFUSALS_DIR`] procmgr refuses, which svctest's `procmgr_trust` phase
//! opens through procmgr's verified-index handle (docs/signing.md § Scopes;
//! services/procmgr/docs/ipc-interface.md § Label 54: `OPEN_INDEX`), with the
//! older statement [`OLDER`] beside them, which svctest's `session_trust`
//! phase puts in place of the test statement, as it does [`UNSIGNED`]'s index.
//!
//! The test statement's index, of [`SEQUENCE`], is signed by the build's key
//! in the machine-configuration role under `/data/machine/config/index`, and
//! names two files: the machine set [`SET_NAME`], which holds one row, the
//! machine app [`MACHINE_APP`]; and the trust file [`TRUST_NAME`], whose
//! root is the machine test root, a key no store holds, which seals that app.
//! So the app verifies only in a process tree given the statement's roots.
//! The services layer's image policy admits the build's root for it, and
//! svctest's `session_trust` phase opens sessions led by the machine app.
//! The build writes the statement only when its signing identity holds the
//! machine test root, as one xtask generates always does, and the phase
//! skips when the image holds none.

/// The test statement's directory, the machine's provisioning statement's.
pub const CONFIG_DIR: &str = "/data/machine/config";

/// The machine store, which holds the machine app.
pub const STORE_DIR: &str = "/data/machine/apps";

/// The test statement's `sequence`, its index's and its machine set's.
pub const SEQUENCE: u64 = 2;

/// The machine set's name in the statement's index.
pub const SET_NAME: &str = "apps.set";

/// The trust file's name in the statement's index.
pub const TRUST_NAME: &str = "trust/machine-test";

/// The trust file's label.
pub const TRUST_LABEL: &str = "machine test root";

/// The machine app, sealed by the machine test root: the entry
/// [`MACHINE_ENTRY`], callers `any`, whose program is `program-modes`'s, and
/// the hidden entry [`MACHINE_LEADER_ENTRY`], whose program is the `leader`
/// fixture's.
pub const MACHINE_APP: &str = "test.seraph.machine";

/// The machine app's entry.
pub const MACHINE_ENTRY: &str = "machine";

/// The machine app's hidden entry, which leads the sessions of
/// [`MACHINE_PROFILE`] and [`UNADMITTED_PROFILE`].
pub const MACHINE_LEADER_ENTRY: &str = "leader";

/// The services layer's profile led by the machine app, which names no set:
/// its view composes the machine app from the machine set alone.
pub const MACHINE_PROFILE: &str = "machine-leader";

/// The services layer's profile led by the machine app, which names
/// [`IMAGE_SET`]: its view composes the machine app with no machine set, so
/// a session of it whose statement was refused shows the app refused in a
/// tree that holds no machine root.
pub const UNADMITTED_PROFILE: &str = "machine-unadmitted";

/// The services layer's profile led by the machine app, which names
/// [`IMAGE_SET`] and whose `trust` rule excludes the machine scope: its
/// session reads none of the statement, so its tree holds no machine root,
/// and its view refuses the machine app's row.
pub const EXCLUDED_PROFILE: &str = "machine-excluded";

/// The services layer's profile led by the leader fixture's app, which names
/// the fixtures set and [`IMAGE_SET`] and whose `trust` rule names the
/// system scope alone: its view lists the fixtures set's apps and not the
/// machine app.
pub const SYSTEM_TRUST_PROFILE: &str = "system-trust";

/// The label of the root of a signing identity xtask generates, the boot
/// store's anchor, which seals the fixtures set's apps. The test statement
/// is written only under such an identity, so a phase that finds it may
/// expect this label of an image app's root.
pub const BUILD_ROOT_LABEL: &str = "local build root";

/// The machine set's rows signed as an image set, in the configuration role
/// under this install path, beside the machine store, which is its store.
pub const IMAGE_SET: &str = "/data/machine/apps.set";

/// The directory of the refusal statements, each a directory of its own.
pub const REFUSALS_DIR: &str = "/system/tests/statements";

/// A statement whose index carries no signature.
pub const UNSIGNED: &str = "unsigned";

/// The test statement of [`OLDER_SEQUENCE`]: its files, signed as the test
/// statement's are, under their install paths in [`CONFIG_DIR`], so svctest
/// puts it in place of the test statement.
pub const OLDER: &str = "older";

/// The `sequence` of [`OLDER`], its index's and its machine set's: below
/// [`SEQUENCE`].
pub const OLDER_SEQUENCE: u64 = 1;

/// A statement, signed as the test statement is, whose one file, its trust
/// file [`TRUST_NAME`], holds the machine test root for the app and data
/// roles, which no trust file may hold: procmgr opens its index and refuses
/// `TRUST_EXTEND` through it `TRUST_REFUSED`.
pub const BAD_USAGE: &str = "bad-usage";
