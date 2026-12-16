// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/viewd_errors.rs

//! Error replies from the view service (`viewd_labels`).

/// Request handled.
pub const SUCCESS: u64 = 0;
/// A request the decoder refuses (`viewd_labels::decode_init`,
/// `viewd_labels::decode_resolve`), or an `INIT` set path that is not a
/// set's install path.
pub const INVALID_ARGUMENT: u64 = 1;
/// A second `INIT`: the view is initialised once.
pub const ALREADY_INIT: u64 = 2;
/// A `RESOLVE_COMMAND` before `INIT`.
pub const NOT_INIT: u64 = 3;
/// A set `INIT` names cannot be read or does not verify in the
/// configuration role under its install path.
pub const SET_REFUSED: u64 = 4;
/// `/commands` holds no such name.
pub const NOT_FOUND: u64 = 5;
/// The app's seal is not the one its set names: its body's SHA-512 is not
/// the row's seal hash.
pub const SEAL_MISMATCH: u64 = 6;
/// The view service could not hold what the request needs.
pub const OUT_OF_MEMORY: u64 = 7;
/// A call the request needs failed or did not answer in time.
pub const IO_ERROR: u64 = 8;
