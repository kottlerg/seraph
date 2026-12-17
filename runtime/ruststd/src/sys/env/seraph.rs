// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// runtime/ruststd/src/sys/env/seraph.rs

//! Backing for `std::env::{var, vars, set_var, remove_var}` on seraph.
//!
//! Storage model: a process-global `Mutex<BTreeMap<OsString, OsString>>` lazily
//! initialised on first access. The seed source is `StartupInfo::env_blob` (a
//! concatenation of NUL-terminated UTF-8 `KEY=VALUE` strings the spawner
//! delivers in the read-only argv/env region after the `ProcessInfo` page;
//! format defined by the env
//! section comment above `ProcessInfo::env_offset` in
//! `abi/process-abi/src/lib.rs`), after which `set_var` / `remove_var` mutate
//! the map in place.
//!
//! `BTreeMap` rather than `HashMap`: the set is small (dozens of entries at
//! most) and lookup is rare, so an ordered tree needs no per-process hash keys
//! and gives `vars()` a deterministic order.
//!
//! In a process an app's entry made, the seed then sets each compatibility
//! variable the blob left absent, from what the process's own view holds
//! (runtime/ruststd/README.md § Compatibility variables), and records the
//! values it set ([`runtime_set`]), which a spawn across an app boundary
//! drops while the program has not changed them.

use crate::collections::BTreeMap;
use crate::ffi::{OsStr, OsString};
use crate::io;
use crate::os::seraph::try_startup_info;
use crate::path::{Path, PathBuf};
use crate::sync::{Mutex, OnceLock};

// restore: none
static ENV: OnceLock<Mutex<BTreeMap<OsString, OsString>>> = OnceLock::new();

/// The compatibility variables the seed set, each with the value it set.
// restore: none
static RUNTIME_SET: OnceLock<Vec<(OsString, OsString)>> = OnceLock::new();

fn env_map() -> &'static Mutex<BTreeMap<OsString, OsString>> {
    ENV.get_or_init(|| {
        let mut map = BTreeMap::new();
        if let Some(info) = try_startup_info() {
            seed_from_blob(&mut map, info.env_blob, info.env_count);
        }
        let _ = RUNTIME_SET.set(set_compatibility_variables(&mut map));
        Mutex::new(map)
    })
}

/// The compatibility variables the runtime set in this process, each with
/// the value it set: those of the compatibility mapping the spawner's
/// environment left absent, in a process an app's entry made; none in any
/// other.
pub(crate) fn runtime_set() -> &'static [(OsString, OsString)] {
    let _ = env_map();
    RUNTIME_SET.get().map_or(&[], Vec::as_slice)
}

/// Set in `map` each compatibility variable it does not hold, from what
/// this process's view holds (`argv_env::app`), in a process an app's entry
/// made, the one kind whose view the mapping describes; the pairs set.
/// A node a lookup cannot reach counts as not held.
fn set_compatibility_variables(map: &mut BTreeMap<OsString, OsString>) -> Vec<(OsString, OsString)> {
    let mut set = Vec::new();
    let Some(own) = crate::os::seraph::own_app_identifier() else {
        return set;
    };
    let root = crate::os::seraph::root_dir_cap();
    let ipc_buf = crate::os::seraph::current_ipc_buf();
    if root == 0 || ipc_buf.is_null() {
        return set;
    }
    let held = |path: &str| match crate::sys::fs::walk_path_to_dir(root, path, ipc_buf) {
        Ok(walked) => {
            let _ = syscall::cap_delete(walked.dir_cap);
            true
        }
        Err(_) => false,
    };
    let holdings = argv_env::app::Holdings {
        files: held("/files"),
        runtime: held("/runtime"),
        settings_common: held("/settings/common"),
        settings: held("/self/settings"),
        container: held("/self/state"),
    };
    let mut put = |key: &str, value: String| {
        let key = OsString::from(key);
        if !map.contains_key(&key) {
            let value = OsString::from(value);
            map.insert(key.clone(), value.clone());
            set.push((key, value));
        }
    };
    for key in argv_env::app::FIXED_VARS {
        if let Some(value) = argv_env::app::fixed_value(key, &holdings) {
            put(key, String::from(value));
        }
    }
    let trees: Vec<String> = crate::fs::read_dir("/apps")
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
                .filter(|identifier| identifier != own)
                .collect()
        })
        .unwrap_or_default();
    if !trees.is_empty() {
        for (key, subpath) in argv_env::app::BUILD_PATH_VARS {
            let mut value = String::new();
            if argv_env::app::write_build_path(&mut value, subpath, trees.iter().map(String::as_str))
                .is_ok()
            {
                put(key, value);
            }
        }
    }
    set
}

/// Parse the spawner-written blob (concatenation of NUL-terminated
/// `KEY=VALUE` UTF-8 strings) into the process-global map. Entries without
/// a `=` are skipped — there's no sane interpretation. Invalid UTF-8 is
/// surfaced via `String::from_utf8_lossy` on the way through.
fn seed_from_blob(map: &mut BTreeMap<OsString, OsString>, blob: &[u8], count: usize) {
    let mut cursor = 0;
    let mut left = count;
    while left > 0 {
        let Some((entry, next)) = argv_env::next_field(blob, cursor) else {
            break;
        };
        if let Some((k, v)) = argv_env::split_key_value(entry) {
            let key = OsString::from(String::from_utf8_lossy(k).into_owned());
            let val = OsString::from(String::from_utf8_lossy(v).into_owned());
            map.insert(key, val);
        }
        cursor = next;
        left -= 1;
    }
}

pub struct Env {
    items: crate::vec::IntoIter<(OsString, OsString)>,
}

impl crate::fmt::Debug for Env {
    fn fmt(&self, f: &mut crate::fmt::Formatter<'_>) -> crate::fmt::Result {
        f.debug_struct("Env").finish_non_exhaustive()
    }
}

impl Iterator for Env {
    type Item = (OsString, OsString);
    fn next(&mut self) -> Option<(OsString, OsString)> {
        self.items.next()
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.items.size_hint()
    }
}

pub fn env() -> Env {
    let guard = env_map().lock().unwrap_or_else(|p| p.into_inner());
    let snapshot: Vec<(OsString, OsString)> =
        guard.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    Env { items: snapshot.into_iter() }
}

pub fn getenv(key: &OsStr) -> Option<OsString> {
    let guard = env_map().lock().unwrap_or_else(|p| p.into_inner());
    guard.get(key).cloned()
}

/// Set `key` to `val` in the process environment.
///
/// # Safety
/// None beyond `std::env::set_var`'s own contract: the map is behind a mutex,
/// so a call from any thread, concurrent with any other environment access,
/// is sound. The function is `unsafe` because the `sys::env` interface every
/// platform implements declares it so.
pub unsafe fn setenv(key: &OsStr, val: &OsStr) -> io::Result<()> {
    let mut guard = env_map().lock().unwrap_or_else(|p| p.into_inner());
    guard.insert(key.to_os_string(), val.to_os_string());
    Ok(())
}

/// Remove `key` from the process environment.
///
/// # Safety
/// As [`setenv`]: none beyond `std::env::remove_var`'s own contract, since
/// the map is behind a mutex.
pub unsafe fn unsetenv(key: &OsStr) -> io::Result<()> {
    let mut guard = env_map().lock().unwrap_or_else(|p| p.into_inner());
    guard.remove(key);
    Ok(())
}

// Cwd surface backing `std::env::current_dir` / `std::env::set_current_dir`
// on seraph. Wired up by the `apply_paths_overlay` patch to
// `library/std/src/sys/paths/mod.rs`, whose `target_os = "seraph"` cfg arm
// takes `getcwd` and `chdir` from here instead of from upstream's
// `unsupported` paths module.
//
// `chdir` is a thin shim over `crate::os::seraph::set_current_dir`,
// which performs the namespace walk from `root_dir_cap()` and stores
// both the cap and the path string in lockstep. `getcwd` reads the
// recorded path string back.
//
// Relative-path inputs (`"../foo"`, `"./bar"`) are NOT supported here:
// the namespace protocol forbids `..`/`.` as name components
// (`shared/namespace-protocol/src/name.rs` `NameError::DotOrDotDot`),
// and seraph has no client-side lexical resolver yet. Tracked
// separately; do not paper over with a pseudo-resolver.

pub fn getcwd() -> io::Result<PathBuf> {
    crate::os::seraph::current_dir_path().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "seraph: current_dir() called before set_current_dir() — \
             the startup cap does not carry a path string",
        )
    })
}

/// The path of the executable this process runs, in its view: the tree of
/// the app whose seal lists it and its seal path there,
/// `/apps/<identifier>/<path>` (`ProcessInfo::exec_name`), the interpreter's
/// for an interpreted entry. `Unsupported` in a process no app's entry made,
/// whose creator named no executable.
pub fn current_exe() -> io::Result<PathBuf> {
    let unknown = || {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "seraph: current_exe is known only in a process an app's entry made",
        )
    };
    let info = crate::os::seraph::process_info().ok_or_else(unknown)?;
    let (identifier, path) = info.exec_name().ok_or_else(unknown)?;
    let (Ok(identifier), Ok(path)) = (str::from_utf8(identifier), str::from_utf8(path)) else {
        return Err(unknown());
    };
    Ok(PathBuf::from(format!("/apps/{identifier}/{path}")))
}

pub fn chdir(p: &Path) -> io::Result<()> {
    let s = p.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "seraph: set_current_dir requires a UTF-8 path",
        )
    })?;
    crate::os::seraph::set_current_dir(s)
}
